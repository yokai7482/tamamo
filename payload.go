package tamamo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The engine's limits and names that the payload uses (tamamo/__init__.py).
const (
	// dialLimitMS caps the session's dialers (_DIAL_LIMIT_MS); the per-request limits
	// are the *TimeoutMilliseconds fields.
	dialLimitMS = 240_000
	// uploadChunk: a replayable body up to this size goes with the call, a larger or
	// unreplayable one through an upload pipe (_UPLOAD_CHUNK).
	uploadChunk = 1 << 20
)

// neverOmitted: headers a nil value cannot take out (_NEVER_OMITTED).
var neverOmitted = []string{"host", "content-length", "transfer-encoding", "cookie"}

// redirectDropped: the headers a redirect that turns a request into a GET drops
// (_REDIRECT_DROPPED).
var redirectDropped = []string{"content-type", "content-encoding", "content-language", "content-location",
	"content-length", "transfer-encoding", "origin"}

// requestBody is the body of one request: data sent with the call, or an upload
// pipe fed from the request's Body.
type requestBody struct {
	data     []byte // nil for none or an upload
	upload   bool
	length   int64 // the upload's length, -1 if unknown
	byteBody bool  // isByteRequest
}

// requestPlan is what one request sends: the payload and its body.
type requestPlan struct {
	payload map[string]any
	body    requestBody
	headers headerList // the headers as merged (for Info)
	url     string
}

// ms is _ms: a limit in milliseconds, 0 for none, at least 1.
func ms(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	v := (d + time.Millisecond/2) / time.Millisecond
	if v < 1 {
		v = 1
	}
	return int64(v)
}

// requestURL is the URL as the Python package sends it (_browserUrl): an empty path is "/".
func requestURL(u *url.URL) string {
	c := *u
	if c.Opaque == "" && c.Path == "" && c.RawPath == "" {
		c.Path = "/"
	}
	c.Fragment, c.RawFragment = "", ""
	out := c.String()
	if !isASCII(c.Host) {
		// String percent-encodes a host that is not ASCII; the URL keeps it as written,
		// as Python sends it (the engine converts it to IDNA)
		escaped := strings.TrimPrefix((&url.URL{Host: c.Host}).String(), "//")
		at := strings.Index(out, "//") + 2
		if c.User != nil {
			at += strings.Index(out[at:], "@") + 1
		}
		if strings.HasPrefix(out[at:], escaped) {
			out = out[:at] + c.Host + out[at+len(escaped):]
		}
	}
	return out
}

// safeURL is the URL without user information, for errors.
func safeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	c.User = nil
	return c.String()
}

// buildRequest turns a request into the engine's payload, as the Python package's
// _requestSteps and _buildPayload do. body is the request body as read (nil for
// none) or, with upload set, an upload of length bytes (-1 if unknown).
func (s *Session) buildRequest(req *http.Request, order []string, timeouts Timeouts, body requestBody,
	requestID string) (*requestPlan, error) {
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = "GET"
	}
	u := req.URL
	if u == nil {
		return nil, requestError("invalid_request", method, "", "request has no URL")
	}
	safe := safeURL(u)
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		if scheme == "" {
			return nil, requestError("invalid_request", method, safe, "URL has no scheme; use http:// or https://")
		}
		return nil, requestError("invalid_request", method, safe, "unsupported URL scheme %q; use http:// or https://", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, requestError("invalid_request", method, safe, "URL has no host")
	}
	if u.Port() == "0" {
		return nil, requestError("invalid_request", method, safe, "invalid URL port 0")
	}
	target := requestURL(u)

	merged := s.headers.clone()
	for _, f := range requestFields(req.Header, extraHeaderOrder(req.Context())) {
		merged.set(f)
	}
	// a removed header (nil value) is also one the transport would add
	var removed []string
	for _, f := range merged {
		if f.remove {
			removed = append(removed, strings.ToLower(f.name))
		}
	}
	for _, name := range removed {
		merged.del(name)
	}
	// Safari 16+ and Chrome on iOS: the priority of the destination, unless the request
	// or the session sets one (the session's own is the profile's)
	priority := ""
	if s.custom == nil && !layerStyle(s.style) {
		priority = webkitPriority(s.profile, s.os, merged)
	}
	setPriority, hasPriority := merged.get("priority")
	if !hasPriority && s.profilePriority && !contains(removed, "priority") {
		removed = append(removed, "priority")
	}
	if priority != "" && !contains(removed, "priority") && (!hasPriority || setPriority.profile) {
		if hasPriority {
			merged.set(headerField{name: "priority", value: priority, profile: true})
		}
	} else {
		priority = ""
	}
	for _, f := range merged {
		if !isToken(f.name) || badFieldValue(f.value) {
			return nil, requestError("invalid_request", method, safe, "invalid header %q: field names must be "+
				"tokens and values must not contain control characters", f.name)
		}
	}
	if body.data != nil || body.upload {
		// as the Python package's bytes and iterator bodies: an octet-stream type unless
		// the request has one, takes it out, or the HTTP layer is okhttp's / HttpURLConnection's
		if !layerStyle(s.style) && !contains(removed, "content-type") && !merged.has("content-type") {
			merged = append(merged, headerField{name: "Content-Type", value: "application/octet-stream"})
		}
		merged.del("content-length") // the transport sends the length of the body
	}
	var omitted []string
	for _, name := range removed {
		if !merged.has(name) && !contains(neverOmitted, name) && isToken(name) {
			omitted = append(omitted, name)
		}
	}

	route, source := s.route(u)
	// a WebSocket handshake never goes over QUIC: its route is not checked for it (Python: tls=False)
	flags, err := s.flags(route, source, scheme == "https" && req.Context().Value(wsHandshakeKey{}) == nil)
	if err != nil {
		err.Method, err.URL = method, safe
		return nil, err
	}
	requestOrder := s.headerOrderFor(order, merged, method, nil)
	cookieOrders := map[string]any{}
	var withCookie []string
	if ordersByHeaderSet(s.profile) && !merged.has("cookie") {
		withCookie = []string{"cookie"}
	}

	// _buildPayload
	var wire []string
	switch {
	case requestOrder != nil:
		wire = append([]string(nil), requestOrder...)
	case s.headerOrder != nil:
		wire = append([]string(nil), s.headerOrder...)
	default:
		wire = merged.names()
	}
	if !layerStyle(s.style) {
		var named []string
		for _, k := range wire {
			if strings.EqualFold(k, "host") {
				named = append(named, k)
			}
		}
		if len(named) == 0 {
			wire = append([]string{"Host"}, wire...)
		} else if requestOrder == nil && s.headerOrder == nil {
			rest := []string{named[0]}
			for _, k := range wire {
				if !contains(named, k) {
					rest = append(rest, k)
				}
			}
			wire = rest
		}
	}
	p := map[string]any{
		"requestMethod": method, "requestUrl": target, "tlsClientIdentifier": nativeIdentifier(s.profile, s.os),
		"sessionId": s.sessionIDFor(route), "headers": merged, "headerOrder": wire, "requestBody": nil,
		"requestCookies":             []any{},
		"timeoutMilliseconds":        dialLimitMS,
		"totalTimeoutMilliseconds":   ms(timeouts.Total),
		"connectTimeoutMilliseconds": ms(timeouts.Connect),
		"readTimeoutMilliseconds":    ms(timeouts.Read),
		"writeTimeoutMilliseconds":   ms(timeouts.Write),
		"followRedirects":            s.followRedirects,
		"insecureSkipVerify":         !s.verify, "isByteRequest": body.byteBody, "isByteResponse": true,
		"withCustomCookieJar": true, "withRandomTLSExtensionOrder": s.randomExtensionOrder,
		"forceHttp1": flags.forceHTTP1, "disableHttp3": flags.disableHTTP3,
		"withProtocolRacing": flags.protocolRacing, "disableSessionTickets": s.disableSessionTickets,
	}
	if body.upload {
		p["uploadId"], p["uploadLength"] = requestID, body.length
	}
	if s.tlsResumption != nil {
		p["tlsResumption"] = *s.tlsResumption
	}
	if s.caID != "" {
		p["caId"] = s.caID
	}
	if layerStyle(s.style) {
		p["headerStyle"] = s.style
	}
	if s.style == "urlconnection" {
		p["defaultUserAgent"] = dalvikUserAgent(nativeIdentifier(s.profile, s.os))
	}
	if s.keepALPN {
		p["keepAlpn"] = true
	}
	if route != "" {
		p["proxyUrl"] = route
	}
	if s.udpProxy != "" {
		p["udpProxyUrl"] = s.udpProxy
	}
	p["withFingerprint"] = true
	if req.Host != "" && req.Host != u.Host {
		p["requestHostOverride"] = req.Host
	}
	if s.serverName != "" {
		p["serverNameOverwrite"] = s.serverName
	}
	if s.localAddress != "" {
		p["localAddress"] = s.localAddress
	}
	if s.custom != nil {
		p["customTlsClient"] = s.custom
	}
	// end of _buildPayload

	if s.certID != "" {
		p["certId"] = s.certID
	}
	if len(s.resolve) > 0 {
		p["resolve"] = s.resolve
	}
	if s.dns != "" {
		p["dns"] = s.dns
	}
	if s.tcpSyn != "" {
		p["tcpSyn"] = s.tcpSyn
	}
	var routes map[string]any
	if s.followRedirects {
		routes = s.redirectRoutes()
	}
	httpProxy := isHTTPProxy(route)
	if routes != nil {
		p["redirectRoutes"] = routes
		// the routes of the redirect hops too: the engine builds their sessions
		for r := range routes["routes"].(map[string]any) {
			httpProxy = httpProxy || isHTTPProxy(r)
		}
	}
	if httpProxy {
		p["proxyAuth"] = s.proxyAuth
		if s.proxyVerify == nil {
			p["proxyVerify"] = s.verify
			if s.caID != "" {
				p["proxyCaId"] = s.caID
			}
		} else {
			p["proxyVerify"] = *s.proxyVerify
			if s.proxyCaID != "" {
				p["proxyCaId"] = s.proxyCaID
			}
		}
		if s.proxyCertID != "" {
			p["proxyCertId"] = s.proxyCertID
		}
		// CONNECT carries the request's User-Agent, as a browser's does
		if f, ok := merged.get("user-agent"); ok {
			p["proxyUserAgent"] = f.value
		}
	}
	p["requestId"] = requestID
	if s.httpVersion == "2" {
		p["requireProtocol"] = "h2"
	}
	if order != nil || s.headerOrder != nil {
		p["ownHeaderOrder"] = true
	}
	if s.followRedirects && !getOrHead(method) {
		// a 301, 302 or 303 turns the request into a GET: that hop takes the GET order,
		// whose headers lack the ones the redirect drops
		var getHeaders headerList
		for _, f := range merged {
			if !contains(redirectDropped, strings.ToLower(f.name)) {
				getHeaders = append(getHeaders, f)
			}
		}
		getOrder := s.headerOrderFor(order, getHeaders, "GET", nil)
		if getOrder != nil && !equalStrings(getOrder, requestOrder) {
			p["getHeaderOrder"] = hostFirst(getOrder)
		}
		if o := s.h1HeaderOrderFor(order, getHeaders, "GET", nil); o != nil {
			p["getH1HeaderOrder"] = o
		}
		if withCookie != nil {
			if o := s.headerOrderFor(order, getHeaders, "GET", withCookie); o != nil {
				cookieOrders["getHeaderOrder"] = hostFirst(o)
			}
			if o := s.h1HeaderOrderFor(order, getHeaders, "GET", withCookie); o != nil {
				cookieOrders["getH1HeaderOrder"] = o
			}
		}
	}
	if o := s.h1HeaderOrderFor(order, merged, method, nil); o != nil {
		p["h1HeaderOrder"] = o
	}
	if withCookie != nil {
		if o := s.headerOrderFor(order, merged, method, withCookie); o != nil {
			cookieOrders["headerOrder"] = hostFirst(o)
		}
		if o := s.h1HeaderOrderFor(order, merged, method, withCookie); o != nil {
			cookieOrders["h1HeaderOrder"] = o
		}
	}
	if len(cookieOrders) > 0 {
		p["cookieOrders"] = cookieOrders
	}
	// Safari 16 and 17: the destination's priority over HTTP/3 only
	if priority != "" && !merged.has("priority") && !contains(omitted, "priority") {
		p["h3Priority"] = priority
	}
	var h2Extra [][2]string
	if !layerStyle(s.style) {
		identity := s.h3Identity()
		apple, isApple := appleH2Priority(identity)
		switch {
		case h2Priority(identity) && !contains(omitted, "priority"):
			h2Extra = append(h2Extra, [2]string{"priority", "u=0, i"})
		case isApple && !contains(omitted, "priority"):
			h2Extra = append(h2Extra, [2]string{"priority", orDefault(priority, apple)})
		case s.os == "ios" && strings.HasPrefix(s.profile, "chrome_") && s.custom == nil &&
			!contains(omitted, "priority"):
			h2Extra = append(h2Extra, [2]string{"priority", orDefault(priority, "u=0, i")}) // WebKit's priority
		}
		if strings.HasPrefix(s.profile, "firefox_") && s.custom == nil {
			for _, kv := range firefoxH2Extra {
				if !contains(omitted, kv[0]) && !merged.has(kv[0]) {
					h2Extra = append(h2Extra, kv)
				}
			}
		}
	}
	if len(h2Extra) > 0 {
		p["h2Headers"] = h2Extra
	}
	if len(omitted) > 0 {
		p["omitHeaders"] = omitted
	}
	p["jar"] = s.jarSnapshot()
	p["stream"] = true
	if s.maxContentSize > 0 {
		p["maxBodyBytes"] = s.maxContentSize
	}
	return &requestPlan{payload: p, body: body, headers: merged, url: target}, nil
}

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// hostFirst is a header order with Host first (_hostFirst).
func hostFirst(order []string) []string {
	if containsFold(order, "host") {
		return order
	}
	return append([]string{"Host"}, order...)
}

// headerOrderFor is _headerOrder: the request's or the session's order, else the
// client's own slots with the other headers after them, else nil (the order the
// headers were set). added: headers the transport adds (a Cookie).
func (s *Session) headerOrderFor(requested []string, headers headerList, method string, added []string) []string {
	if requested != nil || s.headerOrder != nil {
		return requested
	}
	if s.custom != nil || layerStyle(s.style) {
		return nil
	}
	var dest *string
	if f, ok := headers.get("sec-fetch-dest"); ok {
		v := f.value
		dest = &v
	}
	slots := headerSlots(s.profile, method, s.os, append(headers.names(), added...), dest)
	if slots == nil {
		return nil
	}
	var rest []string
	for _, name := range headers.names() {
		if !contains(slots, strings.ToLower(name)) {
			rest = append(rest, name)
		}
	}
	if contains(slots, "connection") && !strings.HasPrefix(s.profile, "firefox_") &&
		!strings.HasPrefix(s.profile, "tor_") && chromiumMajor(s.profile) == 0 {
		// Safari and URLSession end an HTTP/1.1 request with Connection, after any header
		var out []string
		for _, n := range slots {
			if n != "connection" {
				out = append(out, n)
			}
		}
		return append(append(out, rest...), "connection")
	}
	return append(append([]string(nil), slots...), rest...)
}

// h1HeaderOrderFor is _h1HeaderOrder: the HTTP/1.1 order where it differs from
// headerOrderFor with Host first, else nil.
func (s *Session) h1HeaderOrderFor(requested []string, headers headerList, method string, added []string) []string {
	if requested != nil || s.headerOrder != nil || s.custom != nil || layerStyle(s.style) {
		return nil
	}
	slots := h1HeaderSlots(s.profile, method, append(headers.names(), added...))
	if slots == nil {
		return nil
	}
	out := append([]string(nil), slots...)
	for _, name := range headers.names() {
		if !contains(slots, strings.ToLower(name)) {
			out = append(out, name)
		}
	}
	return out
}

// transportFlags are the protocol flags of a native session (_transportFlags).
type transportFlags struct{ forceHTTP1, disableHTTP3, protocolRacing bool }

func (s *Session) transportFlagsFor(quic bool) transportFlags {
	force, noH3 := s.forceHTTP1, s.disableHTTP3
	if s.style == "urlconnection" {
		force, noH3 = true, true
	}
	return transportFlags{forceHTTP1: force || s.httpVersion == "1.1",
		disableHTTP3:   noH3 || s.httpVersion == "2" || (s.httpVersion == "3" && !quic),
		protocolRacing: s.httpVersion == "3" && quic}
}

// carriesQuic: QUIC can take a route that is direct, a SOCKS5 proxy, or has a UDP proxy.
func carriesQuic(proxy, udpProxy string) bool {
	l := strings.ToLower(proxy)
	return proxy == "" || udpProxy != "" || strings.HasPrefix(l, "socks5://") || strings.HasPrefix(l, "socks5h://")
}

// isHTTPProxy: an http:// or https:// proxy, which the proxy options configure.
func isHTTPProxy(proxy string) bool {
	l := strings.ToLower(proxy)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// flags is _flags / _validateTransport for a request's route (Session.route); tls: an
// https:// request. source: the environment variable the route comes from, which a
// conflict names.
func (s *Session) flags(route, source string, tls bool) (transportFlags, *Error) {
	checked := ""
	if tls {
		checked = route
	}
	err := s.checkSynRoute(route)
	if err == nil {
		err = checkProtocol(s.httpVersion, s.forceHTTP1, s.disableHTTP3, s.keepALPN, s.udpProxy, checked, s.alpn())
	}
	if err != nil {
		if source != "" {
			err.Message += fmt.Sprintf(" (the proxy comes from %s; trust_env=False ignores it)", source)
		}
		return transportFlags{}, err
	}
	if err := checkClientProtocol(s.httpVersion, s.h3Identity(), s.style); err != nil {
		return transportFlags{}, err
	}
	return s.transportFlagsFor(carriesQuic(route, s.udpProxy)), nil
}

// redirectRoutes is _redirectRoutes: the rules of route for the engine, which routes
// every redirect hop by its URL, as requests, httpx and curl do (native/route.go): the
// proxies, no_proxy, and of each route its session, the flags of that session, and the
// reason the route cannot carry an https:// hop. nil when every URL takes the same
// route and that route carries every hop.
func (s *Session) redirectRoutes() map[string]any {
	proxies := map[string]any{}
	var tlsSource *envProxy // the proxy and variable that https:// hops take
	switch {
	case s.noProxy.any() && s.noProxy.everything: // no_proxy="*": every URL goes direct
	case s.proxy != "":
		proxies["all"] = s.proxy
	default:
		for scheme, e := range s.envProxies {
			if e.url != "" {
				proxies[scheme] = e.url
			}
		}
		if e, ok := s.envProxies["https"]; ok {
			tlsSource = &e
		} else if e, ok := s.envProxies["all"]; ok {
			tlsSource = &e
		}
	}
	if len(proxies) == 0 {
		return nil // direct: QUIC goes everywhere
	}
	routes := map[string]bool{}
	for _, p := range proxies {
		routes[p.(string)] = true
	}
	_, all := proxies["all"]
	_, h := proxies["http"]
	_, hs := proxies["https"]
	if s.noProxy.any() || !all && !(h && hs) {
		routes[""] = true
	}
	table := map[string]any{}
	failed := false
	for route := range routes {
		entry := map[string]any{"sessionId": s.sessionIDFor(route),
			"flags": s.transportFlagsFor(carriesQuic(route, s.udpProxy)).payload()}
		err := s.checkSynRoute(route)
		if err == nil {
			err = checkProtocol(s.httpVersion, s.forceHTTP1, s.disableHTTP3, s.keepALPN, s.udpProxy, route, nil)
		}
		if err != nil { // the hops that meet it are https:// ones
			msg := err.Message
			if tlsSource != nil && tlsSource.url == route {
				msg += fmt.Sprintf(" (the proxy comes from %s; trust_env=False ignores it)", tlsSource.name)
			}
			entry["error"] = msg
			failed = true
		}
		table[route] = entry
	}
	if len(routes) == 1 && !failed {
		return nil
	}
	return map[string]any{"proxies": proxies, "noProxy": s.noProxy.payload(), "routes": table}
}

func (f transportFlags) payload() map[string]any {
	return map[string]any{"forceHttp1": f.forceHTTP1, "disableHttp3": f.disableHTTP3, "withProtocolRacing": f.protocolRacing}
}

// checkProtocol is _checkProtocol: conflicting protocol options. proxy: the route of
// an https:// request, "" otherwise.
func checkProtocol(httpVer string, forceHTTP1, disableHTTP3, keepALPN bool, udpProxy, proxy string,
	alpn []string) *Error {
	forced := forceHTTP1 || httpVer == "1.1"
	switch {
	case forceHTTP1 && (httpVer == "2" || httpVer == "3"):
		return configError("force_http1=True conflicts with http_version=%q", httpVer)
	case disableHTTP3 && httpVer == "3":
		return configError("http_version='3' conflicts with disable_http3=True")
	case keepALPN && !forced:
		return configError("keep_alpn=True needs http_version='1.1' (or force_http1=True); with " +
			"http_version='auto' the profile's ALPN is already sent unchanged")
	case keepALPN && udpProxy != "":
		return configError("keep_alpn cannot be combined with udp_proxy")
	case httpVer == "3" && proxy != "" && !carriesQuic(proxy, udpProxy):
		return configError("HTTP/3 for an https:// URL through the %s:// proxy: QUIC needs UDP, which only "+
			"SOCKS5 tunnels. Use a socks5:// proxy, add udp_proxy='socks5://...' for QUIC, or disable HTTP/3",
			strings.ToLower(strings.SplitN(proxy, ":", 2)[0]))
	}
	if alpn == nil {
		return nil
	}
	if len(alpn) == 0 || containsFold(alpn, "") {
		return configError("alpn_protocols must be a non-empty list of protocol names")
	}
	if forced && !keepALPN && !(len(alpn) == 1 && alpn[0] == "http/1.1") {
		return configError("alpn_protocols=%q conflicts with forced HTTP/1.1: the ClientHello would offer "+
			"['http/1.1'] instead. Pass alpn_protocols=['http/1.1'], or keep_alpn=True to offer this "+
			"list and still speak HTTP/1.1", alpn)
	}
	if keepALPN && !contains(alpn, "http/1.1") {
		return configError("keep_alpn=True with alpn_protocols=%q: the server cannot select http/1.1", alpn)
	}
	if httpVer == "2" && !contains(alpn, "h2") {
		return configError("http_version='2' with alpn_protocols=%q: h2 is not offered", alpn)
	}
	return nil
}

// checkClientProtocol is _checkClientProtocol: the HTTP versions a client never speaks.
func checkClientProtocol(httpVer, identity, style string) *Error {
	if (httpVer == "2" || httpVer == "3") && style == "urlconnection" {
		return configError("http_version=%q with header_style='urlconnection': HttpURLConnection speaks HTTP/1.1 only", httpVer)
	}
	p := profileIndex[identity]
	if p == nil {
		return nil
	}
	if httpVer == "2" && p.noHTTP2 != "" {
		return configError("http_version='2' with client_identifier=%q: %s; this client never sends HTTP/2", identity, p.noHTTP2)
	}
	if httpVer == "3" && p.noHTTP3 != "" {
		return configError("http_version='3' with client_identifier=%q: %s; this client never sends HTTP/3", identity, p.noHTTP3)
	}
	return nil
}

// derivedSessionID is _sessionIdFor for a proxy other than the session's.
func derivedSessionID(id, proxy string) string {
	sum := sha256.Sum256([]byte(proxy))
	return id + "~" + hex.EncodeToString(sum[:])[:16]
}
