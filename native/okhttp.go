package native

// okhttp4 HTTP layer.
//
// header_style="okhttp": every request a session sends (redirect hops too)
// passes okhttpBridge, which rebuilds the header block the way okhttp 4.x
// BridgeInterceptor + Http1ExchangeCodec put it on the wire:
//
//	<application headers: names as given, in insertion order>
//	Content-Type: ...           requests with a body; value from the application
//	Content-Length: N           computed by the transport (Transfer-Encoding: chunked otherwise)
//	Host: host[:port]           port only when it is not the scheme default
//	Connection: Keep-Alive
//	Accept-Encoding: gzip       unless the application set Accept-Encoding or Range
//	Cookie: a=b; c=d            session cookie jar
//	User-Agent: okhttp/4.12.0   unless the application set one
//
// Host / Connection / Accept-Encoding / User-Agent set by the application stay
// where the application put them: okhttp only fills in missing ones. On HTTP/2
// the same order applies; Host becomes :authority and Connection is dropped by
// the h2 encoder, as in okhttp's Http2ExchangeCodec.
//
// keep_alpn (strictH1Transport): HTTP/1.1 on connections whose ClientHello
// keeps the profile's ALPN offer ("h2","http/1.1"). The server picks the
// protocol (RFC 7301); if it picks h2 the connection is closed right after the
// handshake, before a single HTTP byte, and the request fails.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"
	"unsafe"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
	proxy "golang.org/x/net/proxy"
)

const (
	okhttpUserAgent = "okhttp/4.12.0"
	// okhttp ConnectionPool defaults: 5 idle connections, 5 minutes keep-alive
	okhttpKeepAlive = 5 * time.Minute
	okhttpMaxIdle   = 5
)

// sessionExtras: session-level fields of the payload that upstream RequestInput
// does not know.
type sessionExtras struct {
	HeaderStyle string `json:"headerStyle"`
	// header_style="urlconnection": the User-Agent HttpURLConnection adds
	// (System.getProperty("http.agent"), the Dalvik User-Agent of the device)
	DefaultUserAgent string `json:"defaultUserAgent"`
	KeepAlpn         bool   `json:"keepAlpn"`
}

func decodeSessionExtras(rawPayload []byte) sessionExtras {
	var e sessionExtras
	_ = json.Unmarshal(rawPayload, &e)
	return e
}

func (e sessionExtras) layer() httpLayer {
	switch e.HeaderStyle {
	case "okhttp":
		return httpLayer{style: e.HeaderStyle}
	case "urlconnection":
		ua := e.DefaultUserAgent
		if ua == "" { // the Python side always sends it; never fall back to Go's
			ua = urlconnectionFallbackUserAgent
		}
		return httpLayer{style: e.HeaderStyle, userAgent: ua}
	}
	return httpLayer{}
}

// httpLayer: the client library whose HTTP layer a session reproduces
// (header_style). The zero value is "raw": headers as given.
type httpLayer struct {
	style     string // "okhttp", "urlconnection" or "" (raw)
	userAgent string // urlconnection: the default User-Agent
}

func (l httpLayer) active() bool { return l.style != "" }

// bridge wraps a transport of the session in the layer (raw: unchanged)
func (l httpLayer) bridge(rt http.RoundTripper, jar http.CookieJar) http.RoundTripper {
	if !l.active() {
		return rt
	}
	return &okhttpBridge{inner: rt, jar: jar, layer: l}
}

// redirectPolicy: CheckRedirect of the layer, nil for fhttp's default
func (l httpLayer) redirectPolicy() func(*http.Request, []*http.Request) error {
	switch l.style {
	case "urlconnection":
		return urlconnectionRedirect
	case "okhttp":
		return okhttpRedirect
	}
	return nil
}

// followsMultipleChoices: the client follows a 300 with a Location as a 302, as
// okhttp and HttpURLConnection do (http.Client.FollowMultipleChoices)
func (l httpLayer) followsMultipleChoices() bool { return l.redirectPolicy() != nil }

// refusesRedirect: the layer's redirect policy will not follow resp, a redirect
// fhttp follows (followsRedirect). hopTransport then leaves the response alone: it
// is the final one, with its body.
func (l httpLayer) refusesRedirect(req *http.Request, resp *http.Response) bool {
	if !l.active() || req.URL == nil {
		return false
	}
	to, err := req.URL.Parse(http.LocationReference(req.URL, resp.Header.Get("Location")))
	if err != nil {
		// LocationReference takes what HttpUrl takes and url.Parse does not (a stray
		// "%", control characters, an escaped letter in the host); what is left,
		// such as a space or an escaped "/" in the host, HttpUrl.resolve refuses too
		return true
	}
	if l.style == "urlconnection" {
		return urlconnectionRefuses(req.Method, req.URL, to, resp.StatusCode)
	}
	return okhttpRefuses(req.URL, to)
}

// okhttpRedirect: CheckRedirect of header_style="okhttp" sessions: fhttp's policy (at
// most 20 follow-ups, as okhttp's MAX_FOLLOW_UPS), and no follow-up to a URL that
// HttpUrl does not take (RetryAndFollowUpInterceptor.buildRedirectRequest: resolve
// returns null): the redirect is the final response, with its body. A Location that
// HttpUrl resolves is the URL that http.LocationReference reads (the same rules as
// HttpUrl.Builder.parse for http and https); one that url.Parse cannot read comes
// here without a URL (fhttp's Client.do).
//
// Authorization: buildRedirectRequest makes each follow-up from the request before it
// and removes the header when the connection cannot be reused for the new URL (another
// host, port, or scheme), so once removed it stays removed; a subdomain is another
// host, and another spelling of the host or port is the same one. fhttp keeps it on a
// subdomain and drops it for another spelling, so it is set here. okhttp keeps a Cookie
// header that you set on every host; the profile does not, for tamamo's rule (fhttp's
// makeHeadersCopier) keeps it off other hosts and schemes.
//
// The method and body: buildRedirectRequest turns a method that permits a body (all
// but GET and HEAD) into GET on 300, 301, 302 and 303, without the body, Transfer-Encoding,
// Content-Length and Content-Type; fhttp keeps PUT, DELETE and the like on 301 and 302,
// with their body. PROPFIND keeps its method and body, on 303 too, where fhttp turns
// it into GET. 307 and 308 keep both, as in fhttp. The other headers stay: fhttp's
// rule for a changed method, Chromium's, takes Origin and the other Content- headers
// too (the follow-up gets the first request's headers back from makeHeadersCopier).
// A GET or HEAD with a body, which okhttp cannot send, loses it on 300 to 303,
// with Content-Type, Content-Length and Transfer-Encoding.
func okhttpRedirect(req *http.Request, via []*http.Request) error {
	if okhttpRefuses(via[len(via)-1].URL, req.URL) {
		return http.ErrUseLastResponse
	}
	if len(via) > 20 {
		return errors.New("stopped after 20 redirects")
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	first, method, status := via[0], via[len(via)-1].Method, 0
	if req.Response != nil {
		status = req.Response.StatusCode
	}
	if method != "GET" && method != "HEAD" && status != http.StatusTemporaryRedirect && status != http.StatusPermanentRedirect {
		if method == "PROPFIND" { // HttpMethod.redirectsWithBody
			if err := followUpWithBody(req, method, first); err != nil {
				return err
			}
		} else {
			followUpWithoutBody(req)
		}
	}
	if req.Method == first.Method && (sendsBody(req) || !sendsBody(first)) {
		restoreHeaders(req, first, methodChangeHeaders...)
	} else {
		restoreHeaders(req, first, "origin", "content-encoding", "content-language", "content-location")
		restoreHeaders(req, nil, "transfer-encoding", "content-length", "content-type")
	}
	sameConnection := urlconnectionSameConnection(via[len(via)-1].URL, req.URL)
	for i := 1; i < len(via) && sameConnection; i++ {
		sameConnection = urlconnectionSameConnection(via[i-1].URL, via[i].URL)
	}
	for _, k := range foldKeys(req.Header, "authorization") {
		delete(req.Header, k)
	}
	if sameConnection { // fhttp drops it for the host in another spelling ("[0:0:0:0:0:0:0:1]", port "080")
		for _, k := range foldKeys(via[0].Header, "authorization") {
			req.Header[k] = append([]string(nil), via[0].Header[k]...)
		}
	}
	return nil
}

// okhttpRefuses: HttpUrl has only http:// and https:// URLs, each with a host
// without the characters that HttpUrl refuses in a name (an escaped "%" is one), and
// an IPv6 address without a zone (decodeIpv6 refuses the "%"; tamamo takes the zone of
// the first URL, from, which the redirect keeps), and a port from 1 to 65535. HttpUrl
// takes "<" and ">" in a name: okhttp follows such a redirect and fails to resolve the
// name, and the profile raises InvalidRequestError, as the others do.
func okhttpRefuses(from, to *url.URL) bool {
	if to == nil {
		return true
	}
	s := strings.ToLower(to.Scheme)
	name := to.Hostname()
	if i := strings.IndexByte(name, '%'); i >= 0 && strings.HasPrefix(to.Host, "[") && sameAddress(from, to) {
		name = name[:i]
	}
	return s != "http" && s != "https" || name == "" || strings.ContainsAny(name, " #%/?@[\\]") ||
		!validPort(to.Port())
}

func okhttpTransportOptions() *tls_client.TransportOptions {
	idle := okhttpKeepAlive
	// 8 KiB write buffer = one Okio segment: a request up to 8 KiB leaves in one write
	return &tls_client.TransportOptions{IdleConnTimeout: &idle, MaxIdleConns: okhttpMaxIdle, MaxIdleConnsPerHost: okhttpMaxIdle,
		WriteBufferSize: 8192}
}

// ---------------------------------------------------------------------------
// BridgeInterceptor
// ---------------------------------------------------------------------------

type okhttpBridge struct {
	inner http.RoundTripper
	jar   http.CookieJar // the session jar: tells jar cookies from application ones
	layer httpLayer      // okhttp 4 or HttpURLConnection (urlconnection.go)
}

func (b *okhttpBridge) RoundTrip(req *http.Request) (*http.Response, error) {
	// hook composed in front of the caller's trace (the reporter's)
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if !info.Reused {
				disableDynamicRecordSizing(info.Conn)
			}
		},
	})
	r := req.Clone(ctx) // RoundTrippers must not modify the caller's request
	jar := b.jar
	if c := controlFrom(req.Context()); c != nil && c.jar != nil {
		jar = c.jar // the per-request jar hopTransport took the cookies from
	}
	if b.layer.style == "urlconnection" {
		urlconnectionLayout(r, jar, b.layer.userAgent)
	} else {
		okhttpLayout(r, jar)
	}
	singleWriteBody(req, r)
	return b.inner.RoundTrip(r)
}

// io.nopCloser (the non-WriterTo variant) is the wrapper fhttp's
// isKnownInMemoryReader unwraps; Go >= 1.20 io.NopCloser(*bytes.Buffer) returns
// nopCloserWriterTo, which fhttp does not know, so it flushes the request head
// before every body: two writes, two TLS records. okhttp (Okio) buffers head and
// body and flushes once in finishRequest.
var nopCloserT = reflect.TypeOf(io.NopCloser(struct{ io.Reader }{}))

var nopCloserUsable = nopCloserT.Kind() == reflect.Struct && nopCloserT.NumField() == 1 &&
	nopCloserT.Field(0).Type == reflect.TypeOf((*io.Reader)(nil)).Elem() && nopCloserT.Field(0).IsExported()

func inMemoryBody(b []byte) io.ReadCloser {
	v := reflect.New(nopCloserT).Elem()
	v.Field(0).Set(reflect.ValueOf(bytes.NewReader(b)))
	return v.Interface().(io.ReadCloser)
}

// singleWriteBody swaps an in-memory request body (all tamamo bodies are)
// for the wrapper fhttp recognizes, so head and body leave in one write.
func singleWriteBody(orig, r *http.Request) {
	if !nopCloserUsable || r.Body == nil || r.Body == http.NoBody || r.ContentLength <= 0 || r.ContentLength > 8<<20 {
		return
	}
	var b []byte
	if r.GetBody != nil {
		rc, err := r.GetBody()
		if err != nil {
			return
		}
		b, err = io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || int64(len(b)) != r.ContentLength {
			return
		}
		_ = orig.Body.Close() // replaced: the inner transport closes r.Body only
	} else {
		// redirect hops (307/308) carry a fresh body without GetBody
		var err error
		b, err = io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
		_ = r.Body.Close()
		if err != nil || int64(len(b)) != r.ContentLength {
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(b), errReader{err}))
			return
		}
	}
	r.Body = inMemoryBody(b)
	r.GetBody = func() (io.ReadCloser, error) { return inMemoryBody(b), nil }
}

// errReader re-surfaces a body read error to the transport
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) {
	if e.err == nil {
		return 0, io.EOF
	}
	return 0, e.err
}

// disableDynamicRecordSizing: BoringSSL (Conscrypt) writes application data in
// records of up to 16 KiB; Go/utls open a connection with ~1.2 KiB records and
// grow them (dynamic record sizing), so a request head over ~1.2 KiB would leave
// as several records instead of one. tls-client builds a fresh tls.Config per
// dial and offers no knob, so the flag is set on that connection's own config
// when the connection is first handed to a request (before its first byte on
// HTTP/1.1; on HTTP/2 only the connection preface precedes it).
func disableDynamicRecordSizing(c net.Conn) {
	uc, ok := c.(*tls.UConn)
	if !ok || uc == nil || uc.Conn == nil {
		return
	}
	f := reflect.ValueOf(uc.Conn).Elem().FieldByName("config")
	if !f.IsValid() || f.Type() != reflect.TypeOf((*tls.Config)(nil)) || f.IsNil() {
		return
	}
	(*tls.Config)(unsafe.Pointer(f.Pointer())).DynamicRecordSizingDisabled = true
}

func (b *okhttpBridge) CloseIdleConnections() {
	if c, ok := b.inner.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func (b *okhttpBridge) Close() {
	if c, ok := b.inner.(interface{ Close() }); ok {
		c.Close()
	} else {
		b.CloseIdleConnections()
	}
}

// methods okhttp sends with a request body (HttpMethod.requiresRequestBody)
var okhttpBodyMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "PROPPATCH": true, "REPORT": true}

// BridgeInterceptor slots after the application headers, in its order
var okhttpTail = []string{"content-type", "content-length", "transfer-encoding", "host", "connection", "accept-encoding", "cookie", "user-agent"}

// methodChangeHeaders: the headers that fhttp drops from a redirect that changes the
// method, as Chromium does (net/url_request/redirect_util.cc)
var methodChangeHeaders = []string{"content-type", "content-encoding", "content-language", "content-location",
	"content-length", "transfer-encoding", "origin"}

// restoreHeaders: the headers of req with the names (in any letter case) become copies
// of those of from, or are removed for a nil from
func restoreHeaders(req *http.Request, from *http.Request, names ...string) {
	for _, name := range names {
		for _, k := range foldKeys(req.Header, name) {
			delete(req.Header, k)
		}
		if from != nil {
			for _, k := range foldKeys(from.Header, name) {
				req.Header[k] = append([]string(nil), from.Header[k]...)
			}
		}
	}
}

// followUpWithBody: the follow-up req has method and the body of the first request
// (fhttp's 303 drops it)
func followUpWithBody(req *http.Request, method string, first *http.Request) error {
	req.Method = method
	if req.Body == nil && first.GetBody != nil {
		body, err := first.GetBody()
		if err != nil {
			return err
		}
		req.Body, req.GetBody, req.ContentLength = body, first.GetBody, first.ContentLength
	}
	return nil
}

// sendsBody: r has a body to send (http.Request.outgoingLength() != 0)
func sendsBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody
}

// followUpWithoutBody: the follow-up req is a GET without a body
func followUpWithoutBody(req *http.Request) {
	req.Method = "GET"
	if req.Body != nil {
		_ = req.Body.Close()
	}
	req.Body, req.GetBody, req.ContentLength = nil, nil, 0
}

func foldKeys(h http.Header, name string) []string {
	var keys []string
	for k := range h {
		if k == http.HeaderOrderKey || k == http.PHeaderOrderKey {
			continue
		}
		if strings.EqualFold(k, name) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// httpUrlRequest: req of an okhttp session with the host of its URL as HttpUrl holds it
// (http.HttpUrlHost: an IPv4-mapped address as the IPv4 address), for the Host header,
// the cookies, the Authorization of its redirects, and Response.url.
func httpUrlRequest(req *http.Request) *http.Request {
	if req.URL == nil {
		return req
	}
	host := http.HttpUrlHost(req.URL.Host)
	if host == req.URL.Host {
		return req
	}
	out := req.WithContext(req.Context())
	u := *req.URL
	u.Host = host
	if out.Host == req.URL.Host {
		out.Host = host
	}
	out.URL = &u
	return out
}

// okhttpHostHeader = HttpUrl.toHostHeader(): lowercase ASCII host, IPv6 in
// brackets, ":port" only when not the scheme default. An explicit Host override
// (requestHostOverride) wins. An IPv6 address has no zone (RFC 6874; HttpUrl takes
// none, tamamo the one of the first URL) and is in its short form. An IPv4-mapped one
// is the IPv4 address in the URL of an okhttp session already (httpUrlRequest), as
// HttpUrl holds it; the urlconnection profiles keep the form of the URL, as browsers
// write it ("[::ffff:7f00:1]"): the HttpUrl of Android's HttpURLConnection (okhttp
// 2.7.5) fails on such an address.
func okhttpHostHeader(r *http.Request, httpUrl bool) string {
	if r.URL == nil {
		return r.Host
	}
	if r.Host != "" && r.Host != r.URL.Host {
		return r.Host
	}
	host := strings.ToLower(r.URL.Hostname())
	if a, err := netip.ParseAddr(host); err == nil {
		if a = a.WithZone(""); httpUrl {
			a = a.Unmap() // as HttpUrlHost, which leaves an address with a zone as it is
		}
		host = a.String()
		if a.Is6() {
			host = strings.Trim(http.CanonicalHost("", "["+host+"]"), "[]")
		}
	}
	if a, err := lookupToASCII(host); err == nil && a != "" {
		host = a
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	def := "443"
	if strings.EqualFold(r.URL.Scheme, "http") {
		def = "80"
	}
	if port := r.URL.Port(); port != "" && port != def {
		host += ":" + port
	}
	return host
}

func okhttpLayout(r *http.Request, jar http.CookieJar) {
	h := r.Header
	if h == nil {
		h = http.Header{}
		r.Header = h
	}
	appOrder := h[http.HeaderOrderKey] // lowercased by tls-client
	delete(h, http.HeaderOrderKey)
	// hopTransport's "no application User-Agent" marker; an omitted User-Agent
	// (headers={"User-Agent": None}) stays, so okhttp's default is not added either
	if c := controlFrom(r.Context()); c == nil || !c.omits("user-agent") {
		for _, k := range foldKeys(h, "user-agent") {
			if len(h[k]) == 0 {
				delete(h, k)
			}
		}
	}
	hasBody := (r.Body != nil && r.Body != http.NoBody) || okhttpBodyMethods[strings.ToUpper(r.Method)]

	has := func(name string) bool { return len(foldKeys(h, name)) > 0 }
	take := func(name string) (string, bool) {
		val, ok := "", false
		for _, k := range foldKeys(h, name) {
			if !ok && len(h[k]) > 0 {
				val, ok = h[k][0], true
			}
			delete(h, k)
		}
		return val, ok
	}

	// body headers: BridgeInterceptor re-sets Content-Type from the body and
	// Content-Length/Transfer-Encoding from its length (the transport writes those)
	contentType, haveCT := "", false
	if hasBody {
		contentType, haveCT = take("content-type")
		take("content-length")
		take("transfer-encoding")
	}

	// cookies: http.Client merged the jar into "Cookie". okhttp sets one Cookie
	// header from the jar after Accept-Encoding; an application cookie header
	// under another spelling is kept in front of the jar cookies.
	cookie := ""
	if jar != nil && r.URL != nil && len(jar.Cookies(r.URL)) > 0 {
		var parts []string
		keys := foldKeys(h, "cookie")
		for _, k := range keys {
			if k != "Cookie" {
				parts = append(parts, h[k]...)
			}
		}
		parts = append(parts, h["Cookie"]...)
		for _, k := range keys {
			delete(h, k)
		}
		kept := parts[:0]
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				kept = append(kept, p)
			}
		}
		cookie = strings.Join(kept, "; ")
	}

	// order: application headers as listed, then BridgeInterceptor's slots
	order := make([]string, 0, len(h)+len(okhttpTail))
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			order = append(order, n)
		}
	}
	present := map[string]bool{}
	for k := range h {
		if k != http.PHeaderOrderKey {
			present[strings.ToLower(k)] = true
		}
	}
	for _, n := range appOrder {
		if n = strings.ToLower(n); present[n] {
			add(n)
		}
	}
	var unlisted []string
	for n := range present {
		if !seen[n] {
			unlisted = append(unlisted, n)
		}
	}
	sort.Strings(unlisted)
	for _, n := range unlisted {
		add(n)
	}
	for _, n := range okhttpTail {
		add(n)
	}

	if haveCT {
		h["Content-Type"] = []string{contentType}
	}
	if keys := foldKeys(h, "host"); len(keys) > 0 && len(h[keys[0]]) > 0 {
		r.Host = h[keys[0]][0] // application Host header: stays in place, also :authority
	} else {
		r.Host = okhttpHostHeader(r, true)
		h["Host"] = []string{r.Host}
	}
	if !has("connection") {
		h["Connection"] = []string{"Keep-Alive"}
	}
	if !has("accept-encoding") && !has("range") {
		h["Accept-Encoding"] = []string{"gzip"}
	}
	if cookie != "" {
		h["Cookie"] = []string{cookie}
	}
	if !has("user-agent") {
		h["User-Agent"] = []string{okhttpUserAgent}
	}
	h[http.HeaderOrderKey] = order
}

// ---------------------------------------------------------------------------
// strict HTTP/1.1 with the profile's ALPN offer (keep_alpn)
// ---------------------------------------------------------------------------

type alpnRefusedError struct{ addr, proto string }

func (e *alpnRefusedError) Error() string {
	return fmt.Sprintf("keep_alpn: server %s selected ALPN %q, HTTP/1.1 is not possible on this connection "+
		"(the ClientHello offered the profile's ALPN list; the server chooses, RFC 7301). The connection was "+
		"closed right after the handshake, nothing was sent. http_version='auto' follows the server like okhttp; "+
		"without keep_alpn the hello offers http/1.1 only", e.addr, e.proto)
}

type strictH1Config struct {
	dialer       proxy.ContextDialer
	helloID      tls.ClientHelloID
	shuffle      bool
	disableHttp3 bool
	insecure     bool
	roots        *x509.CertPool   // verify='ca.pem'; nil = the system roots
	cert         *tls.Certificate // cert=; nil = none
	serverName   string
	noTickets    bool
	cachePolicy  tls_client.SessionCachePolicy
	ech          []byte // ECHConfigList (custom JA3 ech_config_list)
}

func newStrictH1Transport(cfg *strictH1Config, opts *tls_client.TransportOptions) *http.Transport {
	// as tls-client: a session cache only for specs that carry pre_shared_key (resumption.go)
	var cache tls.ClientSessionCache
	if !cfg.noTickets && specHasPreSharedKey(cfg.helloID) {
		cache = tls_client.NewSessionCache(64, cfg.cachePolicy)
	}
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := cfg.dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host := cfg.serverName
		if host == "" {
			if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
				host = h
			} else {
				host = addr
			}
		}
		tlsCfg := &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.insecure,
			RootCAs:            cfg.roots,
			Certificates:       utlsCerts(cfg.cert),
			ClientSessionCache: tls_client.ScopedSessionCache(cache, "tcp", addr),
			OmitEmptyPsk:       true,
			// BoringSSL (Conscrypt) fills records up to 16 KiB; Go's adaptive
			// sizing would cut a request head over ~1.2 KiB into several records
			DynamicRecordSizingDisabled:    true,
			EncryptedClientHelloConfigList: cfg.ech,
		}
		uc := tls.UClient(raw, tlsCfg, cfg.helloID, cfg.shuffle, false, cfg.disableHttp3)
		if err := uc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		if p := uc.ConnectionState().NegotiatedProtocol; p != "" && p != "http/1.1" && p != "http/1.0" {
			_ = uc.Close()
			return nil, &alpnRefusedError{addr: addr, proto: p}
		}
		return uc, nil
	}
	t := &http.Transport{
		DialContext:     cfg.dialer.DialContext,
		DialTLSContext:  dialTLS,
		TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{}, // never upgrade to h2
		IdleConnTimeout: 90 * time.Second,                                       // tls-client default
	}
	if opts != nil {
		if opts.IdleConnTimeout != nil {
			t.IdleConnTimeout = *opts.IdleConnTimeout
		}
		t.MaxIdleConns = opts.MaxIdleConns
		t.MaxIdleConnsPerHost = opts.MaxIdleConnsPerHost
		t.WriteBufferSize = opts.WriteBufferSize
	}
	return t
}

// ---------------------------------------------------------------------------
// session assembly
// ---------------------------------------------------------------------------

// swapTransport replaces the RoundTripper of the http.Client embedded in a
// tls-client HttpClient (upstream exposes no option to wrap its transport).
func swapTransport(client tls_client.HttpClient, wrap func(http.RoundTripper) http.RoundTripper) error {
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Ptr || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return errors.New("unexpected tls-client client type")
	}
	c := v.Elem().FieldByName("Client")
	if !c.IsValid() || c.Type() != reflect.TypeOf((*http.Client)(nil)).Elem() {
		return errors.New("tls-client: embedded http.Client not found")
	}
	tr := c.FieldByName("Transport")
	if !tr.IsValid() || !tr.CanSet() {
		return errors.New("tls-client: http.Client.Transport is not settable")
	}
	cur, _ := tr.Interface().(http.RoundTripper)
	next := wrap(cur)
	tr.Set(reflect.ValueOf(&next).Elem())
	return nil
}

// applySessionLayer installs the strict HTTP/1.1 transport (keep_alpn) and the
// okhttp bridge on a freshly built client.
func applySessionLayer(client tls_client.HttpClient, layer httpLayer, strict *strictH1Config, plain plainConfig) error {
	if strict != nil {
		var opts *tls_client.TransportOptions
		if layer.active() {
			opts = okhttpTransportOptions()
		}
		t := newStrictH1Transport(strict, opts)
		if err := swapTransport(client, func(http.RoundTripper) http.RoundTripper { return t }); err != nil {
			return err
		}
	}
	if layer.active() {
		jar := client.GetCookieJar()
		if err := swapTransport(client, func(rt http.RoundTripper) http.RoundTripper { return layer.bridge(rt, jar) }); err != nil {
			return err
		}
	}
	return installRequestControl(client, &plain, layer)
}
