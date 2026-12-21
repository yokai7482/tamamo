package native

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
)

// Redirect routes: a request without its own proxy= takes the route of each hop's
// URL, as requests, httpx and curl choose it again for every redirect. Python
// chooses the route of the first URL (tamamo/__init__.py Session._route) and its
// session; a redirect to a URL with another route - the proxy of another scheme,
// or a host that no_proxy names - goes through the session built for that route.

// redirectRoutes: requestOptions.RedirectRoutes, the rules of Session._route.
type redirectRoutes struct {
	// Proxies: "http", "https" and "all" (the session's proxy=, or the environment)
	Proxies map[string]string `json:"proxies"`
	NoProxy noProxyRules      `json:"noProxy"`
	// Routes: the proxy URL ("" = direct) of every route the rules can choose
	Routes map[string]routeEntry `json:"routes"`
}

type routeEntry struct {
	SessionId string `json:"sessionId"`
	// Error: the route cannot carry an https:// hop (HTTP/3 through a proxy
	// that tunnels TCP only); such a hop fails with it, as the same request to that URL
	// fails in Python. Its http:// hops go through a session without HTTP/3.
	Error string `json:"error"`
	// Flags: the protocol flags of the route's session (Python _transportFlags); nil:
	// those of the first hop
	Flags *routeFlags `json:"flags"`
}

type routeFlags struct {
	ForceHttp1         bool `json:"forceHttp1"`
	DisableHttp3       bool `json:"disableHttp3"`
	WithProtocolRacing bool `json:"withProtocolRacing"`
}

// tlsHop: a hop to an https:// URL (hopTransport.RoundTrip refuses any scheme but
// http and https before a route is chosen).
func tlsHop(u *url.URL) bool {
	return strings.EqualFold(u.Scheme, "https")
}

// noProxyRules: tamamo/_proxies.py NoProxy, its rules parsed in Python.
type noProxyRules struct {
	Everything bool          `json:"everything"`
	Rules      []noProxyRule `json:"rules"`
}

type noProxyRule struct {
	Net    string `json:"net"`    // a network ("10.0.0.0/8", "::1/128")
	Domain string `json:"domain"` // a domain and its subdomains, noProxyHost form
	Port   int    `json:"port"`   // 0: any port
}

var defaultPorts = map[string]int{"http": 80, "https": 443}

// matches: NoProxy.matches for a hop's URL.
func (n *noProxyRules) matches(u *url.URL) bool {
	if n.Everything {
		return true
	}
	if len(n.Rules) == 0 {
		return false
	}
	name := u.Hostname()
	host := noProxyHost(name)
	port := defaultPorts[strings.ToLower(u.Scheme)]
	if p := u.Port(); p != "" {
		// as Python's `parts.port or default`: port 0 is the default one, an invalid
		// port matches no rule with a port
		switch v, err := strconv.Atoi(p); {
		case err != nil || v < 0 || v > 65535:
			port = 0
		case v > 0:
			port = v
		}
	}
	// the zone apart first: it may hold any characters, and the address none of them
	addr, addrErr := netip.ParseAddr(noProxyHost(strings.SplitN(name, "%", 2)[0]))
	for _, rule := range n.Rules {
		if rule.Port != 0 && rule.Port != port {
			continue
		}
		if rule.Net != "" {
			// a prefix holds addresses of its own family: ::ffff:10.0.0.1 is not in 10.0.0.0/8
			if prefix, err := netip.ParsePrefix(stripZone(rule.Net)); err == nil && addrErr == nil && prefix.Contains(addr) {
				return true
			}
		} else if addrErr != nil && rule.Domain != "" && (host == rule.Domain || strings.HasSuffix(host, "."+rule.Domain)) {
			return true
		}
	}
	return false
}

// asciiName: a host name as every transport connects to it: an ASCII name as it is, any
// other mapped and encoded by idna.Lookup (UTS #46, as requests encodes it), kept as it is
// when that fails (the connection then reports the name). So "BÜCHER.example" is
// "xn--bcher-kva.example", "ｅｘａｍｐｌｅ.com" is "example.com" and "例え。test" is
// "xn--r8jz45g.test". The URL of a request also has its ASCII name in lower case
// (asciiURL).
func asciiName(name string) string {
	if a, err := toASCII(name); err == nil {
		return a
	}
	return name
}

// toASCII: asciiName, or an error for a name that IDNA refuses, such as one with a
// zero-width joiner between two letters, or that DNS cannot carry: an empty label
// ("bücher..example"), a label longer than 63 bytes or a name longer than 253 in the
// encoded form (VerifyDnsLength of UTS #46, which the idna package of Unicode 16 would
// also apply to the dot of the root, "bücher.example."). requests raises InvalidURL for
// these names; its idna package (IDNA 2008) refuses some more, such as "☃.net".
func toASCII(name string) (string, error) {
	for i := 0; i < len(name); i++ {
		if name[i] >= utf8.RuneSelf {
			a, err := lookupToASCII(name)
			if err == nil {
				err = dnsLength(a)
			}
			if err != nil {
				return name, fmt.Errorf("invalid host name %q: %v", name, err)
			}
			return a, nil
		}
	}
	return name, nil
}

// lookupToASCII: idna.Lookup.ToASCII with the mapping of Unicode 15.1 and later, which
// the idna tables for Go 1.27 have and those for older Go do not: "ẞ" (U+1E9E) is "ß",
// not "ss", so "STRAẞE.de" is "xn--strae-oqa.de" whichever Go built the library.
func lookupToASCII(name string) (string, error) {
	return idna.Lookup.ToASCII(strings.ReplaceAll(name, "\u1e9e", "\u00df"))
}

// dnsLength: an error for an ASCII name that DNS cannot carry; a dot at the end is the
// root.
func dnsLength(name string) error {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return fmt.Errorf("the name is empty or longer than 253 bytes")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("the label %q is empty or longer than 63 bytes", label)
		}
	}
	return nil
}

// asciiRequest: req with the host of its URL, its Host (the :authority of HTTP/2 and
// HTTP/3, a host_override) and a Host header of the application in the asciiName form,
// so the connection, SNI, the connection pools, every protocol and no_proxy all see one
// name (the transports would otherwise encode it each in their own way, or not at all);
// req itself when nothing changes, else a shallow copy (with a copy of its headers when
// a Host header changes). A Host that no protocol can carry ("a b", "a/b") is an error.
//
// A Host header of the application is also the Host of the request, over a
// host_override too: HTTP/1.1 sends the header, and HTTP/2 and HTTP/3 send its value as
// :authority (as curl and httpx do), not the host of the URL. The connection, SNI, an
// HTTP proxy and cookies keep to the host of the URL. Redirects keep the header and a
// host_override while they stay on the host and port of the first URL (fhttp's
// Client.do), much as httpx keeps it within the origin; curl compares the host name
// only, and requests and okhttp keep the header everywhere.
func asciiRequest(req *http.Request) (*http.Request, error) {
	u, err := asciiURL(req.URL)
	if err != nil {
		return nil, err
	}
	host := req.Host
	if req.URL != nil && host == req.URL.Host {
		host = u.Host // the name of the URL (http.NewRequest), in lower case too
	} else if host, err = asciiHostport(host); err != nil {
		return nil, err
	} else if !httpguts.ValidHostHeader(host) {
		return nil, fmt.Errorf("invalid host_override %q", host)
	} else if err = hostError(host, false); err != nil {
		return nil, fmt.Errorf("invalid host_override %q: %v", host, err)
	}
	header, cloned := req.Header, false
	for _, k := range foldKeys(req.Header, "host") {
		for i, v := range req.Header[k] {
			a, err := asciiHostport(v)
			if err != nil {
				return nil, err
			}
			if !httpguts.ValidHostHeader(a) {
				return nil, fmt.Errorf("invalid Host header %q", v)
			}
			if err := hostError(a, false); err != nil {
				return nil, fmt.Errorf("invalid Host header %q: %v", v, err)
			}
			if a != v {
				if !cloned {
					header, cloned = req.Header.Clone(), true
				}
				header[k][i] = a
			}
		}
	}
	if keys := foldKeys(header, "host"); len(keys) > 0 && len(header[keys[0]]) > 0 {
		host = header[keys[0]][0]
	}
	if u == req.URL && host == req.Host && !cloned {
		return req, nil
	}
	out := req.WithContext(req.Context())
	out.URL, out.Host, out.Header = u, host, header
	return out, nil
}

// asciiURL: u with its host in the asciiName form and in lower case (an IPv6 address
// too, but not its zone), as browsers and requests send it; u itself when nothing
// changes. A name that DNS cannot carry (an empty label, as in "a..example" or
// ".example"; a label longer than 63 bytes; a name longer than 253) is an error, as it
// is in requests and browsers.
func asciiURL(u *url.URL) (*url.URL, error) {
	if u == nil {
		return u, nil
	}
	host, err := asciiHostport(u.Host)
	if err != nil {
		return u, err
	}
	if err := hostError(u.Host, true); err != nil { // url.Parse takes these; a redirect has no other check
		return u, err
	}
	host = http.CanonicalHost(u.Scheme, host)
	if host == u.Host {
		return u, nil
	}
	v := *u
	v.Host = host
	return &v, nil
}

// hostError: why host (of a URL, a host_override, or a Host header: "name", "name:443",
// "[::1]:8080") names no host that a request can go to, or nil:
//   - in brackets, anything but an IPv6 address ("[foo]", "[127.0.0.1]"), and after
//     them anything but a port ("[::1]x", "[::1]:80:80"), which url.Parse takes in a
//     Location and the header and the host_override would carry as they are;
//   - a port without a name (":80");
//   - a port that is not a number from 1 to 65535 (url.Parse takes any digits; okhttp's
//     HttpUrl and a request URL in Python take no other);
//   - a name with "<", ">", or an escaped "%" ("a%25b"), which url.Parse takes and no host
//     name has (the forbidden domain code points of the WHATWG URL standard);
//   - with dns, a name that DNS cannot carry (dnsLength): the name of a URL goes to a
//     resolver, that of a Host header or a host_override only to the server, as it is
//     (as curl and requests send it).
func hostError(host string, dns bool) error {
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return fmt.Errorf("invalid host %q: no ] after the IPv6 address", host)
		}
		if a, err := netip.ParseAddr(host[1:end]); err != nil || !a.Is6() {
			return fmt.Errorf("invalid host %q: not an IPv6 address in brackets", host)
		}
		if rest := host[end+1:]; rest != "" && (rest[0] != ':' || strings.Trim(rest[1:], "0123456789") != "") {
			return fmt.Errorf("invalid host %q: only a port can follow an IPv6 address", host)
		} else if rest != "" && !validPort(rest[1:]) {
			return fmt.Errorf("invalid port %q: out of range 1-65535", rest[1:])
		}
		return nil
	}
	h := &url.URL{Host: host}
	if port := h.Port(); !validPort(port) {
		return fmt.Errorf("invalid port %q: out of range 1-65535", port)
	}
	name := h.Hostname()
	if name == "" {
		if host != "" {
			return fmt.Errorf("invalid host %q: no host name before the port", host)
		}
		return nil
	}
	if strings.Contains(name, ":") { // "name:http": Port() takes only digits
		return fmt.Errorf("invalid port in %q", host)
	}
	if strings.ContainsAny(name, "%<>") {
		return fmt.Errorf("invalid host name %q: %%, <, and > cannot be in a host name", name)
	}
	if err := dnsLength(asciiName(name)); dns && err != nil {
		return fmt.Errorf("invalid host name %q: %v", name, err)
	}
	return nil
}

// sameAddress: to has the IP address (with its zone) of from, the URL before it.
func sameAddress(from, to *url.URL) bool {
	if from == nil || to == nil {
		return false
	}
	a, errA := netip.ParseAddr(from.Hostname())
	b, errB := netip.ParseAddr(to.Hostname())
	return errA == nil && errB == nil && a == b
}

// sameAddressInAnyZone: to has the IP address of from, the URL before it, with another
// zone or none.
func sameAddressInAnyZone(from, to *url.URL) bool {
	if from == nil || to == nil {
		return false
	}
	a, errA := netip.ParseAddr(from.Hostname())
	b, errB := netip.ParseAddr(to.Hostname())
	return errA == nil && errB == nil && a.WithZone("") == b.WithZone("")
}

// validPort: "" (no port, or "name:") or a number from 1 to 65535.
func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return port == "" || err == nil && n >= 1
}

// asciiHostport: a host with an optional port ("name", "name:443", "name:") in the
// asciiName form; "", an ASCII name and an IPv6 literal as they are.
func asciiHostport(hostport string) (string, error) {
	if hostport == "" || strings.HasPrefix(hostport, "[") {
		return hostport, nil
	}
	name, port, hasPort := hostport, "", false
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		name, port, hasPort = hostport[:i], hostport[i+1:], true
	}
	a, err := toASCII(name)
	if err != nil || a == name {
		return hostport, err
	}
	if hasPort {
		return a + ":" + port, nil
	}
	return a, nil
}

// noProxyHost: the form in which no_proxy compares host names, here and in
// tamamo/_proxies.py (no_proxy_host, which calls it through tamamo_host for a name that
// is not ASCII): the asciiName that the connection uses, in lower case and without
// trailing dots. So "BÜCHER.example" and "xn--bcher-kva.example" are one name,
// "ｅｘａｍｐｌｅ.com" is "example.com", and "İstanbul.example" is
// "xn--istanbul-o0e.example", another domain than "istanbul.example".
func noProxyHost(host string) string {
	return strings.TrimRight(strings.ToLower(asciiName(strings.TrimRight(host, "."))), ".")
}

// stripZone: "fe80::1%eth0/128" -> "fe80::1/128"; a rule ignores the zone, as an
// address does in NoProxy.matches.
func stripZone(network string) string {
	addr, bits, _ := strings.Cut(network, "/")
	addr, _, _ = strings.Cut(addr, "%")
	if bits == "" {
		return addr
	}
	return addr + "/" + bits
}

// proxyFor: the proxy of a request to u ("" = direct), as Session._route chooses it.
func (r *redirectRoutes) proxyFor(u *url.URL) string {
	p := r.Proxies[strings.ToLower(u.Scheme)]
	if p == "" {
		p = r.Proxies["all"]
	}
	if p != "" && r.NoProxy.matches(u) {
		return ""
	}
	return p
}

// routeError: a redirect hop that its route cannot carry (kind
// "session_configuration", SessionConfigurationError in Python, as the same request
// to that URL raises), whose session could not be built (kind "configuration"), or
// could not be had (kind "request"); the request fails without a network error, and
// no session is broken.
type routeError struct{ msg, kind string }

func (e *routeError) Error() string { return e.msg }

func newRouteError(u *url.URL, kind, why string) *routeError {
	to := safeURL(u)
	if strings.HasSuffix(to, ":") {
		to = strconv.Quote(to) // "javascript:", not javascript::
	}
	return &routeError{msg: "redirect to " + to + ": " + why, kind: kind}
}

func isRouteError(err error) bool {
	var re *routeError
	return errors.As(err, &re)
}

// hopRouter picks the session of every redirect hop of one request. It runs in the
// request's goroutine only (http.Client follows redirects one at a time).
type hopRouter struct {
	table *redirectRoutes
	in    src.RequestInput
	raw   []byte
	ctl   *reqControl
	first string // the proxy of the first hop ("" = direct)
	built map[string]*routedSession
	// last: the session of the latest hop; nil = the session of the first
	last *routedSession
}

type routedSession struct {
	session string
	client  tls_client.HttpClient
	hop     *hopTransport
}

func newHopRouter(table *redirectRoutes, in src.RequestInput, raw []byte, first string, ctl *reqControl) *hopRouter {
	return &hopRouter{table: table, in: in, raw: raw, ctl: ctl, first: first, built: map[string]*routedSession{}}
}

// transportFor: the hopTransport of the session that carries a redirect to u; nil
// for the session of the first hop.
func (r *hopRouter) transportFor(u *url.URL) (*hopTransport, error) {
	proxy := r.table.proxyFor(u)
	entry, ok := r.table.Routes[proxy]
	if ok && entry.Error != "" && tlsHop(u) {
		// the route of the first hop too: an http:// request through it may be
		// redirected to https://
		return nil, newRouteError(u, "session_configuration", entry.Error)
	}
	if proxy != "" {
		if t, _ := synTargetFrom(r.raw); t != nil {
			// every hop through a proxy, http:// ones too: the proxy opens the connection
			return nil, newRouteError(u, "session_configuration", errSynProxy.Error())
		}
	}
	if proxy == r.first {
		r.last = nil
		return nil, nil
	}
	if s := r.built[proxy]; s != nil {
		r.last = s
		return s.hop, nil
	}
	if !ok || entry.SessionId == "" {
		return nil, newRouteError(u, "configuration", "no session for its route")
	}
	// a request cancelled (close(), a timeout) builds no session: Python may have
	// closed its id already, and a session built after that would never be closed
	if err := r.ctl.ctx.Err(); err != nil {
		return nil, err
	}
	in := r.in
	session := entry.SessionId
	in.SessionId = &session
	in.ProxyUrl = nil
	if proxy != "" {
		in.ProxyUrl = &proxy
	}
	if f := entry.Flags; f != nil {
		// a route without UDP has a session without HTTP/3, and the direct route has
		// HTTP/3 after a first hop through such a proxy
		in.ForceHttp1, in.DisableHttp3, in.WithProtocolRacing = f.ForceHttp1, f.DisableHttp3, f.WithProtocolRacing
	}
	// a session removed (by a failed request) right after the lookup is closing:
	// its replacement is built on the next lookup
	for tries := 0; ; tries++ {
		// an existing session is taken as it is (the redirects of this request run
		// in the client of the first hop)
		client, id := existingPatchedClient(session), session
		if client == nil {
			var err *src.TLSClientError
			if client, id, _, err = createPatchedClient(in, r.raw); err != nil {
				return nil, newRouteError(u, "configuration", "client creation failed: "+err.Error())
			}
		}
		hop, ok := clientTransport(client).(*hopTransport)
		if !ok {
			return nil, newRouteError(u, "configuration", "the session of its route has no request control")
		}
		if hop.use.acquire() {
			r.ctl.addRelease(hop.use.end)
			s := &routedSession{session: id, client: client, hop: hop}
			r.built[proxy], r.last = s, s
			return hop, nil
		}
		if tries == 2 {
			return nil, newRouteError(u, "request", "session was closed concurrently")
		}
	}
}

func existingPatchedClient(id string) tls_client.HttpClient {
	patchedSessions.Lock()
	defer patchedSessions.Unlock()
	return patchedSessions.m[id]
}

// lastHop: the session and client of the latest hop, or the given first ones.
func (r *hopRouter) lastHop(session string, client tls_client.HttpClient) (string, tls_client.HttpClient) {
	if r != nil && r.last != nil {
		return r.last.session, r.last.client
	}
	return session, client
}

// routeHop sends a redirect hop through the session of its route; ok=false: the
// hop stays on h.
func (h *hopTransport) routeHop(req *http.Request) (resp *http.Response, ok bool, err error) {
	if req.Response == nil { // the first hop: Python chose its session
		return nil, false, nil
	}
	c := controlFrom(req.Context())
	if c == nil || c.router == nil {
		return nil, false, nil
	}
	other, err := c.router.transportFor(req.URL)
	if err != nil {
		return nil, true, err
	}
	if other == nil || other == h {
		return nil, false, nil
	}
	// the caller's Proxy-Authorization stays off this hop (hopTransport.roundTrip)
	resp, err = other.RoundTrip(req)
	return resp, true, err
}

// withoutProxyAuthorization: req without a Proxy-Authorization of the caller's, in
// any spelling of the name (the native side keeps the caller's); req itself when it
// has none.
//
// The caller's header is for an HTTP proxy that forwards an http:// request on the
// first hop. Through a tunnel (CONNECT, SOCKS) or with no proxy it would reach the
// server, and on a redirect another host or proxy (CVE-2023-32681 in requests,
// which drops it on every redirect).
func withoutProxyAuthorization(req *http.Request) *http.Request {
	out := req
	for key := range req.Header {
		if strings.EqualFold(key, "Proxy-Authorization") {
			if out == req {
				out = req.Clone(req.Context())
			}
			delete(out.Header, key)
		}
	}
	return out
}

// safeURL: the URL without user info, query and fragment, for messages; an http(s) URL
// without a host keeps its "//" ("http://", not "http:").
func safeURL(u *url.URL) string {
	v := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	if u.Host == "" && u.Opaque == "" && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
		return u.Scheme + "://" + v.EscapedPath()
	}
	return v.String()
}
