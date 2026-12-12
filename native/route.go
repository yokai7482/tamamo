package main

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	src "github.com/bogdanfinn/tls-client/cffi_src"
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
	// Error: the route cannot carry an https:// or wss:// hop (HTTP/3 through a proxy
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

// tlsHop: a hop to an https:// URL (wss:// is no URL that a session sends: the hop
// fails on its scheme, not on the route).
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

var defaultPorts = map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443}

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
// "xn--r8jz45g.test".
func asciiName(name string) string {
	if a, err := toASCII(name); err == nil {
		return a
	}
	return name
}

// toASCII: asciiName, or an error for a name that IDNA refuses (as requests raises
// InvalidURL for it), such as one with a zero-width joiner between two letters.
func toASCII(name string) (string, error) {
	for i := 0; i < len(name); i++ {
		if name[i] >= utf8.RuneSelf {
			a, err := idna.Lookup.ToASCII(name)
			if err != nil {
				return name, fmt.Errorf("invalid host name %q: %v", name, err)
			}
			return a, nil
		}
	}
	return name, nil
}

// asciiRequest: req with the host of its URL and its Host (the :authority of HTTP/2 and
// HTTP/3, the Host header of the okhttp and urlconnection styles, a host_override) in
// the asciiName form, so the connection, SNI, the connection pools, every protocol,
// cookies and no_proxy all see one name (the transports would otherwise encode it each
// in their own way, or not at all); req itself when nothing changes, else a shallow copy.
func asciiRequest(req *http.Request) (*http.Request, error) {
	u, err := asciiURL(req.URL)
	if err != nil {
		return nil, err
	}
	host, err := asciiHostport(req.Host)
	if err != nil {
		return nil, err
	}
	if u == req.URL && host == req.Host {
		return req, nil
	}
	out := req.WithContext(req.Context())
	out.URL, out.Host = u, host
	return out, nil
}

// asciiURL: u with its host in the asciiName form; u itself when nothing changes.
func asciiURL(u *url.URL) (*url.URL, error) {
	if u == nil {
		return u, nil
	}
	host, err := asciiHostport(u.Host)
	if err != nil || host == u.Host {
		return u, err
	}
	v := *u
	v.Host = host
	return &v, nil
}

// asciiHostport: a host with an optional port ("name", "name:443", "name:") in the
// asciiName form; "" and an IPv6 literal as they are.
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
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "ws":
		scheme = "http"
	case "wss":
		scheme = "https"
	}
	p := r.Proxies[scheme]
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
	return &routeError{msg: "redirect to " + safeURL(u) + ": " + why, kind: kind}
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
	if _, ok := defaultPorts[strings.ToLower(u.Scheme)]; !ok {
		r.last = nil
		return nil, nil // ftp:// and the like: the first session refuses the scheme
	}
	proxy := r.table.proxyFor(u)
	entry, ok := r.table.Routes[proxy]
	if ok && entry.Error != "" && tlsHop(u) {
		// the route of the first hop too: an http:// request through it may be
		// redirected to https://
		return nil, newRouteError(u, "session_configuration", entry.Error)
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
		// an existing session is taken as it is: createPatchedClient would set its
		// redirect policy, which a request of its own may be using (the redirects of
		// this request run in the client of the first hop)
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

// safeURL: the URL without user info, query and fragment, for messages.
func safeURL(u *url.URL) string {
	v := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return v.String()
}
