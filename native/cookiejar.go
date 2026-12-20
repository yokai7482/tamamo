package native

// Per-request RFC 6265 cookie jar.
//
// The Python CookieJar is the single source of truth. Every native call gets a
// fresh jar seeded with the Python snapshot; hopTransport attaches matching
// cookies to each hop (redirects included) and stores Set-Cookie answers in it;
// the call returns only the changes ("jarDelta"), which Python merges.
//
// This replaces tls-client's session jar, which keys cookies by the last two
// host labels and returns every cookie under that key regardless of Domain,
// Path, Secure or host-only scope (a Secure cookie from https://a.example.com
// would go to http://b.example.com), and which would keep cookies the Python side
// had already removed. A per-request jar also keeps concurrent requests of one
// session from overwriting each other's cookie state.

import (
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"golang.org/x/net/publicsuffix"
)

// seedCookie is one cookie of the Python snapshot ("jar" payload field).
type seedCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	Secure   bool    `json:"secure"`
	HttpOnly bool    `json:"httpOnly"`
	HostOnly bool    `json:"hostOnly"`
	SameSite string  `json:"sameSite"`
}

type jarEntry struct {
	name, value, domain, path string
	expires                   time.Time // zero: session cookie
	secure, httpOnly          bool
	hostOnly                  bool
	anyHost                   bool // Python cookie without a domain: sent to every host (requests semantics)
	sameSite                  string
	created                   time.Time
	seq                       uint64
}

// cookieKey: the identity of a cookie (RFC 6265 5.3 step 11), with the parts apart: a
// path or name can have ";" in it ("/a;b"), so no separator can join them.
type cookieKey struct{ domain, path, name string }

func (e *jarEntry) key() cookieKey { return cookieKey{e.domain, e.path, e.name} }

type requestJar struct {
	mu      sync.Mutex
	entries map[cookieKey]*jarEntry
	changed map[cookieKey]*jarEntry // nil value: deleted
	seq     uint64
	httpUrl bool // header_style="okhttp": domains as okhttp's Cookie holds them (domainName)
	// aliases: the keys of the Python cookies that seed read as another key (a domain
	// that domainName rewrites). A cookie that the server sets or deletes under that key
	// replaces or deletes all of them, even when two of them were one entry here or
	// override took it out
	aliases map[cookieKey][]cookieKey
}

func newRequestJar() *requestJar {
	return &requestJar{entries: map[cookieKey]*jarEntry{}, changed: map[cookieKey]*jarEntry{},
		aliases: map[cookieKey][]cookieKey{}}
}

// normalizeDomain, canonicalHost: names in the form that the connection uses (asciiName),
// so a cookie for "bücher.example" (or "BÜCHER.example" in a Domain attribute, as Chrome
// and okhttp take it) is one for "xn--bcher-kva.example" (as in Go's cookiejar), and an
// IPv6 address in its short form, so one for "0:0:0:0:0:0:0:1" is one for "::1" (as the
// Python jar stores it). A domain can have the address in brackets, as a URL has it
// ("Domain=[::1]", which Chrome and okhttp take; "[fe80::1%25eth0]" with the zone escaped);
// one that is not an address ("[foo]") stays as it is and so matches no host.
func normalizeDomain(d string) string {
	d = strings.TrimPrefix(strings.TrimSpace(d), ".")
	if strings.HasPrefix(d, "[") && strings.HasSuffix(d, "]") {
		u, err := url.Parse("http://" + d + "/")
		if err == nil && u.User == nil && u.Port() == "" && u.Path == "/" && u.RawQuery == "" && u.Fragment == "" {
			d = u.Hostname()
		}
	}
	return canonicalName(d)
}

// domainName: normalizeDomain, and in the okhttp style an IPv4-mapped address as its IPv4
// address, as okhttp's Cookie holds the domain (Cookie.parse and Builder.domain:
// toCanonicalHost) and as the URL of such a request has it (httpUrlRequest): there a
// cookie of "::ffff:127.0.0.1" is one of "127.0.0.1", and so is Domain=[::ffff:7f00:1].
// An address with a zone stays as it is, as in HttpUrlHost.
func (j *requestJar) domainName(d string) string {
	d = normalizeDomain(d)
	if j.httpUrl {
		if a, err := netip.ParseAddr(d); err == nil && a.Is4In6() && a.Zone() == "" {
			return a.Unmap().String()
		}
	}
	return d
}

// isAddress: host is an IP address (an IPv6 one with a zone too).
func isAddress(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

func canonicalHost(u *url.URL) string {
	return canonicalName(u.Hostname())
}

// canonicalName: h in lower case (an IPv6 address in its short form, its zone, an
// interface name, as it is), in the asciiName form, without a dot at the end.
func canonicalName(h string) string {
	if strings.Contains(h, ":") {
		if a, err := netip.ParseAddr(h); err == nil {
			return a.String()
		}
	}
	return strings.ToLower(strings.TrimSuffix(asciiName(h), "."))
}

// endsInDot: a Domain attribute that ends with a dot, and whether in a form that IDNA
// maps to one ("example.com。", U+3002, U+FF0E, U+FF61). okhttp ignores
// "example.com." (parseDomain refuses it), so the cookie is host-only, and drops a
// cookie with the other form: IDN makes "example.com." of it, which does not match the
// host. Chrome and Go's cookiejar drop both. Without the dot it would be a domain
// cookie, sent to the subdomains.
func endsInDot(d string) (dot, idn bool) {
	d = strings.TrimSpace(d)
	if strings.HasSuffix(d, ".") {
		return true, false
	}
	if strings.HasSuffix(asciiName(strings.TrimPrefix(d, ".")), ".") { // ".a.example。" too
		return true, true
	}
	return false, false
}

// seed adds the Python snapshot without recording changes.
func (j *requestJar) seed(cookies []seedCookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, c := range cookies {
		if c.Name == "" {
			continue
		}
		if c.Path == "" {
			c.Path = "/"
		} else if !strings.HasPrefix(c.Path, "/") {
			continue // a path that no request path matches, as the Python jar reads it (for_url)
		}
		e := &jarEntry{name: c.Name, value: c.Value, domain: j.domainName(c.Domain), path: c.Path,
			secure: c.Secure, httpOnly: c.HttpOnly, hostOnly: c.HostOnly, sameSite: c.SameSite, created: now}
		// two Python cookies of one key (127.0.0.1 and ::ffff:127.0.0.1 in the okhttp
		// style): the later one in the jar, the one set last, is sent
		if py := (cookieKey{normalizeDomain(c.Domain), c.Path, c.Name}); py != e.key() && !slices.Contains(j.aliases[e.key()], py) {
			j.aliases[e.key()] = append(j.aliases[e.key()], py)
		}
		if e.domain == "" {
			e.anyHost, e.hostOnly = true, false
		}
		if c.Expires > 0 {
			e.expires = time.Unix(0, int64(c.Expires*1e9))
			if !e.expires.After(now) {
				continue
			}
		}
		j.seq++
		e.seq = j.seq
		j.entries[e.key()] = e
	}
}

// override applies explicit per-request cookies (cookies= kwarg): they replace
// every same-name jar cookie for this URL and are not reported back unless the
// server sets them.
func (j *requestJar) override(u *url.URL, pairs map[string]string) {
	if u == nil || len(pairs) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	host := canonicalHost(u)
	for k, e := range j.entries {
		if _, ok := pairs[e.name]; ok && e.matchesHost(host) {
			delete(j.entries, k)
		}
	}
	names := make([]string, 0, len(pairs))
	for name := range pairs {
		names = append(names, name)
	}
	sort.Strings(names)
	now := time.Now()
	for _, name := range names {
		j.seq++
		e := &jarEntry{name: name, value: pairs[name], domain: host, path: "/", hostOnly: true, created: now, seq: j.seq}
		j.entries[e.key()] = e
	}
}

func (e *jarEntry) matchesHost(host string) bool {
	switch {
	case e.anyHost:
		return true
	case e.hostOnly:
		return host == e.domain
	default:
		return domainMatch(host, e.domain)
	}
}

// domainMatch: RFC 6265 5.1.3 (an IP address only matches itself).
func domainMatch(host, domain string) bool {
	if host == domain {
		return true
	}
	if isAddress(host) {
		return false
	}
	return strings.HasSuffix(host, "."+domain)
}

// isPublicSuffix: d is an ICANN or private public suffix (Mozilla list as
// embedded in x/net, same as net/http/cookiejar). Unknown TLDs count as one.
func isPublicSuffix(d string) bool {
	ps, _ := publicsuffix.PublicSuffix(d)
	return ps == d
}

// pathMatch: RFC 6265 5.1.4.
func pathMatch(reqPath, cookiePath string) bool {
	if reqPath == "" {
		reqPath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasPrefix(reqPath, cookiePath) {
		return strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/'
	}
	return false
}

// defaultPath: RFC 6265 5.1.4.
func defaultPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" || p[0] != '/' {
		return "/"
	}
	i := strings.LastIndex(p, "/")
	if i == 0 {
		return "/"
	}
	return p[:i]
}

func secureScheme(u *url.URL) bool {
	s := strings.ToLower(u.Scheme)
	return s == "https" || s == "wss"
}

// Cookies: RFC 6265 5.4 selection and order (longer paths first, then older).
func (j *requestJar) Cookies(u *url.URL) []*http.Cookie {
	if u == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	host, now := canonicalHost(u), time.Now()
	reqPath := u.EscapedPath()
	var selected []*jarEntry
	for k, e := range j.entries {
		if !e.expires.IsZero() && !e.expires.After(now) {
			delete(j.entries, k)
			continue
		}
		if !e.matchesHost(host) || !pathMatch(reqPath, e.path) || (e.secure && !secureScheme(u)) {
			continue
		}
		selected = append(selected, e)
	}
	sort.Slice(selected, func(a, b int) bool {
		if len(selected[a].path) != len(selected[b].path) {
			return len(selected[a].path) > len(selected[b].path)
		}
		return selected[a].seq < selected[b].seq
	})
	scoped := map[string]bool{}
	for _, e := range selected {
		if !e.anyHost {
			scoped[e.name] = true
		}
	}
	out := make([]*http.Cookie, 0, len(selected))
	for _, e := range selected {
		if e.anyHost && scoped[e.name] {
			continue // a domainless jar entry never shadows a host/domain-scoped one
		}
		out = append(out, &http.Cookie{Name: e.name, Value: e.value})
	}
	return out
}

// SetCookies: RFC 6265 5.3 storage model for response cookies of u.
func (j *requestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u == nil || len(cookies) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	host, now := canonicalHost(u), time.Now()
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		e := &jarEntry{name: c.Name, value: c.Value, secure: c.Secure, httpOnly: c.HttpOnly, created: now}
		switch c.SameSite {
		case http.SameSiteLaxMode:
			e.sameSite = "Lax"
		case http.SameSiteStrictMode:
			e.sameSite = "Strict"
		case http.SameSiteNoneMode:
			e.sameSite = "None"
		}
		dot, idnDot := endsInDot(c.Domain)
		if idnDot {
			continue
		}
		if d := j.domainName(c.Domain); d != "" && !dot {
			if !domainMatch(host, d) {
				continue // a host may not set cookies for an unrelated domain
			}
			if isAddress(host) {
				// Domain=<own IP>: still host-only. Chrome takes only the form of the
				// URL ("127.0.0.1", "[::1]"); okhttp, and so the jar, any form of the
				// address ("::1", "[0:0:0:0:0:0:0:1]")
				e.domain, e.hostOnly = host, true
			} else if isPublicSuffix(d) {
				// RFC 6265 5.3 step 5: Domain=com / co.uk / github.io would reach every
				// site under that suffix; only the suffix host itself keeps it, host-only
				if d != host {
					continue
				}
				e.domain, e.hostOnly = host, true
			} else {
				e.domain = d
			}
		} else {
			e.domain, e.hostOnly = host, true
		}
		if c.Path != "" && strings.HasPrefix(c.Path, "/") {
			e.path = c.Path
		} else {
			e.path = defaultPath(u)
		}
		// a Secure cookie from an http:// origin is stored (like Go's cookiejar and
		// requests do) but, as every Secure cookie, only ever sent over https
		remove := false
		switch {
		case c.MaxAge < 0:
			remove = true
		case c.MaxAge > 0:
			e.expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		case !c.Expires.IsZero():
			e.expires = c.Expires
			remove = !c.Expires.After(now)
		}
		k := e.key()
		for _, py := range j.aliases[k] {
			j.changed[py] = nil // never a key of this jar: no entry has its domain
		}
		if old, ok := j.entries[k]; ok {
			e.created, e.seq = old.created, old.seq
		} else {
			j.seq++
			e.seq = j.seq
		}
		if remove {
			delete(j.entries, k)
			j.changed[k] = nil
			continue
		}
		j.entries[k] = e
		j.changed[k] = e
	}
}

// delta: the cookies the server set or deleted during this call.
func (j *requestJar) delta() []map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	keys := make([]cookieKey, 0, len(j.changed))
	for k := range j.changed {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		x, y := keys[a], keys[b]
		if x.domain != y.domain {
			return x.domain < y.domain
		}
		if x.path != y.path {
			return x.path < y.path
		}
		return x.name < y.name
	})
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		e := j.changed[k]
		if e == nil {
			out = append(out, map[string]any{"domain": k.domain, "path": k.path, "name": k.name, "deleted": true})
			continue
		}
		item := map[string]any{"name": e.name, "value": e.value, "domain": e.domain, "path": e.path,
			"secure": e.secure, "httpOnly": e.httpOnly, "hostOnly": e.hostOnly}
		if !e.expires.IsZero() {
			item["expires"] = float64(e.expires.UnixNano()) / 1e9
		}
		if e.sameSite != "" {
			item["sameSite"] = e.sameSite
		}
		out = append(out, item)
	}
	return out
}

// valuesFor: name -> value of the cookies that would be sent to u (Response.cookies).
func (j *requestJar) valuesFor(u *url.URL) map[string]string {
	out := map[string]string{}
	for _, c := range j.Cookies(u) {
		if _, ok := out[c.Name]; !ok {
			out[c.Name] = c.Value
		}
	}
	return out
}
