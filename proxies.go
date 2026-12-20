package tamamo

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	"github.com/yokai7482/tamamo/native"
	"golang.org/x/text/unicode/norm"
)

// envProxy is a proxy variable of the environment: its URL and the variable's name,
// which an error about the proxy names.
type envProxy struct {
	url, name string
}

// environProxies is tamamo/_proxies.py environ_proxies: {"http" | "https" | "all" |
// "no": (value, variable name)} of an environment in the os.Environ form. The names
// are read as curl and urllib read them: any name ending in "_proxy" (in any case),
// then the lowercase ones again, which win (an empty one removes the entry);
// HTTP_PROXY in uppercase is skipped when REQUEST_METHOD is set, since in a CGI
// program it can come from a request header (httpoxy). On Windows the process's
// names are read in upper case first (config.environ), as Python reads them there.
func environProxies(env []string) map[string][2]string {
	type pair struct{ name, value string }
	pairs := make([]pair, 0, len(env))
	cgi := false
	for _, kv := range env {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || name == "" { // "=C:=C:\\" of Windows: not a variable
			continue
		}
		pairs = append(pairs, pair{name, value})
		if name == "REQUEST_METHOD" {
			cgi = true
		}
	}
	found := map[string][2]string{}
	for _, p := range pairs {
		lower := strings.ToLower(p.name)
		if p.value != "" && strings.HasSuffix(lower, "_proxy") {
			found[lower[:len(lower)-6]] = [2]string{p.value, p.name}
		}
	}
	if cgi {
		delete(found, "http")
	}
	for _, p := range pairs {
		if strings.HasSuffix(p.name, "_proxy") && p.name == strings.ToLower(p.name) {
			if p.value != "" {
				found[p.name[:len(p.name)-6]] = [2]string{p.value, p.name}
			} else {
				delete(found, p.name[:len(p.name)-6])
			}
		}
	}
	out := map[string][2]string{}
	for _, key := range []string{"http", "https", "all", "no"} {
		if v, ok := found[key]; ok {
			out[key] = v
		}
	}
	return out
}

// readEnvironment is __init__.py _environProxies: the proxy variables, checked as
// WithProxy is, and NO_PROXY, read only when one of them is set.
func readEnvironment(env []string) (map[string]envProxy, *noProxy, error) {
	found := environProxies(env)
	proxies := map[string]envProxy{}
	const hint = " (an environment variable; trust_env=False ignores it)"
	for _, scheme := range []string{"http", "https", "all"} {
		v, ok := found[scheme]
		if !ok {
			continue
		}
		value := v[0]
		if !strings.Contains(value, "://") { // a variable without a scheme names an HTTP proxy, as curl reads it
			value = "http://" + value
		}
		p, err := proxyURL(value, v[1])
		if err != nil {
			e := err.(*Error)
			e.Message += hint
			return nil, nil, e
		}
		proxies[scheme] = envProxy{url: p, name: v[1]}
	}
	rules := &noProxy{}
	if v, ok := found["no"]; ok && len(proxies) > 0 { // without a proxy variable, NO_PROXY cannot matter
		var err *Error
		if rules, err = parseNoProxy([]string{v[0]}, v[1]); err != nil {
			err.Message += hint
			return nil, nil, err
		}
	}
	return proxies, rules, nil
}

// environ is the environment a session reads (WithTrustEnv): the process's, or the
// one a test gives.
func (c *config) environ() []string {
	if c.env != nil {
		return c.env
	}
	if runtime.GOOS == "windows" {
		return upperNames(os.Environ())
	}
	return os.Environ()
}

// upperNames: the environment with its names in upper case, as Python's os.environ
// reads it on Windows (where names are case-insensitive). So there, as in Python, the
// lowercase names never win and REQUEST_METHOD drops an http_proxy too.
func upperNames(env []string) []string {
	out := make([]string, len(env))
	for i, kv := range env {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || name == "" { // "=C:=C:\\x": kept as it is
			out[i] = kv
			continue
		}
		out[i] = strings.ToUpper(name) + "=" + value
	}
	return out
}

// noProxy is tamamo/_proxies.py NoProxy: the hosts that bypass the proxy.
type noProxy struct {
	everything bool
	rules      []noProxyRule
}

type noProxyRule struct {
	net    netip.Prefix // a network, or the zero Prefix for a domain
	domain string       // a domain and its subdomains, in the noProxyHost form
	port   int          // 0: any port
}

// any is NoProxy.__bool__: "*" or at least one rule.
func (n *noProxy) any() bool { return n != nil && (n.everything || len(n.rules) > 0) }

// payload is NoProxy.payload: the rules for the engine, which routes redirect hops.
func (n *noProxy) payload() map[string]any {
	rules := []any{}
	everything := false
	if n != nil {
		everything = n.everything
		for _, r := range n.rules {
			if r.net.IsValid() {
				rules = append(rules, map[string]any{"net": r.net.String(), "port": r.port})
			} else {
				rules = append(rules, map[string]any{"domain": r.domain, "port": r.port})
			}
		}
	}
	return map[string]any{"everything": everything, "rules": rules}
}

// pySpace is Python's str.isspace, by which str.split() separates the entries:
// unicode.IsSpace and the information separators U+001C to U+001F.
func pySpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

// parseNoProxy is NoProxy(rules): each entry a comma- or space-separated list. option
// names the setting in an error ("no_proxy", or the environment variable).
func parseNoProxy(entries []string, option string) (*noProxy, *Error) {
	n := &noProxy{}
	for _, list := range entries {
		for _, entry := range strings.FieldsFunc(strings.ReplaceAll(list, ",", " "), pySpace) {
			if entry == "*" {
				n.everything = true
				continue
			}
			rule, err := parseNoProxyEntry(entry)
			if err != "" {
				return nil, configError("%s entry %s: %s", option, pyRepr(entry), err)
			}
			n.rules = append(n.rules, rule)
		}
	}
	return n, nil
}

func parseNoProxyEntry(entry string) (noProxyRule, string) {
	host, port := entry, 0
	if strings.HasPrefix(host, "[") { // [::1] or [::1]:8080 or [fe80::]/10
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return noProxyRule{}, "missing ]"
		}
		rest := host[end+1:]
		host = host[1:end]
		if strings.HasPrefix(rest, "/") {
			host += rest
		}
		if strings.HasPrefix(rest, ":") {
			p, ok := noProxyPort(rest[1:])
			if !ok {
				return noProxyRule{}, "invalid port"
			}
			port = p
		}
	} else if strings.Count(host, ":") == 1 { // host:port (one colon: not an IPv6 address)
		h, text, _ := strings.Cut(host, ":")
		p, ok := noProxyPort(text)
		if !ok {
			return noProxyRule{}, "invalid port"
		}
		host, port = h, p
	}
	if prefix, ok := ipNetwork(host); ok {
		return noProxyRule{net: prefix, port: port}, ""
	}
	if !isASCII(host) { // full-width digits read as a URL's host is: １２７.0.0.1 is 127.0.0.1
		address, bits, slash := strings.Cut(host, "/")
		text := noProxyHost(mapDots(address))
		if slash {
			text += "/" + norm.NFKC.String(bits)
		}
		if prefix, ok := ipNetwork(text); ok {
			return noProxyRule{net: prefix, port: port}, ""
		}
	}
	if strings.Contains(host, "/") { // no host name has one: a network that does not parse
		return noProxyRule{}, "invalid network; write it as address/prefix, such as 10.0.0.0/8"
	}
	domain := noProxyHost(strings.TrimLeft(strings.TrimLeft(mapDots(host), "*"), "."))
	if domain == "" {
		return noProxyRule{}, "no host"
	}
	return noProxyRule{domain: domain, port: port}, ""
}

// noProxyPort is _port: "" (any port, "localhost:" as curl reads it) or 1-65535.
func noProxyPort(text string) (int, bool) {
	if text == "" {
		return 0, true
	}
	for _, c := range text {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// ipNetwork is ipaddress.ip_network(text, strict=False) as NoProxy reads it: an address
// (with a zone, which matching ignores) and an optional prefix length, or for IPv4 a
// netmask or hostmask; the prefix holds the network address without the zone.
func ipNetwork(text string) (netip.Prefix, bool) {
	address, bits, slash := strings.Cut(text, "/")
	addr, err := netip.ParseAddr(address)
	if err != nil || strings.Contains(bits, "/") {
		return netip.Prefix{}, false
	}
	addr = addr.WithZone("")
	n := addr.BitLen()
	if slash {
		var ok bool
		if n, ok = prefixLength(bits, addr.Is4()); !ok || n > addr.BitLen() {
			return netip.Prefix{}, false
		}
	}
	prefix, err := addr.Prefix(n)
	return prefix, err == nil
}

// prefixLength: decimal digits, or (IPv4) a netmask such as 255.0.0.0 or a hostmask
// such as 0.255.255.255.
func prefixLength(text string, v4 bool) (int, bool) {
	digits := text != ""
	for _, c := range text {
		if c < '0' || c > '9' {
			digits = false
		}
	}
	if digits {
		n, err := strconv.Atoi(text)
		return n, err == nil
	}
	if !v4 {
		return 0, false
	}
	mask, err := netip.ParseAddr(text)
	if err != nil || !mask.Is4() {
		return 0, false
	}
	b := mask.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	ones := func(m uint32) (int, bool) { // leading ones, then zeros only
		n := 0
		for n < 32 && m&(1<<(31-n)) != 0 {
			n++
		}
		return n, n == 32 || m<<n == 0
	}
	if n, ok := ones(v); ok {
		return n, true
	}
	if n, ok := ones(^v); ok {
		return n, true
	}
	return 0, false
}

var defaultPorts = map[string]int{"http": 80, "https": 443, "ws": 80, "wss": 443}

// matches is NoProxy.matches for a request URL.
func (n *noProxy) matches(u *url.URL) bool {
	if n == nil || u == nil {
		return false
	}
	if n.everything {
		return true
	}
	if len(n.rules) == 0 {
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
	before, _, _ := strings.Cut(name, "%")
	addr, addrErr := netip.ParseAddr(noProxyHost(before))
	for _, rule := range n.rules {
		if rule.port != 0 && rule.port != port {
			continue
		}
		if rule.net.IsValid() {
			// a prefix holds addresses of its own family: ::ffff:10.0.0.1 is not in 10.0.0.0/8
			if addrErr == nil && rule.net.Contains(addr.WithZone("")) {
				return true
			}
		} else if addrErr != nil && (host == rule.domain || strings.HasSuffix(host, "."+rule.domain)) {
			return true
		}
	}
	return false
}

// noProxyHost is tamamo/_proxies.py no_proxy_host: a host name in lower case without
// trailing dots; a name that is not ASCII in the IDNA form the connection uses (the
// engine's own function, which matches the redirect hops).
func noProxyHost(host string) string {
	if isASCII(host) {
		return strings.TrimRight(strings.ToLower(host), ".")
	}
	data, _ := json.Marshal(host)
	if h, ok := native.Host(data)["host"].(string); ok {
		return h
	}
	return strings.ToLower(host)
}

// mapDots maps the dots that IDNA reads as label separators to ".".
func mapDots(s string) string {
	return strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").Replace(s)
}

// pyRepr is Python's repr() of a str as an error message shows it: in single quotes
// unless it holds a single quote and no double quote.
func pyRepr(s string) string {
	quote := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = `"`
	}
	var b strings.Builder
	b.WriteString(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case string(r) == quote:
			b.WriteString(`\` + quote)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString(quote)
	return b.String()
}

// okhttpURL is _httpUrl: the URL as okhttp's HttpUrl holds it, an IPv4-mapped address
// ([::ffff:7f00:1]) as its IPv4 address; an address with a zone stays as it is.
func okhttpURL(u *url.URL) *url.URL {
	if !strings.HasPrefix(u.Host, "[") {
		return u
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || addr.Zone() != "" || !addr.Is4In6() {
		return u
	}
	c := *u
	c.Host = addr.Unmap().String()
	if p := u.Port(); p != "" || strings.HasSuffix(u.Host, ":") {
		c.Host += ":" + p
	}
	return &c
}

// route is Session._route: the proxy of a request to u ("" = direct) and the
// environment variable it comes from (or ""): the session's proxy, else the
// environment's for the URL's scheme, unless no_proxy names the host.
func (s *Session) route(u *url.URL) (proxy, source string) {
	if s.style == "okhttp" {
		u = okhttpURL(u)
	}
	chosen := s.proxy
	if chosen == "" && len(s.envProxies) > 0 {
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "ws":
			scheme = "http"
		case "wss":
			scheme = "https"
		}
		e, ok := s.envProxies[scheme]
		if !ok {
			e, ok = s.envProxies["all"]
		}
		if ok {
			chosen, source = e.url, e.name
		}
	}
	if chosen != "" && s.noProxy.any() && s.noProxy.matches(u) {
		return "", ""
	}
	if chosen == "" {
		source = ""
	}
	return chosen, source
}

// sessionIdFor is _sessionIdFor: the engine session of a route. The session's own
// route is the session; another (an environment proxy, or direct when no_proxy names
// the host) gets a session of its own, which Close closes too.
func (s *Session) sessionIDFor(route string) string {
	if route == s.proxy {
		return s.id
	}
	key := route
	if key == "" {
		key = "None" // Python hashes str(None)
	}
	id := derivedSessionID(s.id, key)
	s.derived.Store(id, struct{}{})
	return id
}
