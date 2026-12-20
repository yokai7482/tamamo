package tamamo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"weak"

	"github.com/yokai7482/tamamo/native"
)

// Cookie is one cookie of a session's jar with every attribute (Python: JarCookie).
type Cookie struct {
	Name  string
	Value string
	// Domain is the host the cookie belongs to, in lower case and IDNA form, without
	// a leading dot; "" is a cookie for every host.
	Domain string
	Path   string // "/" when not set
	// Expires is the expiry; the zero Time is a session cookie.
	Expires  time.Time
	Secure   bool
	HTTPOnly bool
	// HostOnly: the cookie is sent to exactly Domain, not to its subdomains.
	HostOnly bool
	SameSite string // "Lax", "Strict", "None" or ""
}

func (c jarCookie) public() Cookie {
	out := Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure,
		HTTPOnly: c.HTTPOnly, HostOnly: c.HostOnly, SameSite: c.SameSite}
	if c.Expires != 0 {
		out.Expires = unixTime(c.Expires)
	}
	return out
}

func unixTime(seconds float64) time.Time {
	whole, frac := math.Modf(seconds)
	return time.Unix(int64(whole), int64(math.Round(frac*1e9)))
}

func unixSeconds(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

// set is CookieJar._set with a normalized domain. A cookie without a domain updates
// the most specific cookie of its name and path in place (its value, and its expiry
// when expiresGiven), as jar["sid"] = "x" does in Python.
func (j *cookieJar) set(c jarCookie, expiresGiven bool) {
	if c.Path == "" {
		c.Path = "/"
	}
	c.HostOnly = c.HostOnly && c.Domain != ""
	j.mu.Lock()
	defer j.mu.Unlock()
	if c.Domain == "" {
		target := -1
		for i, old := range j.items {
			if old.Name == c.Name && old.Path == c.Path && (target < 0 || len(old.Domain) > len(j.items[target].Domain)) {
				target = i
			}
		}
		if target >= 0 {
			j.items[target].Value = c.Value
			if expiresGiven {
				j.items[target].Expires = c.Expires
			}
			return
		}
	}
	j.remove(c.Name, c.Domain, c.Path)
	j.items = append(j.items, c)
}

// remove drops the cookie of name, domain and path; the caller holds mu.
func (j *cookieJar) remove(name, domain, path string) {
	kept := j.items[:0]
	for _, old := range j.items {
		if !(old.Name == name && old.Domain == domain && old.Path == path) {
			kept = append(kept, old)
		}
	}
	j.items = kept
}

func (j *cookieJar) all() []jarCookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]jarCookie(nil), j.items...)
}

// AllCookies returns every cookie of the jar, the expired ones included, in the order
// they were set (Python: list(session.cookies)).
func (s *Session) AllCookies() []Cookie {
	items := s.jar.all()
	out := make([]Cookie, len(items))
	for i, c := range items {
		out[i] = c.public()
	}
	return out
}

// Cookies returns the cookies a request to u sends, in RFC 6265 order (longer path
// first, then older): domain or host-only match, path match, Secure only over https,
// not expired (Python: session.cookies.for_url). With SetCookies it makes the session
// an http.CookieJar.
func (s *Session) Cookies(u *url.URL) []*http.Cookie {
	if u == nil {
		return nil
	}
	host := cookieHost(u.Hostname())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	scheme := strings.ToLower(u.Scheme)
	secure := scheme == "https" || scheme == "wss"
	now := float64(time.Now().UnixNano()) / 1e9
	type pick struct {
		index int
		c     jarCookie
	}
	var chosen []pick
	scoped := map[string]bool{}
	for i, c := range s.jar.all() {
		if c.Expires != 0 && c.Expires <= now || c.Secure && !secure || !c.matches(host) || !pathMatch(path, c.Path) {
			continue
		}
		chosen = append(chosen, pick{i, c})
		if c.Domain != "" {
			scoped[c.Name] = true
		}
	}
	kept := chosen[:0]
	for _, p := range chosen { // a cookie of a domain shadows a domainless one of its name
		if p.c.Domain != "" || !scoped[p.c.Name] {
			kept = append(kept, p)
		}
	}
	sort.SliceStable(kept, func(a, b int) bool { return len(kept[a].c.Path) > len(kept[b].c.Path) })
	out := make([]*http.Cookie, len(kept))
	for i, p := range kept {
		out[i] = p.c.httpCookie()
	}
	s.echo.asked(u, out)
	return out
}

func (c jarCookie) httpCookie() *http.Cookie {
	h := &http.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure,
		HttpOnly: c.HTTPOnly}
	if c.Expires != 0 {
		h.Expires = unixTime(c.Expires)
	}
	switch c.SameSite {
	case "Lax":
		h.SameSite = http.SameSiteLaxMode
	case "Strict":
		h.SameSite = http.SameSiteStrictMode
	case "None":
		h.SameSite = http.SameSiteNoneMode
	}
	return h
}

// matches is JarCookie.matches.
func (c jarCookie) matches(host string) bool {
	if c.Domain == "" {
		return true
	}
	if c.HostOnly {
		return host == c.Domain
	}
	return domainMatch(host, c.Domain)
}

// domainMatch is RFC 6265 5.1.3 (an IP address only matches itself).
func domainMatch(host, domain string) bool {
	if host == domain {
		return true
	}
	_, err := netip.ParseAddr(host)
	return err != nil && strings.HasSuffix(host, "."+domain)
}

// pathMatch is RFC 6265 5.1.4.
func pathMatch(requestPath, cookiePath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if requestPath == "" {
		requestPath = "/"
	}
	if requestPath == cookiePath {
		return true
	}
	if strings.HasPrefix(requestPath, cookiePath) {
		return strings.HasSuffix(cookiePath, "/") || requestPath[len(cookiePath)] == '/'
	}
	return false
}

// cookieHost is the host of a request URL as the jar matches it (_asciiHost): an IPv6
// address in its short form, a name that is not ASCII in IDNA form, in lower case,
// without trailing dots.
func cookieHost(host string) string {
	if strings.Contains(host, ":") {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			return addr.String()
		}
	}
	return strings.TrimRight(noProxyHost(host), ".")
}

// SetCookies stores cookies as if a response to u had set them (http.CookieJar), with
// the rules of the engine's jar for the cookies of a response (RFC 6265 5.3): a
// cookie with a Domain attribute is a domain cookie, refused unless u's host is in
// the domain, and one whose Domain is a public suffix ("com", "co.uk", "github.io")
// is refused unless u's host is that suffix (it is then host-only); one without
// Domain is a host-only cookie of u's host; a missing Path is the default path of u;
// MaxAge < 0 or an Expires in the past deletes the cookie.
//
// The session stores the cookies of its responses itself: an http.Client with
// Jar: s (Session.Client leaves Jar nil) neither sends the jar's cookies twice nor
// stores a response's cookies again, under the URL of its first request.
func (s *Session) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if u == nil {
		return
	}
	if s.echo.stored(u) {
		return // an http.Client's Jar storing the cookies of a response of the session
	}
	var delta []jarChange
	if err := remarshalSlice(native.ResponseCookies(u, cookies, s.style == "okhttp"), &delta); err != nil {
		return
	}
	s.jar.apply(delta)
}

// remarshalSlice converts the engine's list of objects into v.
func remarshalSlice(items []map[string]any, v any) error {
	data, err := json.Marshal(items)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// clientJar recognizes an http.Client whose Jar is the session it sends through
// (http.Client{Transport: s, Jar: s}). Such a client asks Jar.Cookies(u) for the
// cookies of a request's URL (u: a copy with the request's Host), adds them to the
// request's Cookie header and, after RoundTrip, hands the response's cookies to
// Jar.SetCookies(u, ...) with the same *url.URL. The session sends its jar's cookies
// and stores its responses' cookies itself, so Do removes the cookies the client
// added, and SetCookies ignores the client's call for the response (which would also
// store the cookies of a redirect's target under the first URL). Entries are keyed
// by weak pointers and go away with their URL.
type clientJar struct {
	mu sync.Mutex
	m  map[weak.Pointer[url.URL]]*jarEcho
}

type jarEcho struct {
	url    string // u.String()
	header string // the Cookie header value that Request.AddCookie makes of Cookies(u)
	sent   bool   // Do sent a request of this URL: SetCookies(u) of its response is a repeat
}

// asked records that Cookies(u) returned cookies.
func (j *clientJar) asked(u *url.URL, cookies []*http.Cookie) {
	r := &http.Request{Header: http.Header{}}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	key := weak.Make(u)
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.m == nil {
		j.m = map[weak.Pointer[url.URL]]*jarEcho{}
	}
	if _, ok := j.m[key]; !ok {
		runtime.AddCleanup(u, func(k weak.Pointer[url.URL]) {
			j.mu.Lock()
			delete(j.m, k)
			j.mu.Unlock()
		}, key)
	}
	j.m[key] = &jarEcho{url: u.String(), header: r.Header.Get("Cookie")}
}

// request: the request without the jar's cookies that an http.Client added after
// Cookies of its URL (a copy; req itself is not changed).
func (j *clientJar) request(req *http.Request) *http.Request {
	if req.URL == nil {
		return req
	}
	j.mu.Lock()
	if len(j.m) == 0 {
		j.mu.Unlock()
		return req
	}
	u := req.URL
	if req.Host != "" { // as http.Client makes the URL it asks the jar for
		c := *u
		c.Host = req.Host
		u = &c
	}
	key := u.String()
	values := req.Header.Values("Cookie")
	last := ""
	if len(values) > 0 {
		last = values[len(values)-1]
	}
	var found *jarEcho
	for _, e := range j.m {
		if e.sent || e.url != key {
			continue
		}
		if e.header == "" || last == e.header || strings.HasSuffix(last, "; "+e.header) {
			found = e
			break
		}
	}
	if found == nil {
		j.mu.Unlock()
		return req
	}
	found.sent = true
	header := found.header
	j.mu.Unlock()
	if header == "" {
		return req
	}
	r := *req
	r.Header = req.Header.Clone()
	values = append([]string(nil), values[:len(values)-1]...)
	if rest := strings.TrimSuffix(last, header); rest != "" {
		values = append(values, strings.TrimSuffix(rest, "; "))
	}
	if len(values) == 0 {
		r.Header.Del("Cookie")
	} else {
		r.Header["Cookie"] = values
	}
	return &r
}

// stored: SetCookies(u) is an http.Client storing the cookies of a response that Do
// already stored.
func (j *clientJar) stored(u *url.URL) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	key := weak.Make(u)
	e := j.m[key]
	if e == nil {
		return false
	}
	if !e.sent {
		// two clients' requests of one URL at once: Do took the other's entry, which
		// is the same; this one stays for the other request
		for k, o := range j.m {
			if o.sent && o.url == e.url {
				key = k
				break
			}
		}
		if key == weak.Make(u) {
			return false
		}
	}
	delete(j.m, key)
	return true
}

// SetCookie adds a cookie, or replaces the one of its name, domain and path (Python:
// session.cookies.set). Its Domain is normalized as the jar stores domains (no
// leading dot, lower case, IDNA, an IPv6 address without brackets); one that names no
// host is an error. A cookie without a Domain updates the value (and a non-zero
// Expires) of the most specific cookie of its name and path when there is one.
func (s *Session) SetCookie(c Cookie) error {
	if c.Name == "" {
		return errors.New("tamamo: a cookie needs a name")
	}
	domain, err := normalizeDomain(c.Domain)
	if err != nil {
		return err
	}
	s.jar.set(jarCookie{Name: c.Name, Value: c.Value, Domain: domain, Path: c.Path, Expires: unixSeconds(c.Expires),
		Secure: c.Secure, HTTPOnly: c.HTTPOnly, HostOnly: c.HostOnly, SameSite: c.SameSite}, !c.Expires.IsZero())
	return nil
}

// ClearCookies removes every cookie of the jar (Python: session.cookies.clear()).
func (s *Session) ClearCookies() {
	s.jar.mu.Lock()
	s.jar.items = nil
	s.jar.mu.Unlock()
}

// cookieFile is the JSON form of a cookie (Python: CookieJar.export()): the format of
// the browser extensions, which Python's load_file reads back as is.
type cookieFile struct {
	Name           string   `json:"name"`
	Value          string   `json:"value"`
	Domain         string   `json:"domain"`
	Path           string   `json:"path"`
	ExpirationDate *float64 `json:"expirationDate"`
	Secure         bool     `json:"secure"`
	HTTPOnly       bool     `json:"httpOnly"`
	SameSite       *string  `json:"sameSite"`
	HostOnly       bool     `json:"hostOnly"`
}

const netscapeHeader = "# Netscape HTTP Cookie File\n" +
	"# https://curl.se/docs/http-cookies.html\n" +
	"# Written by tamamo. Fields: domain, include subdomains, path, secure, expires, name, value\n\n"

// SaveCookies writes the cookies that have not expired to a file, as Python's
// session.cookies.save(path) does: a path ending in ".txt" is Netscape cookies.txt
// (curl, wget, yt-dlp; it has no SameSite and no cookies without a domain), anything
// else the JSON list of the browser extensions. The file is replaced atomically.
func (s *Session) SaveCookies(path string) error {
	var data []byte
	if strings.HasSuffix(strings.ToLower(path), ".txt") {
		data = []byte(s.exportNetscape())
	} else {
		var err error
		if data, err = s.exportJSON(); err != nil {
			return err
		}
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cookies-")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

func (s *Session) liveCookies() []jarCookie {
	now := float64(time.Now().UnixNano()) / 1e9
	var out []jarCookie
	for _, c := range s.jar.all() {
		if c.Expires == 0 || c.Expires > now {
			out = append(out, c)
		}
	}
	return out
}

func (s *Session) exportJSON() ([]byte, error) {
	list := []cookieFile{}
	for _, c := range s.liveCookies() {
		f := cookieFile{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure,
			HTTPOnly: c.HTTPOnly, HostOnly: c.HostOnly}
		if c.Expires != 0 {
			e := c.Expires
			f.ExpirationDate = &e
		}
		if c.SameSite != "" {
			v := c.SameSite
			f.SameSite = &v
		}
		list = append(list, f)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(list); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (s *Session) exportNetscape() string {
	var b strings.Builder
	b.WriteString(netscapeHeader)
	for _, c := range s.liveCookies() {
		if c.Domain == "" || c.Name == "" || strings.ContainsAny(c.Name+c.Value+c.Path, "\t\r\n") {
			continue
		}
		domain := c.Domain // curl writes domain cookies with a leading dot, host-only ones without
		if _, err := netip.ParseAddr(domain); err != nil && !c.HostOnly {
			domain = "." + domain
		}
		if c.HTTPOnly {
			domain = "#HttpOnly_" + domain
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		expires := "0"
		if c.Expires != 0 {
			expires = strconv.FormatInt(int64(c.Expires), 10)
		}
		fields := []string{domain, flagText(!c.HostOnly), path, flagText(c.Secure), expires, c.Name, c.Value}
		b.WriteString(strings.Join(fields, "\t") + "\n")
	}
	return b.String()
}

func flagText(on bool) string {
	if on {
		return "TRUE"
	}
	return "FALSE"
}

// LoadCookies adds the cookies of a file, as Python's session.cookies.load_file(path)
// does: one written by SaveCookies or Python's save, a browser extension
// (Cookie-Editor, EditThisCookie, Get cookies.txt), Playwright, Selenium, curl or
// yt-dlp. The format is recognized by the content: JSON (a list, {"cookies": [...]}
// or a name -> value object) or Netscape cookies.txt. A cookie whose domain names no
// host is an error, and then no cookie is added.
func (s *Session) LoadCookies(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	text := strings.TrimPrefix(string(raw), "\ufeff")
	var items []cookieItem
	if t := strings.TrimLeft(text, "\ufeff \t\r\n"); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		items, err = parseCookieJSON(text)
	} else {
		items, err = parseNetscape(text)
	}
	if err != nil {
		return err
	}
	for i := range items { // every domain first: a domain that names no host adds no cookie
		if items[i].c.Domain == "" {
			continue
		}
		d, err := normalizeDomain(items[i].c.Domain)
		if err != nil {
			return fmt.Errorf("tamamo: the cookie %s: %s", pyRepr(items[i].c.Name),
				strings.TrimPrefix(err.Error(), "tamamo: "))
		}
		items[i].c.Domain = d
	}
	for _, it := range items {
		s.jar.set(it.c, it.c.Expires != 0)
	}
	return nil
}

// cookieItem is a cookie read from a file, before its domain is normalized.
type cookieItem struct{ c jarCookie }

// parseNetscape is _parseNetscape: cookies.txt of curl, wget, yt-dlp and the "Get
// cookies.txt" extensions.
func parseNetscape(text string) ([]cookieItem, error) {
	var items []cookieItem
	for number, raw := range pySplitLines(strings.TrimLeft(text, "\ufeff")) {
		line, httpOnly := strings.TrimRight(raw, "\r\n"), false
		if strings.HasPrefix(line, "#HttpOnly_") {
			line, httpOnly = line[len("#HttpOnly_"):], true
		} else if strings.TrimFunc(line, pySpace) == "" || strings.HasPrefix(strings.TrimLeftFunc(line, pySpace), "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 6 && len(parts) != 7 {
			parts = pySplitN(line, 6)
		}
		if len(parts) == 6 {
			parts = append(parts, "")
		}
		if len(parts) != 7 {
			return nil, fmt.Errorf("tamamo: line %d: not a Netscape cookie line (7 tab-separated fields): %s",
				number+1, pyRepr(raw))
		}
		expires := strings.TrimFunc(parts[4], pySpace)
		if expires != "" && !isDigits(strings.TrimLeft(expires, "-")) {
			return nil, fmt.Errorf("tamamo: line %d: expires must be a Unix time, got %s", number+1, pyRepr(parts[4]))
		}
		c := jarCookie{Name: parts[5], Value: parts[6], Domain: strings.TrimFunc(parts[0], pySpace), Path: parts[2],
			Secure: pyFlag(parts[3]), HTTPOnly: httpOnly, HostOnly: !pyFlag(parts[1])}
		if c.Path == "" {
			c.Path = "/"
		}
		if expires != "" {
			e, err := cookieExpiry(expires)
			if err != nil {
				return nil, err
			}
			c.Expires = e
		}
		items = append(items, cookieItem{c})
	}
	return items, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func pyFlag(s string) bool {
	switch strings.ToLower(strings.TrimFunc(s, pySpace)) {
	case "true", "1", "yes":
		return true
	}
	return false
}

// pySplitLines is Python's str.splitlines.
func pySplitLines(s string) []string {
	var out []string
	start := 0
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '\n', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
			out = append(out, string(runes[start:i]))
			start = i + 1
		case '\r':
			out = append(out, string(runes[start:i]))
			if i+1 < len(runes) && runes[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	if start < len(runes) {
		out = append(out, string(runes[start:]))
	}
	return out
}

// pySplitN is Python's str.split(None, n): at most n splits on runs of whitespace, the
// last part keeping the rest of the line.
func pySplitN(s string, n int) []string {
	var out []string
	s = strings.TrimLeftFunc(s, pySpace)
	for s != "" && len(out) < n {
		end := strings.IndexFunc(s, pySpace)
		if end < 0 {
			break
		}
		out = append(out, s[:end])
		s = strings.TrimLeftFunc(s[end:], pySpace)
	}
	if s != "" {
		out = append(out, s)
	}
	return out
}

// cookieExpiry is _expiry for a string: Unix seconds (or milliseconds), an HTTP date
// or an ISO 8601 date; 0 for a session cookie.
func cookieExpiry(text string) (float64, error) {
	text = strings.TrimFunc(text, pySpace)
	seconds, err := strconv.ParseFloat(strings.ReplaceAll(text, "_", ""), 64)
	if err != nil {
		if t, derr := mail.ParseDate(text); derr == nil {
			return unixSeconds(t), nil
		}
		if t, derr := http.ParseTime(text); derr == nil {
			return unixSeconds(t), nil
		}
		iso := strings.Replace(text, "Z", "+00:00", 1)
		for _, layout := range []string{"2006-01-02T15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999-07:00",
			"2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006-01-02T15:04", "2006-01-02"} {
			if t, derr := time.ParseInLocation(layout, iso, time.Local); derr == nil {
				return unixSeconds(t), nil
			}
		}
		return 0, fmt.Errorf("tamamo: cookie expiry %s is neither a Unix time nor a date", pyRepr(text))
	}
	return expirySeconds(seconds), nil
}

// expirySeconds: 0 and negative values (Netscape, Playwright -1) are a session cookie;
// 1e12 and more can only be milliseconds (JavaScript Date.getTime()).
func expirySeconds(seconds float64) float64 {
	if !(seconds > 0) {
		return 0
	}
	if seconds >= 1e12 {
		return seconds / 1000
	}
	return seconds
}

// parseCookieJSON reads a cookie JSON file: a list of cookies in a browser, Playwright
// or Selenium export format, {"cookies": [...]}, or a name -> value object.
func parseCookieJSON(text string) ([]cookieItem, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var data any
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("tamamo: the cookie file is not JSON: %v", err)
	}
	if m, ok := data.(map[string]any); ok {
		if list, ok := m["cookies"].([]any); ok {
			data = list
		}
	}
	var items []cookieItem
	switch v := data.(type) {
	case []any:
		for _, entry := range v {
			m, ok := entry.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("tamamo: cannot read a cookie from %s", jsonTypeName(entry))
			}
			c, err := cookieFromMapping(m)
			if err != nil {
				return nil, err
			}
			items = append(items, cookieItem{c})
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.SliceStable(keys, func(a, b int) bool { return objectIndex(text, keys[a]) < objectIndex(text, keys[b]) })
		for _, k := range keys {
			items = append(items, cookieItem{jarCookie{Name: k, Value: pyStr(v[k]), Path: "/"}})
		}
	default:
		return nil, errors.New("tamamo: a cookie JSON file holds a list of cookies or an object")
	}
	return items, nil
}

// objectIndex orders the keys of a name -> value object as the file has them.
func objectIndex(text, key string) int {
	quoted, _ := json.Marshal(key)
	if i := strings.Index(text, string(quoted)); i >= 0 {
		return i
	}
	return len(text)
}

func jsonTypeName(v any) string {
	switch v.(type) {
	case string:
		return "str"
	case json.Number:
		return "int"
	case bool:
		return "bool"
	case []any:
		return "list"
	case nil:
		return "NoneType"
	}
	return "dict"
}

// pyStr is Python's str() of a JSON value.
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case json.Number:
		return string(x)
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// pyTruthy is _flag of a JSON value: a string is "true", "1" or "yes", anything else
// is Python's bool().
func pyTruthy(v any) bool {
	if x, ok := v.(string); ok {
		return pyFlag(x)
	}
	return pyBool(v)
}

// pyBool is Python's bool() of a JSON value.
func pyBool(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return x != ""
	case json.Number:
		f, _ := x.Float64()
		return f != 0
	case bool:
		return x
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return false
}

var sameSiteNames = map[string]string{"lax": "Lax", "strict": "Strict", "none": "None", "no_restriction": "None"}

// cookieFromMapping is _fromMapping: one exported cookie, whatever the exporter:
// tamamo / Cookie-Editor / EditThisCookie (expirationDate, hostOnly, session),
// Playwright and Puppeteer (expires, -1 = session), Selenium (expiry), snake_case
// (http_only, host_only, same_site). Keys ignore case.
func cookieFromMapping(item map[string]any) (jarCookie, error) {
	keys := map[string]any{}
	for k, v := range item {
		keys[strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))] = v
	}
	name := keys["name"]
	if !pyBool(name) {
		raw, _ := json.Marshal(item)
		return jarCookie{}, fmt.Errorf("tamamo: cookie without a name: %s", raw)
	}
	c := jarCookie{Name: pyStr(name), Path: "/"}
	if v, ok := keys["value"]; ok && v != nil {
		c.Value = pyStr(v)
	}
	for _, key := range []string{"expirationdate", "expires", "expiry"} {
		v, ok := keys[key]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case json.Number:
			f, _ := x.Float64()
			c.Expires = expirySeconds(f)
		case string:
			if x != "" {
				e, err := cookieExpiry(x)
				if err != nil {
					return jarCookie{}, err
				}
				c.Expires = e
			}
		}
		break
	}
	if keys["session"] == true {
		c.Expires = 0
	}
	hostOnly, hasHostOnly := keys["hostonly"]
	if (!hasHostOnly || hostOnly == nil) && keys["includesubdomains"] != nil {
		hostOnly = !pyTruthy(keys["includesubdomains"])
	}
	c.HostOnly = pyTruthy(hostOnly)
	if v := keys["samesite"]; pyBool(v) {
		c.SameSite = sameSiteNames[strings.ToLower(pyStr(v))]
	}
	if v := keys["domain"]; pyBool(v) {
		c.Domain = pyStr(v)
	}
	if v := keys["path"]; pyBool(v) {
		c.Path = pyStr(v)
	}
	c.Secure = pyTruthy(keys["secure"])
	c.HTTPOnly = pyTruthy(keys["httponly"])
	return c, nil
}

// cookieSpaces are the spaces _normalize_domain strips (Go's unicode.IsSpace).
func cookieSpace(r rune) bool { return unicode.IsSpace(r) }

func notInCookieName(r rune) bool {
	return r <= 0x20 || r == 0x7f || strings.ContainsRune("#%/:<>?@[\\]^|", r)
}

// normalizeDomain is _normalize_domain: a cookie domain as the jar stores it, without
// spaces at the ends, a port, and a leading or trailing dot; an IPv6 address without
// brackets (its zone unescaped, as in a URL); a name in lower case and IDNA form. A
// domain that names no host is an error; "" is the domain of a cookie for every host.
func normalizeDomain(domain string) (string, error) {
	bad := func(format string) error { return fmt.Errorf("tamamo: the cookie domain %s "+format, pyRepr(domain)) }
	name := strings.Trim(mapDots(strings.TrimFunc(domain, cookieSpace)), ".")
	port := ""
	switch {
	case strings.HasPrefix(name, "["): // [::1], [::1]:8080, [fe80::1%25eth0]
		end := strings.IndexByte(name, ']')
		if end < 0 {
			return "", bad("has no closing bracket")
		}
		address, rest := name[1:end], name[end+1:]
		if rest != "" {
			if rest[0] == ':' {
				port = rest[1:]
			} else {
				port = "x"
			}
		}
		head, zone, hasZone := strings.Cut(address, "%")
		if hasZone && strings.HasPrefix(zone, "25") && len(zone) > 2 {
			if z, err := url.PathUnescape(zone[2:]); err == nil {
				zone = z
			} else {
				zone = zone[2:]
			}
		}
		if hasZone {
			address = head + "%" + zone
		}
		v6, err := ipv6Text(address)
		if err != nil {
			return "", bad("is not an IPv6 address")
		}
		name = v6
	case strings.Count(name, ":") == 1:
		name, port, _ = strings.Cut(name, ":")
	case strings.Contains(name, ":"):
		v6, err := ipv6Text(strings.TrimRight(name, "."))
		if err != nil {
			return "", bad("is not an IPv6 address")
		}
		name = v6
	}
	if port != "" && !(isASCII(port) && isDigits(port)) {
		return "", bad("has a port that is not a number")
	}
	if !strings.Contains(name, ":") {
		name = strings.Trim(name, ".")
		if strings.ContainsFunc(name, notInCookieName) {
			return "", bad("is not a host name")
		}
		if isASCII(name) {
			name = strings.ToLower(name)
		} else {
			name = strings.TrimRight(noProxyHost(name), ".")
			if !isASCII(name) || strings.ContainsFunc(name, notInCookieName) {
				return "", bad("is not a host name")
			}
		}
		if name != "" {
			long := len(name) > 253
			for _, label := range strings.Split(name, ".") {
				long = long || label == "" || len(label) > 63
			}
			if long {
				return "", bad("is not a host name: a label is empty or longer than 63 bytes, or the name longer than 253")
			}
		}
	}
	if domain != "" && name == "" {
		return "", bad("names no host")
	}
	return name, nil
}

// ipv6Text is _ipv6Text: an IPv6 address (with a zone) in its short form, an
// IPv4-mapped one in dotted form.
func ipv6Text(address string) (string, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil || !addr.Is6() {
		return "", errors.New("not an IPv6 address")
	}
	return addr.String(), nil
}
