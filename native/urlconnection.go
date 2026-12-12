package main

// Android's HttpURLConnection (URL.openConnection, the Dalvik User-Agent): the
// platform's okhttp 2.7.5 fork (com.android.okhttp) over Conscrypt.
//
// TLS, from captures on the Android 7.0 to 16 emulators (API 24 to 36): the
// extensions, groups and signature algorithms of okhttp 4 on the same API level,
// with the platform's cipher list and ALPN http/1.1 only (HttpsHandler sets the
// protocols to HTTP/1.1):
//   - Android 7.0: 18 suites, DHE-RSA and ECDHE-ECDSA-CBC included, TLS 1.2;
//   - Android 8.0 and 9: okhttp's 12 suites plus ECDHE-ECDSA-AES-CBC, TLS 1.2;
//   - Android 10 to 16: Conscrypt's TLS 1.3 hello plus ECDHE-ECDSA-AES-CBC;
//     supported_versions still lists TLS 1.1 and 1.0 up to Android 14 (API 34),
//     Android 15 and 16 offer TLS 1.3 and 1.2 only.
//
// HTTP layer (header_style="urlconnection"), from the okhttp 2.7.5 sources in
// AOSP external/okhttp (HttpURLConnectionImpl.newHttpEngine,
// HttpEngine.networkRequest and readResponse), checked against the captures:
//
//	<application headers: names as given, in insertion order>
//	Content-Type: application/x-www-form-urlencoded  methods that permit a body, unless set
//	User-Agent: Dalvik/2.1.0 (Linux; U; Android ...)  System.getProperty("http.agent"), unless set
//	Host: host[:port]                                 port only when it is not the scheme default
//	Connection: Keep-Alive
//	Accept-Encoding: gzip                             unless set
//	Cookie: a=b; c=d                                  session cookie jar
//	Content-Length: N                                 methods that permit a body: the body is
//	                                                  buffered, its length known at the end
//
// Redirects (HttpEngine.followUpRequest, HttpHandler): 307 and 308 only after
// GET and HEAD, never between http:// and https://, at most 20 follow-ups; 301 to
// 303 turn a method that permits a body into GET (PROPFIND keeps its method) and
// drop the body. 300 is not followed (okhttp 2.7.5 follows it, fhttp does not).

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

var (
	// Android 7.0 (API 24)
	urlconnectionCiphers7 = []uint16{
		0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8, // ECDHE AES-GCM, CHACHA20
		0x009E, 0x009F, // DHE-RSA AES-GCM
		0xC009, 0xC00A, 0xC013, 0xC014, // ECDHE-ECDSA and ECDHE-RSA AES-CBC
		0x0033, 0x0039, // DHE-RSA AES-CBC
		0x009C, 0x009D, 0x002F, 0x0035, // RSA
	}
	// Android 8.0 and 9 (API 26, 28)
	urlconnectionCiphers8 = []uint16{
		0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8,
		0xC009, 0xC00A, 0xC013, 0xC014,
		0x009C, 0x009D, 0x002F, 0x0035,
	}
	// Android 10 to 16 (API 29 to 36)
	urlconnectionCiphers10 = append([]uint16{0x1301, 0x1302, 0x1303}, urlconnectionCiphers8...)
)

// urlconnectionProfile: HttpURLConnection on Android <version> (7 to 16).
func urlconnectionProfile(version int) profiles.ClientProfile {
	var base profiles.ClientProfile
	ciphers := urlconnectionCiphers10
	switch {
	case version <= 9:
		okhttp := fmt.Sprintf("okhttp4_android_%d", version)
		base = okhttpAndroidFixes(okhttp, profiles.MappedTLSClients[okhttp])
		ciphers = urlconnectionCiphers8
		if version == 7 {
			ciphers = urlconnectionCiphers7
		}
	default:
		base = conscryptOkhttpProfile()
	}
	oldVersions := version >= 10 && version <= 14
	orig := base.GetClientHelloId().SpecFactory
	id := tls.ClientHelloID{
		Client: "URLConnection", Version: fmt.Sprintf("android-%d", version),
		SpecFactory: func() (tls.ClientHelloSpec, error) {
			s, err := orig()
			if err != nil {
				return s, err
			}
			s.CipherSuites = append([]uint16(nil), ciphers...)
			for i, e := range s.Extensions {
				switch e.(type) {
				case *tls.ALPNExtension:
					s.Extensions[i] = &tls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}}
				case *tls.SupportedVersionsExtension:
					if oldVersions {
						s.Extensions[i] = &tls.SupportedVersionsExtension{Versions: []uint16{
							tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}}
					}
				}
			}
			return s, nil
		},
	}
	// HTTP/2 settings stay okhttp's: never used, the hello offers http/1.1 only
	return profiles.NewClientProfile(id, base.GetSettings(), base.GetSettingsOrder(), base.GetPseudoHeaderOrder(),
		base.GetConnectionFlow(), base.GetPriorities(), base.GetHeaderPriority(), base.GetStreamID(), base.GetAllowHTTP(),
		nil, nil, 0, nil, false)
}

// methods HttpURLConnection treats as carrying a body (HttpMethod.permitsRequestBody)
var urlconnectionBodyMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "PROPPATCH": true,
	"REPORT": true, "OPTIONS": true, "DELETE": true, "PROPFIND": true, "MKCOL": true, "LOCK": true}

// urlconnectionFallbackUserAgent: the User-Agent of urlconnection_android_16
// (tamamo.profiles.dalvik_user_agent), for a payload without defaultUserAgent
const urlconnectionFallbackUserAgent = "Dalvik/2.1.0 (Linux; U; Android 16; Pixel 9 Build/BP2A.250605.031.A2)"

// urlconnectionMaxFollowUps: HttpEngine.MAX_FOLLOW_UPS, as fhttp's default policy
const urlconnectionMaxFollowUps = 20

// urlconnectionRefuses: HttpURLConnection does not follow this redirect of a
// method request to from (HttpEngine.followUpRequest): 307 and 308 only after GET
// and HEAD, never to a URL that HttpUrl does not take (okhttpRefuses; to is nil for
// a Location that it cannot read), and never between http:// and https://
// (HttpHandler and HttpsHandler set followSslRedirects to false).
func urlconnectionRefuses(method string, from, to *url.URL, status int) bool {
	if okhttpRefuses(from, to) || from != nil && !strings.EqualFold(from.Scheme, to.Scheme) {
		return true
	}
	if status == http.StatusTemporaryRedirect || status == http.StatusPermanentRedirect {
		m := strings.ToUpper(method)
		return m != "GET" && m != "HEAD"
	}
	return false
}

// urlconnectionSameConnection: HttpEngine.sameConnection (and okhttp's
// canReuseConnectionFor): the same host, port, and scheme, as HttpUrl holds them, so in
// any spelling of the URL: a name in the asciiName form in lower case ("bücher.example"
// is "xn--bcher-kva.example", "ｅｘａｍｐｌｅ.com" is "example.com"), an IPv6 address in
// its short form ("[0:0:0:0:0:0:0:1]" is "[::1]"), and the port as a number ("080" is
// 80, no port the default of the scheme).
func urlconnectionSameConnection(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	host := func(u *url.URL) string {
		h := u.Hostname()
		if strings.Contains(h, ":") {
			if addr, err := netip.ParseAddr(h); err == nil {
				return addr.String()
			}
			return strings.ToLower(h)
		}
		return strings.ToLower(asciiName(h))
	}
	port := func(u *url.URL) int {
		if n, err := strconv.Atoi(u.Port()); err == nil {
			return n
		}
		if strings.EqualFold(u.Scheme, "https") {
			return 443
		}
		return 80
	}
	return host(a) == host(b) && port(a) == port(b) && strings.EqualFold(a.Scheme, b.Scheme)
}

// urlconnectionRedirect: CheckRedirect of header_style="urlconnection" sessions. req is
// the follow-up fhttp built (its Response the redirect); it is changed in place into
// HttpEngine.followUpRequest's:
//   - a method that permits a body turns into GET and loses the body (fhttp keeps PUT,
//     DELETE and the like on 301 and 302, with their body), dropping Content-Type,
//     Content-Length and Transfer-Encoding; PROPFIND keeps its method, and
//     HttpURLConnectionImpl sends its buffered body again, with the form Content-Type
//     (the application's was dropped);
//   - any other method but GET and HEAD, such as TRACE, keeps its method, body and
//     headers on 301, 302 and 303 (fhttp turns it into GET on 303);
//   - the application headers are those of the first request (fhttp drops Cookie and
//     Authorization to other domains), Authorization while every hop stays on the same
//     host, port and scheme (HttpEngine.sameConnection drops it for good).
func urlconnectionRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > urlconnectionMaxFollowUps {
		return fmt.Errorf("stopped after %d redirects", urlconnectionMaxFollowUps)
	}
	prev := via[len(via)-1]
	status := 0
	if req.Response != nil {
		status = req.Response.StatusCode
	}
	if urlconnectionRefuses(prev.Method, prev.URL, req.URL, status) {
		return http.ErrUseLastResponse
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	first := via[0]
	method := strings.ToUpper(prev.Method)
	if urlconnectionBodyMethods[method] {
		restoreHeaders(req, nil, "transfer-encoding", "content-length", "content-type")
		if method == "PROPFIND" {
			if err := followUpWithBody(req, method, first); err != nil {
				return err
			}
		} else {
			followUpWithoutBody(req)
		}
	} else if method != "GET" && method != "HEAD" {
		// a method that permits no body, such as TRACE or one of its own, keeps its
		// method, body and headers on 303 too (fhttp turns it into GET)
		if err := followUpWithBody(req, prev.Method, first); err != nil {
			return err
		}
		restoreHeaders(req, first, methodChangeHeaders...)
	}
	// the other headers stay, as the first request has them (fhttp's rule for a changed
	// method, Chromium's, takes Origin and the other Content- headers too)
	restoreHeaders(req, first, "origin", "content-encoding", "content-language", "content-location")
	sameConnection := urlconnectionSameConnection(prev.URL, req.URL)
	for i := 1; i < len(via) && sameConnection; i++ {
		sameConnection = urlconnectionSameConnection(via[i-1].URL, via[i].URL)
	}
	for _, name := range []string{"cookie", "cookie2", "authorization"} {
		keep := name != "authorization" || sameConnection
		for _, k := range foldKeys(req.Header, name) {
			delete(req.Header, k)
		}
		if keep {
			for _, k := range foldKeys(first.Header, name) {
				req.Header[k] = append([]string(nil), first.Header[k]...)
			}
		}
	}
	return nil
}

func urlconnectionLayout(r *http.Request, jar http.CookieJar, userAgent string) {
	h := r.Header
	if h == nil {
		h = http.Header{}
		r.Header = h
	}
	appOrder := h[http.HeaderOrderKey] // lowercased by tls-client
	delete(h, http.HeaderOrderKey)
	// hopTransport's "no application User-Agent" marker; an omitted User-Agent
	// (headers={"User-Agent": None}) stays, so the default is not added either
	if c := controlFrom(r.Context()); c == nil || !c.omits("user-agent") {
		for _, k := range foldKeys(h, "user-agent") {
			if len(h[k]) == 0 {
				delete(h, k)
			}
		}
	}
	hop := r.Response != nil
	hasBody := r.Body != nil && r.Body != http.NoBody
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = "GET"
	}
	// HttpMethod.permitsRequestBody; HttpURLConnection turns a GET with a body into a
	// POST and refuses a body on HEAD, TRACE and the methods it does not know. tamamo
	// sends GET and HEAD with their body as given, without the form Content-Type, and a
	// body of another method as one of a method that permits it
	permitsBody := urlconnectionBodyMethods[method] || (hasBody && method != "GET" && method != "HEAD")

	has := func(name string) bool { return len(foldKeys(h, name)) > 0 }
	take := func(name string) {
		for _, k := range foldKeys(h, name) {
			delete(h, k)
		}
	}
	listed := map[string]bool{}
	for _, n := range appOrder {
		listed[strings.ToLower(n)] = true
	}
	// the transport writes the length of the buffered body at the end
	take("content-length")
	take("transfer-encoding")
	if hop && !listed["referer"] {
		take("referer") // no Referer on follow-ups (an app-set one is kept)
	}

	// cookies: one Cookie header from the jar after Accept-Encoding (CookieHandler);
	// an application Cookie header is merged in front of the jar's cookies (with a
	// CookieManager, HttpURLConnection keeps the application's header in its place and
	// adds the jar's as a second Cookie header; fhttp writes one place per name)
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

	order := make([]string, 0, len(h)+8)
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
	for _, n := range []string{"content-type", "user-agent", "host", "connection", "accept-encoding", "cookie", "content-length"} {
		add(n)
	}

	if permitsBody && !has("content-type") {
		h["Content-Type"] = []string{"application/x-www-form-urlencoded"}
	}
	if !has("user-agent") && userAgent != "" {
		h["User-Agent"] = []string{userAgent}
	}
	if keys := foldKeys(h, "host"); len(keys) > 0 && len(h[keys[0]]) > 0 {
		r.Host = h[keys[0]][0]
	} else {
		r.Host = okhttpHostHeader(r, false)
		h["Host"] = []string{r.Host}
	}
	if !has("connection") {
		h["Connection"] = []string{"Keep-Alive"}
	}
	if !has("accept-encoding") {
		h["Accept-Encoding"] = []string{"gzip"}
	}
	if cookie != "" {
		h["Cookie"] = []string{cookie}
	}
	// the transport writes Content-Length for a body and for POST, PUT and PATCH;
	// HttpURLConnection also sends "Content-Length: 0" for DELETE, OPTIONS and the
	// other methods that permit a body
	if permitsBody && !hasBody && method != "POST" && method != "PUT" && method != "PATCH" {
		h["Content-Length"] = []string{"0"}
	}
	h[http.HeaderOrderKey] = order
}
