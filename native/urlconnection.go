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
// GET and HEAD, never between http:// and https://, at most 20 follow-ups.

import (
	"errors"
	"fmt"
	"sort"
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

// urlconnectionRedirect: CheckRedirect of header_style="urlconnection" sessions.
func urlconnectionRedirect(req *http.Request, via []*http.Request) error {
	// HttpURLConnectionImpl.MAX_FOLLOW_UPS: 20, as fhttp's default policy
	if len(via) > 20 {
		return errors.New("stopped after 20 redirects")
	}
	prev := via[len(via)-1]
	// HttpHandler/HttpsHandler: setFollowSslRedirects(false)
	if prev.URL != nil && req.URL != nil && !strings.EqualFold(prev.URL.Scheme, req.URL.Scheme) {
		return http.ErrUseLastResponse
	}
	if resp := req.Response; resp != nil && (resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusPermanentRedirect) {
		if m := strings.ToUpper(prev.Method); m != "GET" && m != "HEAD" {
			return http.ErrUseLastResponse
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
	permitsBody := hasBody || urlconnectionBodyMethods[method]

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
	if hop && !permitsBody {
		take("content-type") // a redirect that became a GET drops the body headers
	}
	if hop && !listed["referer"] {
		take("referer") // no Referer on follow-ups (an app-set one is kept)
	}

	// cookies: one Cookie header from the jar after Accept-Encoding (CookieHandler);
	// an application Cookie header is merged in front of the jar's cookies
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
		r.Host = okhttpHostHeader(r)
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
