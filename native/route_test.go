package main

import (
	"net/url"
	"strings"
	"testing"

	http "github.com/bogdanfinn/fhttp"
)

// the cases of tamamo/_proxies.py NoProxy.matches, with its rules as Python sends them
func TestNoProxyRulesMatch(t *testing.T) {
	rules := noProxyRules{Rules: []noProxyRule{
		{Domain: "example.com"},
		{Domain: "localhost", Port: 8080},
		{Domain: "secure.test", Port: 443},
		{Net: "10.0.0.0/8"},
		{Net: "::1/128"},
		{Net: "fe80::/10"},
		{Net: "fe80::1%eth0/128", Port: 0},
		{Net: "192.168.1.5/32", Port: 81},
		{Domain: "xn--bcher-kva.example"},
	}}
	cases := map[string]bool{
		"http://example.com/":           true,
		"https://www.example.com/x":     true,
		"http://EXAMPLE.com./":          true,
		"http://notexample.com/":        false,
		"http://example.com.evil/":      false,
		"http://localhost:8080/":        true,
		"http://localhost/":             false,
		"https://secure.test/":          true,
		"http://secure.test/":           false,
		"https://secure.test:8443/":     false,
		"http://10.1.2.3/":              true,
		"http://11.0.0.1/":              false,
		"http://[::ffff:10.1.2.3]/":     false, // an IPv6 address, not in an IPv4 network
		"http://[::1]:9000/":            true,
		"http://[fe80::1%25eth0]/":      true,
		"http://192.168.1.5:81/":        true,
		"http://192.168.1.5/":           false,
		"ws://localhost:8080/":          true,
		"http://10.example.com/":        true,
		"http://sub.10.0.0.1.nip.test/": false,
		"https://secure.test:0/":        true, // port 0: the default
		"https://secure.test:99999/":    false,
		"http://[fe80::1]/":             true,
		// an internationalized name: Python sends the rule in its xn-- form
		"http://b\u00fccher.example/":      true,
		"http://WWW.B\u00dcCHER.example./": true,
		"http://b%C3%BCcher.example/":      true,
		"http://xn--bcher-kva.example/":    true,
		"http://bu\u0308cher.example/":     true,
		"http://bucher.example/":           false,
		// the name the transport connects to: IDNA maps the compatibility forms
		"http://\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com/": true,
		"http://10\uff0e20\uff0e30\uff0e40/":                     true,
		"http://[fe80::1%25eth\u00fc]/":                          true,
	}
	for raw, want := range cases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := rules.matches(u); got != want {
			t.Errorf("%s: matches=%v, want %v", raw, got, want)
		}
	}
	all := noProxyRules{Everything: true}
	if u, _ := url.Parse("http://anything/"); !all.matches(u) {
		t.Fatal("* matches every host")
	}
	if u, _ := url.Parse("http://anything/"); (&noProxyRules{}).matches(u) {
		t.Fatal("no rules match no host")
	}
}

func TestRedirectRoutesProxyFor(t *testing.T) {
	r := &redirectRoutes{Proxies: map[string]string{"http": "http://a:1", "https": "http://b:2"},
		NoProxy: noProxyRules{Rules: []noProxyRule{{Domain: "intranet.test"}}}}
	cases := map[string]string{
		"http://example.com/":       "http://a:1",
		"https://example.com/":      "http://b:2",
		"ftp://example.com/":        "", // RoundTrip refuses it before a route is chosen
		"https://intranet.test/":    "",
		"http://www.intranet.test/": "",
	}
	for raw, want := range cases {
		u, _ := url.Parse(raw)
		if got := r.proxyFor(u); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
	r.Proxies = map[string]string{"https": "http://b:2", "all": "socks5://c:3"}
	for raw, want := range map[string]string{"http://x/": "socks5://c:3", "https://x/": "http://b:2", "https://intranet.test/": ""} {
		u, _ := url.Parse(raw)
		if got := r.proxyFor(u); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

func TestRouteErrorIsConfiguration(t *testing.T) {
	u, _ := url.Parse("http://user:secret@x/path?q=1#f")
	for _, kind := range []string{"session_configuration", "configuration", "request"} {
		re := newRouteError(u, kind, "no")
		if re.Error() != "redirect to http://x/path: no" {
			t.Fatalf("message %q", re.Error())
		}
		err := &url.Error{Op: "Get", URL: "http://x/", Err: re}
		if got, _ := classifyError(err, nil); got != kind || !isRouteError(err) {
			t.Fatalf("kind %q, want %q", got, kind)
		}
	}
	// a URL without a host and a path: quoted, not "javascript::"
	if js, _ := url.Parse("javascript:alert(1)"); newRouteError(js, "invalid_request", "no").Error() != `redirect to "javascript:": no` {
		t.Fatalf("message %q", newRouteError(js, "invalid_request", "no").Error())
	}
	if got := stripZone("fe80::1%eth0/128"); got != "fe80::1/128" {
		t.Fatalf("stripZone %q", got)
	}
}

// the same table as tests/test_proxies.py test_no_proxy_host, which reaches this function
// through tamamo_host for the names that are not ASCII
func TestNoProxyHost(t *testing.T) {
	cases := []struct{ host, want string }{
		{"B\u00fccher.Example.", "xn--bcher-kva.example"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"XN--BCHER-KVA.example", "xn--bcher-kva.example"},
		{"STRA\u1e9eE.de", "xn--strae-oqa.de"},
		{"\u00df.de", "xn--zca.de"},
		{"\u0130stanbul.example", "xn--istanbul-o0e.example"},
		{"\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com", "example.com"},
		{"10\uff0e0\uff0e0\uff0e1", "10.0.0.1"},
		{"b\u00fccher\u3002example", "xn--bcher-kva.example"},
		{"\u4f8b\u3048.\u30c6\u30b9\u30c8", "xn--r8jz45g.xn--zckzah"},
		{"bu\u0308cher.example", "xn--bcher-kva.example"},
		{"ascii.EXAMPLE..", "ascii.example"},
		{"a.b\u00fccher.xn--abc", "a.b\u00fccher.xn--abc"}, // IDNA rejects xn--abc
		{"\u00c4\u00d6\u00dc.\u00fc", "xn--4ca0bs.xn--tda"},
	}
	for _, c := range cases {
		if got := noProxyHost(c.host); got != c.want {
			t.Errorf("noProxyHost(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// one form of the host for every transport: the URL that the connection, SNI, the pools,
// HTTP/3 and the cookies see
func TestAsciiURL(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"https://B\u00dcCHER.example/p?q=1", "https://xn--bcher-kva.example/p?q=1"},
		{"https://b\u00fccher.example:8443/p", "https://xn--bcher-kva.example:8443/p"},
		{"http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54:8080/", "http://localhost:8080/"},
		{"https://\u4f8b\u3048\u3002test/", "https://xn--r8jz45g.test/"},
		{"https://b\u00fccher.example./", "https://xn--bcher-kva.example./"},
		{"http://user:pw@b\u00fccher.example/", "http://user:pw@xn--bcher-kva.example/"},
		{"http://\uff11\uff12\uff17.0.0.1:81/", "http://127.0.0.1:81/"},
		{"https://Example.COM/", "https://example.com/"}, // in lower case, as browsers and requests send it
		{"https://[FE80::1]/", "https://[fe80::1]/"},
		{"https://[fe80::1%25eth0]:443/", "https://[fe80::1%25eth0]:443/"},
		{"https://[FE80::A%25Eth0]/", "https://[fe80::a%25Eth0]/"}, // the zone as it is
		{"https://a.example./", "https://a.example./"},
		{"http://b\u00fccher.example:/", "http://xn--bcher-kva.example:/"},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", c.raw, err)
		}
		got, err := asciiURL(u)
		if err != nil || got.String() != c.want {
			t.Errorf("asciiURL(%q) = %q, %v; want %q", c.raw, got.String(), err, c.want)
		}
		if got.String() == u.String() && got != u {
			t.Errorf("asciiURL(%q) copied a URL that did not change", c.raw)
		}
	}
	if u, err := asciiURL(nil); u != nil || err != nil {
		t.Error("asciiURL(nil) != nil")
	}
	// names that IDNA refuses or DNS cannot carry fail, as requests raises InvalidURL for them
	long := strings.Repeat("x", 60) + "\u00fc" // 64 bytes encoded
	for _, raw := range []string{"https://a.b\u00fccher.xn--abc/", "https://a\u200db.example/",
		"https://b\u00fccher..example/", "https://.b\u00fccher.example/", "https://" + long + ".example/",
		"https://" + strings.Repeat("a.", 125) + "b\u00fccher.example/",
		// what url.Parse takes in a name and the WHATWG URL standard does not
		"http://a%25b.example/", "http://a<b.example/", "http://a>b.example:80/", "http://a.example:65536/"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if _, err := asciiURL(u); err == nil || !strings.Contains(err.Error(), "invalid host name") &&
			!strings.Contains(err.Error(), "invalid port") {
			t.Errorf("asciiURL(%q): err = %v, want an invalid host name", raw, err)
		}
	}
}

// the Host of a request (the :authority of HTTP/2 and HTTP/3, a host_override) gets the
// form of its URL; a request that has nothing to change is not copied
func TestAsciiRequest(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://B\u00dcCHER.example:8443/x", nil)
	got, err := asciiRequest(req)
	if err != nil || got.URL.Host != "xn--bcher-kva.example:8443" || got.Host != "xn--bcher-kva.example:8443" {
		t.Fatalf("asciiRequest: URL host %q, Host %q, %v", got.URL.Host, got.Host, err)
	}
	if req.Host != "B\u00dcCHER.example:8443" {
		t.Errorf("asciiRequest changed the request it copied: Host %q", req.Host)
	}
	over, _ := http.NewRequest("GET", "http://127.0.0.1/", nil)
	over.Host = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"
	if got, _ := asciiRequest(over); got.Host != "localhost" || got.URL != over.URL {
		t.Errorf("asciiRequest(host override): Host %q", got.Host)
	}
	plain, _ := http.NewRequest("GET", "http://example.com/", nil)
	if got, _ := asciiRequest(plain); got != plain {
		t.Error("asciiRequest copied a request that did not change")
	}
	// a Host header of the application (an ASCII one as it is) is the Host (:authority)
	plain.Header = http.Header{"Host": {"Other.example"}}
	if got, _ := asciiRequest(plain); got.Host != "Other.example" || got.Header["Host"][0] != "Other.example" {
		t.Errorf("asciiRequest(Host header): Host %q", got.Host)
	}
	// in the asciiName form, in a copy of the headers
	named, _ := http.NewRequest("GET", "http://example.com/", nil)
	named.Header = http.Header{"host": {"b\u00fccher.example:81"}, "Accept": {"*/*"}}
	got, err = asciiRequest(named)
	if err != nil || got.Header["host"][0] != "xn--bcher-kva.example:81" || got.Header["Accept"][0] != "*/*" ||
		got.Host != "xn--bcher-kva.example:81" {
		t.Errorf("asciiRequest(Host header): %v, Host %q, %v", got.Header, got.Host, err)
	}
	// over a host_override too
	named.Host = "over.example"
	if got, _ := asciiRequest(named); got.Host != "xn--bcher-kva.example:81" {
		t.Errorf("asciiRequest(Host header, host_override): Host %q", got.Host)
	}
	named.Host = named.URL.Host
	if named.Header["host"][0] != "b\u00fccher.example:81" {
		t.Errorf("asciiRequest changed the headers of the request it copied: %v", named.Header)
	}
	named.Header["host"] = []string{"a\u200db.example"}
	if _, err := asciiRequest(named); err == nil || !strings.Contains(err.Error(), "invalid host name") {
		t.Errorf("asciiRequest(refused Host header): err = %v", err)
	}
	// an override that differs from the URL only in case stays as it is
	odd, _ := http.NewRequest("GET", "http://Example.com/", nil)
	odd.Host = "EXAMPLE.com"
	if got, _ := asciiRequest(odd); got.Host != "EXAMPLE.com" || got.URL.Host != "example.com" {
		t.Errorf("asciiRequest(host override): Host %q, URL host %q", got.Host, got.URL.Host)
	}
}

// a Location resolves as browsers (the WHATWG URL parser) and okhttp (HttpUrl) resolve
// it: with the scheme of the request and fewer than two slashes, relative to it (as
// requests too); after two or more slashes or slashes and backslashes, or after another
// http(s) scheme, an authority
func TestLocationReference(t *testing.T) {
	base, _ := url.Parse("http://h.example/r/x?q=1")
	cases := map[string]string{
		"http:foo":              "http://h.example/r/foo",
		"HTTP:/get":             "http://h.example/get",
		"http:a:b":              "http://h.example/r/a:b",
		"http:?z=2":             "http://h.example/r/x?z=2",
		"http:":                 "http://h.example/r/x?q=1",
		"http://other/p":        "http://other/p",
		"http:///get":           "http://get",
		"///get/p":              "http://get/p",
		"http:////get":          "http://get",
		`http:\\evil.example\x`: "http://evil.example/x",
		`\\evil.example\x`:      "http://evil.example/x",
		`/\evil.example`:        "http://evil.example",
		`/a\b?c\d#e\f`:          `http://h.example/a/b?c\d#e%5Cf`,
		"https:foo":             "https://foo",
		"https:/foo/p":          "https://foo/p",
		"https:":                "https:",
		"1abc:x":                "http://h.example/r/1abc:x",
		" \t/abs\n ":            "http://h.example/abs",
		"/a\tb":                 "http://h.example/ab",
		"/abs":                  "http://h.example/abs",
		"rel":                   "http://h.example/r/rel",
		"javascript:alert(1)":   "javascript:alert(1)",
		"ftp://f.example/x":     "ftp://f.example/x",
		// what url.Parse refuses: a stray "%" (sent as "%25", except in the query),
		// control characters (escaped), an escaped ASCII letter in the host (decoded)
		"/100%":                    "http://h.example/100%25",
		"/get%zz?a=%zz#f%":         "http://h.example/get%25zz?a=%zz#f%25",
		"/a\x0bb?c\x01d":           "http://h.example/a%0Bb?c%01d",
		"http://ex%61mple.com/%7e": "http://example.com/%7e",
		"//ex%61mple.com:80/x":     "http://example.com:80/x",
		"http://u%40:p@ex%61.com/": "http://u%40:p@exa.com/",
		"http://u%zz@b.example/":   "http://u%25zz@b.example/",
		"//b.example:8%30/x":       "", // the port is digits, not escapes
		// the query escapes of browsers and okhttp; the path is escaped by url.URL
		"/p q?a b\"c'<d>\xc3\xbc%zz": "http://h.example/p%20q?a%20b%22c%27%3Cd%3E%C3%BC%zz",
	}
	for loc, want := range cases {
		u, err := base.Parse(http.LocationReference(base, loc))
		if want == "" {
			if err == nil {
				t.Errorf("%q: %v; want an error", loc, u)
			}
			continue
		}
		if err != nil || u.String() != want {
			t.Errorf("%q: %v, %v; want %q", loc, u, err, want)
		}
	}
	// what neither browsers nor okhttp take stays refused
	for _, loc := range []string{"http://a%20b/", "http://a%2Fb/", "http://a%3Ab/", "http://[::1%zz]/"} {
		if u, err := base.Parse(http.LocationReference(base, loc)); err == nil && u.Hostname() != "" {
			t.Errorf("%q: %v; want an error", loc, u)
		}
	}
	secure, _ := url.Parse("https://h.example/")
	if u, err := secure.Parse(http.LocationReference(secure, "http:foo")); err != nil || u.String() != "http://foo" {
		t.Errorf("http:foo from https: %v, %v", u, err)
	}
}

// a URL whose name DNS cannot carry is an error, ASCII or not
func TestAsciiURLRefusesNames(t *testing.T) {
	for _, raw := range []string{"http://a..example/", "http://.example/", "http://a.example../",
		"http://" + strings.Repeat("a", 64) + ".example/", "http://b\u00fccher..example/"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if _, err := asciiURL(u); err == nil {
			t.Errorf("asciiURL(%q): no error", raw)
		}
	}
}

// an IPv6 address in its short form in both jars: a cookie for "::1" is one for
// "0:0:0:0:0:0:0:1", and the other way around
func TestRequestJarIPv6Forms(t *testing.T) {
	j := newRequestJar()
	j.seed([]seedCookie{{Name: "short", Value: "1", Domain: "::1", Path: "/"},
		{Name: "long", Value: "2", Domain: "0:0:0:0:0:0:0:1", Path: "/"},
		{Name: "zone", Value: "3", Domain: "FE80::1%eth0", Path: "/"}})
	u, _ := url.Parse("http://[0:0::1]:8080/")
	if got := j.Cookies(u); len(got) != 2 {
		t.Errorf("Cookies(%s) = %v, want short and long", u, got)
	}
	z, _ := url.Parse("http://[fe80:0::1%25eth0]/")
	if got := j.Cookies(z); len(got) != 1 || got[0].Name != "zone" {
		t.Errorf("Cookies(%s) = %v, want zone", z, got)
	}
	if got := canonicalName("::FFFF:1.2.3.4"); got != "::ffff:1.2.3.4" {
		t.Errorf("canonicalName = %q", got)
	}
}

// cookie names in the asciiName form: a cookie set for the Unicode name is one for the
// encoded name, and the other way around
func TestRequestJarIdnHosts(t *testing.T) {
	j := newRequestJar()
	j.seed([]seedCookie{{Name: "seeded", Value: "1", Domain: "b\u00fccher.example", Path: "/"}})
	u, _ := url.Parse("https://xn--bcher-kva.example/")
	if got := j.Cookies(u); len(got) != 1 || got[0].Name != "seeded" {
		t.Errorf("Cookies(%s) = %v, want the seeded cookie", u, got)
	}
	v, _ := url.Parse("https://B\u00dcCHER.example/")
	if got := j.Cookies(v); len(got) != 1 {
		t.Errorf("Cookies(%s) = %v, want the seeded cookie", v, got)
	}
}
