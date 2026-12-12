package main

import (
	"net/url"
	"testing"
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
		"ws://example.com/":         "http://a:1",
		"wss://example.com/":        "http://b:2",
		"ftp://example.com/":        "",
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
		{"https://Example.COM/", "https://Example.COM/"}, // ASCII: as it is
		{"https://[fe80::1%25eth0]:443/", "https://[fe80::1%25eth0]:443/"},
		{"https://a.b\u00fccher.xn--abc/", "https://a.b%C3%BCcher.xn--abc/"}, // IDNA refuses it: as it is
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", c.raw, err)
		}
		got := asciiURL(u)
		if got.String() != c.want {
			t.Errorf("asciiURL(%q) = %q, want %q", c.raw, got.String(), c.want)
		}
		if got.String() == u.String() && got != u {
			t.Errorf("asciiURL(%q) copied a URL that did not change", c.raw)
		}
	}
	if asciiURL(nil) != nil {
		t.Error("asciiURL(nil) != nil")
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
