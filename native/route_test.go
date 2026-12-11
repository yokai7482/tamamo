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
	for _, kind := range []string{"configuration", "request"} {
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
