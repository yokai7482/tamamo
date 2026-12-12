package main

import (
	"context"
	"io"
	"reflect"
	"strings"
	"testing"

	http "github.com/bogdanfinn/fhttp"
)

// hopLog: a RoundTripper that answers each request with the next Location of to (a
// 302) and then a 200, and records the URL and the Authorization of every hop
type hopLog struct {
	to   []string
	hops []string
	auth [][]string
}

func (h *hopLog) RoundTrip(req *http.Request) (*http.Response, error) {
	var auth []string
	for k, v := range req.Header {
		if strings.EqualFold(k, "Authorization") {
			auth = append(auth, v...)
		}
	}
	h.hops, h.auth = append(h.hops, req.URL.String()), append(h.auth, auth)
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}
	if n := len(h.hops); n <= len(h.to) {
		resp.StatusCode = 302
		resp.Header.Set("Location", h.to[n-1])
	}
	return resp, nil
}

func followHops(t *testing.T, ctx context.Context, first string, header http.Header, to ...string) *hopLog {
	t.Helper()
	return followHopsWith(t, ctx, nil, first, header, to...)
}

// followHopsWith: followHops with a CheckRedirect policy (okhttpRedirect,
// urlconnectionRedirect)
func followHopsWith(t *testing.T, ctx context.Context, check func(*http.Request, []*http.Request) error,
	first string, header http.Header, to ...string) *hopLog {
	t.Helper()
	h := &hopLog{to: to}
	req, err := http.NewRequestWithContext(ctx, "GET", first, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := (&http.Client{Transport: h, CheckRedirect: check}).Do(req)
	if err != nil {
		t.Fatalf("%s: %v", first, err)
	}
	_ = resp.Body.Close()
	return h
}

// the Authorization made from the user info of the first URL (the fhttp client, as
// requests makes it): on the hops that keep the scheme, host, and port, and on none
// after another one
func TestRedirectAuthorizationOfTheUserInfo(t *testing.T) {
	basic := []string{"Basic dTpw"}
	for _, c := range []struct {
		first string
		to    []string
		want  [][]string
	}{
		{"http://u:p@a.example/", []string{"/x", "http://a.example:80/y", "http://A.example/z"}, [][]string{basic, basic, basic, basic}},
		{"http://u:p@a.example/", []string{"http://sub.a.example/", "http://a.example/"}, [][]string{basic, nil, nil}},
		{"http://u:p@a.example/", []string{"http://a.example:81/"}, [][]string{basic, nil}},
		// another scheme on the same port: not in clear text, as requests strips it
		{"https://u:p@a.example:8443/", []string{"http://a.example:8443/x", "https://a.example:8443/"}, [][]string{basic, nil, nil}},
		{"https://u:p@a.example/", []string{"http://a.example:443/x"}, [][]string{basic, nil}},
		{"http://u:p@a.example/", []string{"https://a.example/x"}, [][]string{basic, nil}},
		// requests (prepare_auth): none without a password, or with no name and password
		{"http://u@a.example/", []string{"/x"}, [][]string{nil, nil}},
		{"http://:@a.example/", nil, [][]string{nil}},
		{"http://u:@a.example/", nil, [][]string{{"Basic dTo="}}},
		{"http://:p@a.example/", nil, [][]string{{"Basic OnA="}}},
		// the user info of a Location is not sent
		{"http://a.example/", []string{"http://u:p@a.example/x"}, [][]string{nil, nil}},
	} {
		h := followHops(t, context.Background(), c.first, nil, c.to...)
		if !reflect.DeepEqual(h.auth, c.want) {
			t.Errorf("%s -> %v: Authorization %q, want %q", c.first, c.to, h.auth, c.want)
		}
	}
}

// an Authorization header that the caller set, in any spelling, comes before the user
// info: one header, the caller's, dropped on another host or scheme
func TestRedirectAuthorizationOfTheCaller(t *testing.T) {
	for _, name := range []string{"Authorization", "authorization", "AUTHORIZATION"} {
		header := http.Header{name: {"Bearer t"}}
		h := followHops(t, context.Background(), "http://u:p@a.example/", header, "/x", "https://a.example/y")
		if want := [][]string{{"Bearer t"}, {"Bearer t"}, nil}; !reflect.DeepEqual(h.auth, want) {
			t.Errorf("%s: Authorization %q, want %q", name, h.auth, want)
		}
		h = followHops(t, context.Background(), "https://a.example:8443/", header, "http://a.example:8443/")
		if want := [][]string{{"Bearer t"}, nil}; !reflect.DeepEqual(h.auth, want) {
			t.Errorf("%s, https to http: Authorization %q, want %q", name, h.auth, want)
		}
	}
}

// the policies of the okhttp and urlconnection profiles: the Authorization of the user
// info and the caller's go to none of the hops after another host, port, or scheme;
// urlconnection, which puts the first request's headers back on every hop, does not
// follow a redirect to another scheme at all
func TestRedirectAuthorizationOfTheProfiles(t *testing.T) {
	basic, bearer := []string{"Basic dTpw"}, []string{"Bearer t"}
	for _, c := range []struct {
		name   string
		check  func(*http.Request, []*http.Request) error
		header http.Header
		first  string
		to     []string
		want   [][]string
	}{
		{"okhttp", okhttpRedirect, nil, "http://u:p@a.example/", []string{"/x", "https://a.example/y", "http://a.example/z"},
			[][]string{basic, basic, nil, nil}},
		{"okhttp", okhttpRedirect, nil, "https://u:p@a.example:8443/", []string{"http://a.example:8443/"}, [][]string{basic, nil}},
		{"okhttp", okhttpRedirect, http.Header{"authorization": bearer}, "http://u:p@a.example/",
			[]string{"/x", "https://a.example/y", "http://a.example/z"}, [][]string{bearer, bearer, nil, nil}},
		{"okhttp", okhttpRedirect, http.Header{"Authorization": bearer}, "https://a.example:8443/",
			[]string{"http://a.example:8443/"}, [][]string{bearer, nil}},
		{"urlconnection", urlconnectionRedirect, nil, "http://u:p@a.example/", []string{"/x", "http://b.example/", "http://a.example/"},
			[][]string{basic, basic, nil, nil}},
		{"urlconnection", urlconnectionRedirect, http.Header{"authorization": bearer}, "http://u:p@a.example/",
			[]string{"http://b.example/", "http://a.example/"}, [][]string{bearer, nil, nil}},
		{"urlconnection", urlconnectionRedirect, nil, "https://u:p@a.example:8443/", []string{"http://a.example:8443/"},
			[][]string{basic}},
		{"urlconnection", urlconnectionRedirect, http.Header{"Authorization": bearer}, "http://a.example/",
			[]string{"https://a.example/"}, [][]string{bearer}},
	} {
		h := followHopsWith(t, context.Background(), c.check, c.first, c.header, c.to...)
		if !reflect.DeepEqual(h.auth, c.want) {
			t.Errorf("%s, %s -> %v: Authorization %q, want %q", c.name, c.first, c.to, h.auth, c.want)
		}
	}
}

// the URL of a hop: "/" for an empty path, as for the first URL; the zone of the
// address of the URL before it; with HttpUrl hosts (okhttp), an IPv4-mapped address as
// the IPv4 address
func TestRedirectHopURLs(t *testing.T) {
	for _, c := range []struct {
		first string
		to    string
		want  string
	}{
		{"http://a.example/", "http://b.example?x", "http://b.example/?x"},
		{"http://a.example/", "//b.example#f", "http://b.example/#f"},
		{"http://a.example/", "http://b.example:81", "http://b.example:81/"},
		{"http://a.example/", "HTTP://b.example", "http://b.example/"},
		{"http://a.example/", "https://b.example:443", "https://b.example/"},
		{"http://a.example/", "ws://b.example", "ws://b.example"}, // not http or https: as it is
		{"http://a.example/x", "?y", "http://a.example/x?y"},
		{"http://[fe80::1%25eth0]:8080/", "http://[fe80::1]:8080/x", "http://[fe80::1%25eth0]:8080/x"},
		{"http://[fe80::1%25eth0]/", "http://[FE80:0::1]/x", "http://[fe80::1%25eth0]/x"},
		{"http://[fe80::1%25eth0]/", "/x", "http://[fe80::1%25eth0]/x"},
		{"http://a.example/", "http://[::ffff:7f00:1]/x", "http://[::ffff:7f00:1]/x"},
		{"http://a.example/#f", "/x", "http://a.example/x#f"}, // the fragment of the request
		{"http://a.example/#f", "//b.example?y", "http://b.example/?y#f"},
		{"http://a.example/#f", "/x#g", "http://a.example/x#g"},
		{"http://a.example/#f%20g", "/x", "http://a.example/x#f%20g"},
		{"http://a.example/#a%2Fb%41", "/x", "http://a.example/x#a%2Fb%41"}, // RawFragment
		{"http://a.example/x#f", "#", "http://a.example/x"},                 // an empty fragment
		{"http://a.example/x?q#f", "#", "http://a.example/x?q"},
		{"http://a.example/x#f", "/y#", "http://a.example/y"},
		{"http://a.example/x#f", "#g", "http://a.example/x#g"},
	} {
		h := followHops(t, context.Background(), c.first, nil, c.to)
		if len(h.hops) != 2 || h.hops[1] != c.want {
			t.Errorf("%s -> %s: hops %q, want %q", c.first, c.to, h.hops, c.want)
		}
	}
	ctx := http.WithHttpUrlHosts(context.Background())
	for to, want := range map[string]string{"http://[::ffff:7f00:1]/x": "http://127.0.0.1/x",
		"http://[::FFFF:127.0.0.1]:81": "http://127.0.0.1:81/", "http://[::1]/": "http://[::1]/"} {
		h := followHops(t, ctx, "http://a.example/", nil, to)
		if len(h.hops) != 2 || h.hops[1] != want {
			t.Errorf("HttpUrl hosts, %s: hops %q, want %q", to, h.hops, want)
		}
	}
	// chained: each hop has that of the one before it, as in Fetch and requests
	h := followHops(t, context.Background(), "http://a.example/#f", nil, "/m#g", "/z")
	if want := []string{"http://a.example/#f", "http://a.example/m#g", "http://a.example/z#g"}; !reflect.DeepEqual(h.hops, want) {
		t.Errorf("chained fragments: hops %q, want %q", h.hops, want)
	}
	// an empty fragment ends the chain of them; requests would give /z#f, browsers /z#
	h = followHops(t, context.Background(), "http://a.example/#f", nil, "/m#", "/z")
	if want := []string{"http://a.example/#f", "http://a.example/m", "http://a.example/z"}; !reflect.DeepEqual(h.hops, want) {
		t.Errorf("empty fragment: hops %q, want %q", h.hops, want)
	}
	// okhttp's HttpUrl.resolve: the fragment of the Location only
	ctx = http.WithLocationFragment(context.Background())
	for to, want := range map[string]string{"/x": "http://a.example/x", "/x#g": "http://a.example/x#g",
		"#": "http://a.example/", "?q": "http://a.example/?q"} {
		h := followHops(t, ctx, "http://a.example/#f", nil, to)
		if len(h.hops) != 2 || h.hops[1] != want {
			t.Errorf("Location fragment, %s: hops %q, want %q", to, h.hops, want)
		}
	}
}
