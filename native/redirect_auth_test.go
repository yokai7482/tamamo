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
	h := &hopLog{to: to}
	req, err := http.NewRequestWithContext(ctx, "GET", first, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := (&http.Client{Transport: h}).Do(req)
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
		{"http://a.example/x", "?y", "http://a.example/x?y"},
		{"http://[fe80::1%25eth0]:8080/", "http://[fe80::1]:8080/x", "http://[fe80::1%25eth0]:8080/x"},
		{"http://[fe80::1%25eth0]/", "http://[FE80:0::1]/x", "http://[fe80::1%25eth0]/x"},
		{"http://[fe80::1%25eth0]/", "/x", "http://[fe80::1%25eth0]/x"},
		{"http://a.example/", "http://[::ffff:7f00:1]/x", "http://[::ffff:7f00:1]/x"},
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
}
