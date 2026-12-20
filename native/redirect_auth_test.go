package native

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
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

// methodLog: a RoundTripper that answers with the statuses of codes (each a redirect to
// the next path) and then a 200, and records the method, the body, and the headers of
// every hop that a redirect may drop (and Authorization)
type methodLog struct {
	codes []int
	hops  []string
}

func (m *methodLog) RoundTrip(req *http.Request) (*http.Response, error) {
	body := ""
	if req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		body = string(b)
	}
	var names []string
	for _, name := range append(methodChangeHeaders[:len(methodChangeHeaders):len(methodChangeHeaders)], "authorization") {
		if len(foldKeys(req.Header, name)) > 0 {
			names = append(names, name)
		}
	}
	m.hops = append(m.hops, req.Method+" "+body+" "+strings.Join(names, ","))
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}
	if n := len(m.hops); n <= len(m.codes) {
		resp.StatusCode = m.codes[n-1]
		resp.Header.Set("Location", "/"+strings.Repeat("x", n))
	}
	return resp, nil
}

// the method, body, and headers of each hop: browsers (fhttp), okhttp's
// buildRedirectRequest, and HttpURLConnection's followUpRequest; a header dropped with
// the body stays dropped on the redirects after it, whose requests copy the first one
func TestRedirectMethodAndHeaders(t *testing.T) {
	const all = "content-type,content-encoding,content-language,content-location,origin"
	const kept = "content-encoding,content-language,content-location,origin"
	mixedCase := http.Header{"content-type": {"text/plain"}, "ORIGIN": {"http://o.example"}, "authorization": {"Basic YTpi"}}
	for _, c := range []struct {
		name   string
		check  func(*http.Request, []*http.Request) error
		method string
		codes  []int
		want   []string
		header   http.Header // the headers of the first request, when not the usual ones
		bodyless bool        // the first request has no body
	}{
		{"browser", nil, "POST", []int{302, 302}, []string{"POST B " + all, "GET  ", "GET  "}, nil, false},
		{"browser", nil, "POST", []int{303, 307}, []string{"POST B " + all, "GET  ", "GET  "}, nil, false},
		{"browser", nil, "PUT", []int{301, 302, 307}, []string{"PUT B " + all, "PUT B " + all, "PUT B " + all, "PUT B " + all}, nil, false},
		{"browser", nil, "PROPFIND", []int{303}, []string{"PROPFIND B " + all, "GET  "}, nil, false},
		{"okhttp", okhttpRedirect, "POST", []int{302, 302}, []string{"POST B " + all, "GET  " + kept, "GET  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "PUT", []int{301}, []string{"PUT B " + all, "GET  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "DELETE", []int{307, 302}, []string{"DELETE B " + all, "DELETE B " + all, "GET  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "PROPFIND", []int{303, 302}, []string{"PROPFIND B " + all, "PROPFIND B " + all, "PROPFIND B " + all}, nil, false},
		{"okhttp", okhttpRedirect, "POST", []int{303, 307}, []string{"POST B " + all, "GET  " + kept, "GET  " + kept}, nil, false},
		{"urlconnection", urlconnectionRedirect, "DELETE", []int{302, 302}, []string{"DELETE B " + all, "GET  " + kept, "GET  " + kept}, nil, false},
		{"urlconnection", urlconnectionRedirect, "PROPFIND", []int{303}, []string{"PROPFIND B " + all, "PROPFIND B " + kept}, nil, false},
		{"urlconnection", urlconnectionRedirect, "POST", []int{307}, []string{"POST B " + all}, nil, false},
		{"okhttp", okhttpRedirect, "POST", []int{302, 307, 302}, []string{"POST B " + all, "GET  " + kept, "GET  " + kept, "GET  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "PUT", []int{307, 302}, []string{"PUT B " + all, "PUT B " + all, "GET  " + kept}, nil, false},
		{"urlconnection", urlconnectionRedirect, "TRACE", []int{302, 303}, []string{"TRACE B " + all, "TRACE B " + all, "TRACE B " + all}, nil, false},
		{"urlconnection", urlconnectionRedirect, "OPTIONS", []int{301}, []string{"OPTIONS B " + all, "GET  " + kept}, nil, false},
		// a GET or HEAD with a body loses it on 301, 302 and 303, with the body headers
		{"browser", nil, "GET", []int{302, 307}, []string{"GET B " + all, "GET  ", "GET  "}, nil, false},
		{"okhttp", okhttpRedirect, "GET", []int{302, 307}, []string{"GET B " + all, "GET  " + kept, "GET  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "HEAD", []int{301}, []string{"HEAD B " + all, "HEAD  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "GET", []int{307}, []string{"GET B " + all, "GET B " + all}, nil, false},
		{"urlconnection", urlconnectionRedirect, "GET", []int{303, 302}, []string{"GET B " + all, "GET  " + kept, "GET  " + kept}, nil, false},
		{"browser", nil, "GET", []int{307, 302}, []string{"GET B " + all, "GET B " + all, "GET  "}, nil, false},
		{"okhttp", okhttpRedirect, "GET", []int{307, 302}, []string{"GET B " + all, "GET B " + all, "GET  " + kept}, nil, false},
		{"urlconnection", urlconnectionRedirect, "GET", []int{307, 302}, []string{"GET B " + all, "GET B " + all, "GET  " + kept}, nil, false},
		{"browser", nil, "HEAD", []int{302}, []string{"HEAD B " + all, "HEAD  "}, nil, false},
		{"urlconnection", urlconnectionRedirect, "HEAD", []int{302}, []string{"HEAD B " + all, "HEAD  " + kept}, nil, false},
		// urlconnection: a method of its own keeps it on 303, and 307 after TRACE is the response
		{"urlconnection", urlconnectionRedirect, "FOO", []int{303}, []string{"FOO B " + all, "FOO B " + all}, nil, false},
		{"urlconnection", urlconnectionRedirect, "TRACE", []int{307}, []string{"TRACE B " + all}, nil, false},
		// okhttp and HttpURLConnection follow a 300 as a 302; browsers return it
		{"browser", nil, "POST", []int{300}, []string{"POST B " + all}, nil, false},
		{"okhttp", okhttpRedirect, "POST", []int{300}, []string{"POST B " + all, "GET  " + kept}, nil, false},
		{"okhttp", okhttpRedirect, "PROPFIND", []int{300}, []string{"PROPFIND B " + all, "PROPFIND B " + all}, nil, false},
		{"urlconnection", urlconnectionRedirect, "TRACE", []int{300}, []string{"TRACE B " + all, "TRACE B " + all}, nil, false},
		// a request without a body keeps its headers while the method stays
		{"browser", nil, "GET", []int{302}, []string{"GET  " + all, "GET  " + all}, nil, true},
		{"browser", nil, "POST", []int{302}, []string{"POST  " + all, "GET  "}, nil, true},
		{"okhttp", okhttpRedirect, "GET", []int{302}, []string{"GET  " + all, "GET  " + all}, nil, true},
		{"okhttp", okhttpRedirect, "DELETE", []int{307, 302}, []string{"DELETE  " + all, "DELETE  " + all, "GET  " + kept}, nil, true},
		{"urlconnection", urlconnectionRedirect, "GET", []int{302, 302}, []string{"GET  " + all, "GET  " + all, "GET  " + all}, nil, true},
		{"urlconnection", urlconnectionRedirect, "TRACE", []int{303}, []string{"TRACE  " + all, "TRACE  " + all}, nil, true},
		// headers in other letter cases, and Authorization on the same host
		{"okhttp", okhttpRedirect, "POST", []int{302, 307}, []string{"POST B content-type,origin,authorization",
			"GET  origin,authorization", "GET  origin,authorization"}, mixedCase, false},
		{"okhttp", okhttpRedirect, "PROPFIND", []int{303}, []string{"PROPFIND B content-type,origin,authorization",
			"PROPFIND B content-type,origin,authorization"}, mixedCase, false},
		{"urlconnection", urlconnectionRedirect, "PUT", []int{302}, []string{"PUT B content-type,origin,authorization",
			"GET  origin,authorization"}, mixedCase, false},
		{"browser", nil, "POST", []int{301, 307}, []string{"POST B content-type,origin,authorization",
			"GET  authorization", "GET  authorization"}, mixedCase, false},
	} {
		m := &methodLog{codes: c.codes}
		var body io.Reader = strings.NewReader("B")
		if c.bodyless {
			body = nil
		}
		req, err := http.NewRequest(c.method, "http://a.example/", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = c.header.Clone()
		if c.header == nil {
			req.Header = http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"identity"},
				"Content-Language": {"de"}, "Content-Location": {"/c"}, "Origin": {"http://o.example"}}
		}
		resp, err := (&http.Client{Transport: m, CheckRedirect: c.check, FollowMultipleChoices: c.check != nil}).Do(req)
		if err != nil {
			t.Fatalf("%s %s %v: %v", c.name, c.method, c.codes, err)
		}
		_ = resp.Body.Close()
		if !reflect.DeepEqual(m.hops, c.want) {
			t.Errorf("%s %s %v: hops %q, want %q", c.name, c.method, c.codes, m.hops, c.want)
		}
	}
}

// followsRedirect takes a 300 only for okhttp and urlconnection style
// (FollowMultipleChoices), and checkRedirect reads allow_redirects from the control
// of each request, not from the session's client
func TestFollowsRedirectAndCheckRedirect(t *testing.T) {
	req, err := http.NewRequest("GET", "http://a.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		code     int
		location string
		multiple bool
		want     bool
	}{
		{300, "/to", false, false},
		{300, "/to", true, true},
		{300, "", true, false},
		{302, "/to", false, true},
		{302, "", false, false},
		{304, "/to", true, false},
		{308, "/to", false, true},
	} {
		resp := &http.Response{StatusCode: c.code, Header: http.Header{}}
		if c.location != "" {
			resp.Header.Set("Location", c.location)
		}
		if got := followsRedirect(req, resp, c.multiple); got != c.want {
			t.Errorf("followsRedirect(%d, %q, %v) = %v, want %v", c.code, c.location, c.multiple, got, c.want)
		}
	}

	policyCalls := 0
	policy := func(*http.Request, []*http.Request) error { policyCalls++; return nil }
	at := func(follow bool) *http.Request {
		return req.WithContext(withControl(context.Background(), &reqControl{follow: follow}))
	}
	via := func(n int) []*http.Request { return make([]*http.Request, n) }
	if err := checkRedirect(policy)(at(false), via(1)); err != http.ErrUseLastResponse || policyCalls != 0 {
		t.Errorf("allow_redirects=False: %v, policy called %d times", err, policyCalls)
	}
	if err := checkRedirect(policy)(at(true), via(1)); err != nil || policyCalls != 1 {
		t.Errorf("allow_redirects=True: %v, policy called %d times", err, policyCalls)
	}
	if err := checkRedirect(nil)(at(true), via(20)); err != nil {
		t.Errorf("the 20th redirect: %v", err)
	}
	if err := checkRedirect(nil)(at(true), via(21)); err == nil || err.Error() != "stopped after 20 redirects" {
		t.Errorf("the 21st redirect: %v", err)
	}
	if err := checkRedirect(nil)(req, via(1)); err != nil {
		t.Errorf("a request without a control: %v", err)
	}
}

// loopTransport answers every request with a 302 to the same URL
type loopTransport struct{ n int }

func (l *loopTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	l.n++
	return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/"}},
		Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
}

// checkRedirect(nil) stops where fhttp's defaultCheckRedirect does, with its message
// (errorPayload maps it to TooManyRedirects)
func TestCheckRedirectIsFhttpsDefault(t *testing.T) {
	run := func(check func(*http.Request, []*http.Request) error) (int, string) {
		req, err := http.NewRequest("GET", "http://a.example/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req = req.WithContext(withControl(context.Background(), &reqControl{follow: true}))
		l := &loopTransport{}
		_, err = (&http.Client{Transport: l, CheckRedirect: check}).Do(req)
		if err == nil {
			t.Fatal("a redirect loop did not stop")
		}
		return l.n, err.Error()
	}
	wantN, wantErr := run(nil)
	if n, err := run(checkRedirect(nil)); n != wantN || err != wantErr {
		t.Errorf("checkRedirect(nil): %d requests, %q; fhttp: %d, %q", n, err, wantN, wantErr)
	}
}

// a session client decides redirects by checkRedirect, and follows a 300 in okhttp
// and urlconnection style only
func TestSessionClientRedirectFields(t *testing.T) {
	for _, c := range []struct {
		style, ja3 string
		multiple   bool
	}{{"", "", false}, {"okhttp", "", true}, {"urlconnection", "", true}, {"okhttp", testJa3, true}} {
		in := map[string]any{"requestMethod": "GET", "requestUrl": "http://a.example/", "tlsClientIdentifier": "chrome_152",
			"sessionId": fmt.Sprintf("redirect-fields-%s-%v", c.style, c.ja3 != ""), "headers": map[string]string{},
			"headerOrder": []string{}, "timeoutMilliseconds": 5000, "followRedirects": false, "headerStyle": c.style}
		if c.ja3 != "" {
			in["tlsClientIdentifier"] = ""
			in["customTlsClient"] = map[string]any{"ja3String": c.ja3, "chromeDefaultsProfile": "chrome_152"}
		}
		raw, _ := json.Marshal(in)
		var req src.RequestInput
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Fatal(err)
		}
		client, id, _, cerr := createPatchedClient(req, raw)
		if cerr != nil {
			t.Fatalf("%q: %v", c.style, cerr)
		}
		hc := reflect.ValueOf(client).Elem().FieldByName("Client")
		if hc.FieldByName("CheckRedirect").IsNil() || hc.FieldByName("FollowMultipleChoices").Bool() != c.multiple {
			t.Errorf("%q ja3=%v: CheckRedirect nil %v, FollowMultipleChoices %v", c.style, c.ja3 != "",
				hc.FieldByName("CheckRedirect").IsNil(), hc.FieldByName("FollowMultipleChoices").Bool())
		}
		removePatchedSession(id)
	}
}
