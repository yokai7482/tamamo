package tamamo

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestEnvironProxies(t *testing.T) {
	got := environProxies([]string{"=C:=C:\\x", "PATH=/bin", "HTTPS_PROXY=http://a:1", "https_proxy=http://b:2",
		"All_Proxy=socks5://c:3", "NO_PROXY=x", "FTP_PROXY=http://f:4"})
	if got["https"] != [2]string{"http://b:2", "https_proxy"} || got["all"] != [2]string{"socks5://c:3", "All_Proxy"} ||
		got["no"] != [2]string{"x", "NO_PROXY"} || len(got) != 3 {
		t.Fatalf("%v", got)
	}
	// an empty lowercase variable removes the uppercase one
	if got := environProxies([]string{"HTTP_PROXY=http://a:1", "http_proxy="}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	// httpoxy: a CGI program ignores HTTP_PROXY, not http_proxy
	if got := environProxies([]string{"REQUEST_METHOD=GET", "HTTP_PROXY=http://a:1"}); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	if got := environProxies([]string{"REQUEST_METHOD=GET", "http_proxy=http://a:1"}); got["http"][0] != "http://a:1" {
		t.Fatalf("%v", got)
	}
}

func TestNoProxyMatches(t *testing.T) {
	n, err := parseNoProxy([]string{"example.com, .internal:8443 10.0.0.0/8", "[::1] 192.168.0.0/255.255.0.0"}, "no_proxy")
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]bool{
		"https://example.com/":       true,
		"https://www.EXAMPLE.com./":  true,
		"https://notexample.com/":    false,
		"https://a.internal:8443/":   true,
		"https://a.internal/":        false,
		"http://10.20.30.40/":        true,
		"http://[::ffff:10.0.0.1]/":  false,
		"http://[::1]:9/":            true,
		"http://192.168.7.7/":        true,
		"http://192.169.0.1/":        false,
		"wss://example.com/ws":       true,
		"http://example.org/":        false,
		"https://xn--bcher-kva.com/": false,
	} {
		u, _ := url.Parse(raw)
		if n.matches(u) != want {
			t.Errorf("%s: want %v", raw, want)
		}
	}
	for _, bad := range []string{"[::1", "10.0.0.0/33", "a/b", "h:99999", "h:x", "."} {
		if _, err := parseNoProxy([]string{bad}, "NO_PROXY"); err == nil || !strings.Contains(err.Error(), "NO_PROXY entry") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	star, _ := parseNoProxy([]string{"a.example *"}, "no_proxy")
	if u, _ := url.Parse("http://anything/"); !star.matches(u) {
		t.Fatal("* matches every host")
	}
}

// forwardProxy is a plain HTTP proxy for http:// URLs: it answers each request itself
// with the absolute URL it was asked for.
func forwardProxy(t *testing.T) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String())
		mu.Unlock()
		_, _ = io.WriteString(w, "via proxy "+r.URL.String())
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func getBody(t *testing.T, s *Session, u string) (string, error) {
	t.Helper()
	resp, err := s.Client().Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestEnvironmentProxyLoopback(t *testing.T) {
	proxy, seen := forwardProxy(t)
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct")
	}))
	t.Cleanup(direct.Close)
	env := []string{"HTTP_PROXY=" + proxy, "NO_PROXY=localhost"}
	newS := func(opts ...Option) *Session {
		s, err := NewSession(append([]Option{WithProfile("chrome_160"), withEnviron(env)}, opts...)...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}

	// the environment's proxy, by default
	body, err := getBody(t, newS(), "http://tamamo.test/a")
	if err != nil || body != "via proxy http://tamamo.test/a" {
		t.Fatalf("%q %v", body, err)
	}
	// NO_PROXY: the loopback server by its name goes direct, through its own engine session
	local := strings.Replace(direct.URL, "127.0.0.1", "localhost", 1)
	if body, err := getBody(t, newS(), local+"/b"); err != nil || body != "direct" {
		t.Fatalf("%q %v", body, err)
	}
	// WithNoProxy replaces NO_PROXY
	if body, err := getBody(t, newS(WithNoProxy("tamamo.test")), local+"/c"); err != nil || !strings.HasPrefix(body, "via proxy") {
		t.Fatalf("%q %v", body, err)
	}
	// WithTrustEnv(false) and WithProxy("") ignore the environment
	for _, opt := range []Option{WithTrustEnv(false), WithProxy("")} {
		if body, err := getBody(t, newS(opt), direct.URL+"/d"); err != nil || body != "direct" {
			t.Fatalf("%q %v", body, err)
		}
	}
	if n := len(seen()); n != 2 {
		t.Fatalf("the proxy saw %d requests: %v", n, seen())
	}
}

func TestEnvironmentProxyErrors(t *testing.T) {
	_, err := NewSession(WithProfile("chrome_160"), withEnviron([]string{"HTTPS_PROXY=ftp://127.0.0.1:21"}))
	var e *Error
	if !errors.As(err, &e) || e.Kind != "session_configuration" || !strings.Contains(e.Message, "HTTPS_PROXY") ||
		!strings.Contains(e.Message, "trust_env=False ignores it") {
		t.Fatalf("%v", err)
	}
	// WithTrustEnv(false) does not read it
	s, err := NewSession(WithTrustEnv(false), withEnviron([]string{"HTTPS_PROXY=ftp://127.0.0.1:21"}))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	_, err = NewSession(WithNoProxy("[::1"))
	if !errors.As(err, &e) || !strings.Contains(e.Message, "no_proxy entry '[::1': missing ]") {
		t.Fatalf("%v", err)
	}
	// HTTP/3 over an HTTP proxy of the environment: the error names the variable
	s, err = NewSession(WithProfile("chrome_160"), WithHTTPVersion("3"),
		withEnviron([]string{"HTTPS_PROXY=http://127.0.0.1:9"}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, err = s.Client().Get("https://tamamo.test/")
	if !errors.As(err, &e) || !strings.Contains(e.Message, "the proxy comes from HTTPS_PROXY") {
		t.Fatalf("%v", err)
	}
}

// TestEnvironNamesOnWindows: on Windows the process's variable names are read in
// upper case, as Python's os.environ reads them there: a lowercase name does not win
// over an uppercase one, and REQUEST_METHOD drops an http_proxy too.
func TestEnvironNamesOnWindows(t *testing.T) {
	up := upperNames([]string{"=C:=C:\\x", "http_proxy=http://a:1", "Https_Proxy=http://b:2", "request_method=GET"})
	if strings.Join(up, " ") != "=C:=C:\\x HTTP_PROXY=http://a:1 HTTPS_PROXY=http://b:2 REQUEST_METHOD=GET" {
		t.Fatalf("%q", up)
	}
	if got := environProxies(up); len(got) != 1 || got["https"] != [2]string{"http://b:2", "HTTPS_PROXY"} {
		t.Fatalf("%v", got)
	}
	t.Setenv("REQUEST_METHOD", "GET")
	t.Setenv("http_proxy", "http://127.0.0.1:3128")
	got := environProxies((&config{}).environ())
	_, kept := got["http"]
	if runtime.GOOS == "windows" {
		if kept {
			t.Fatalf("http_proxy kept under REQUEST_METHOD: %v", got)
		}
	} else if !kept || got["http"][1] != "http_proxy" {
		t.Fatalf("POSIX: the lowercase http_proxy is kept under REQUEST_METHOD: %v", got)
	}
}
