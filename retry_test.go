package tamamo

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// flakyServer answers the first `fail` requests with code (and header Retry-After
// when retryAfter is set), the rest with 200 and the request body.
func flakyServer(t *testing.T, fail, code int, retryAfter string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+string(body)+" key="+r.Header.Get("Idempotency-Key"))
		n := len(seen)
		mu.Unlock()
		if n <= fail {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "busy")
			return
		}
		_, _ = io.WriteString(w, "ok "+string(body))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func retrySession(t *testing.T, r Retry, opts ...Option) *Session {
	t.Helper()
	s, err := NewSession(append([]Option{WithProfile("chrome_160"), WithTrustEnv(false), WithRetry(r)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func send(t *testing.T, s *Session, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestRetryStatus(t *testing.T) {
	srv, seen := flakyServer(t, 1, 503, "")
	r := NewRetry(2)
	r.Backoff, r.Statuses = 0, []int{503}
	s := retrySession(t, r)
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	resp, body := send(t, s, req)
	if resp.StatusCode != 200 || body != "ok " || Info(resp).Attempts != 2 || len(seen()) != 2 {
		t.Fatalf("%d %q attempts=%d seen=%v", resp.StatusCode, body, Info(resp).Attempts, seen())
	}
	// the retries run out: the last response is returned
	srv2, seen2 := flakyServer(t, 10, 503, "")
	req, _ = http.NewRequest("GET", srv2.URL+"/", nil)
	resp, body = send(t, s, req)
	if resp.StatusCode != 503 || body != "busy" || Info(resp).Attempts != 3 || len(seen2()) != 3 {
		t.Fatalf("%d %q attempts=%d", resp.StatusCode, body, Info(resp).Attempts)
	}
	// a status not in Statuses is returned as it is
	srv3, seen3 := flakyServer(t, 1, 500, "")
	req, _ = http.NewRequest("GET", srv3.URL+"/", nil)
	if resp, _ = send(t, s, req); resp.StatusCode != 500 || len(seen3()) != 1 || Info(resp).Attempts != 1 {
		t.Fatalf("%d %v", resp.StatusCode, seen3())
	}
}

func TestRetryMethods(t *testing.T) {
	r := NewRetry(1)
	r.Backoff, r.Statuses = 0, []int{503}
	// POST is not idempotent: not repeated
	srv, seen := flakyServer(t, 1, 503, "")
	s := retrySession(t, r)
	req, _ := http.NewRequest("POST", srv.URL+"/", strings.NewReader("a=1"))
	if resp, _ := send(t, s, req); resp.StatusCode != 503 || len(seen()) != 1 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	// with an Idempotency-Key it is, with the same body
	srv, seen = flakyServer(t, 1, 503, "")
	req, _ = http.NewRequest("POST", srv.URL+"/", strings.NewReader("a=1"))
	req.Header.Set("Idempotency-Key", "k1")
	if resp, body := send(t, s, req); resp.StatusCode != 200 || body != "ok a=1" ||
		strings.Join(seen(), "|") != "POST a=1 key=k1|POST a=1 key=k1" {
		t.Fatalf("%d %q %v", resp.StatusCode, body, seen())
	}
	// a session Idempotency-Key counts; the request can remove it
	keyedSession := retrySession(t, r, WithHeaders(http.Header{"Idempotency-Key": {"s"}}))
	srv, seen = flakyServer(t, 1, 503, "")
	req, _ = http.NewRequest("POST", srv.URL+"/", strings.NewReader("b"))
	if resp, _ := send(t, keyedSession, req); resp.StatusCode != 200 || len(seen()) != 2 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	srv, seen = flakyServer(t, 1, 503, "")
	req, _ = http.NewRequest("POST", srv.URL+"/", strings.NewReader("b"))
	req.Header["Idempotency-Key"] = nil
	if resp, _ := send(t, keyedSession, req); resp.StatusCode != 503 || len(seen()) != 1 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	// AllMethods: POST is repeated
	all := r
	all.AllMethods = true
	srv, seen = flakyServer(t, 1, 503, "")
	req, _ = http.NewRequest("POST", srv.URL+"/", strings.NewReader("c"))
	if resp, body := send(t, retrySession(t, all), req); resp.StatusCode != 200 || body != "ok c" || len(seen()) != 2 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	// Methods names the methods; a body without GetBody is sent once
	only := r
	only.Methods = []string{"post"}
	srv, seen = flakyServer(t, 1, 503, "")
	req, _ = http.NewRequest("POST", srv.URL+"/", io.NopCloser(strings.NewReader("d")))
	if resp, _ := send(t, retrySession(t, only), req); resp.StatusCode != 503 || len(seen()) != 1 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	srv, seen = flakyServer(t, 1, 503, "")
	req, _ = http.NewRequest("POST", srv.URL+"/", strings.NewReader("d"))
	if resp, _ := send(t, retrySession(t, only), req); resp.StatusCode != 200 || len(seen()) != 2 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
}

func TestRetryAfter(t *testing.T) {
	r := NewRetry(1)
	r.Backoff, r.Statuses = 0, []int{429}
	srv, seen := flakyServer(t, 1, 429, "1")
	s := retrySession(t, r)
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	start := time.Now()
	if resp, _ := send(t, s, req); resp.StatusCode != 200 || len(seen()) != 2 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Fatalf("Retry-After: 1 waited %v", d)
	}
	// longer than MaxBackoff: the response is returned
	srv, seen = flakyServer(t, 1, 429, "120")
	req, _ = http.NewRequest("GET", srv.URL+"/", nil)
	if resp, _ := send(t, s, req); resp.StatusCode != 429 || len(seen()) != 1 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	// IgnoreRetryAfter: the backoff (0) instead
	ignore := r
	ignore.IgnoreRetryAfter = true
	srv, seen = flakyServer(t, 1, 429, "120")
	req, _ = http.NewRequest("GET", srv.URL+"/", nil)
	if resp, _ := send(t, retrySession(t, ignore), req); resp.StatusCode != 200 || len(seen()) != 2 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for value, want := range map[string]time.Duration{"7": 7 * time.Second, " 0 ": 0,
		"Fri, 02 Jan 2026 03:04:15 GMT": 10 * time.Second, "Fri, 02 Jan 2026 03:00:00 GMT": 0} {
		if got, ok := retryAfter(value, now); !ok || got != want {
			t.Errorf("%q: %v %v", value, got, ok)
		}
	}
	for _, bad := range []string{"", "-1", "1.5", "soon"} {
		if _, ok := retryAfter(bad, now); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestRetryErrors(t *testing.T) {
	// a refused connection: the server saw nothing, so even POST is repeated
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	r := NewRetry(2)
	r.Backoff = 0
	s := retrySession(t, r)
	req, _ := http.NewRequest("POST", "http://"+addr+"/", strings.NewReader("x"))
	_, err = s.Do(req)
	var e *Error
	if !errors.As(err, &e) || e.Kind != "connect" || e.Attempts != 3 {
		t.Fatalf("%v kind=%v attempts=%v", err, e.Kind, e.Attempts)
	}
	// a connection closed after the request was read: GET is repeated, POST is not
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		n := hits
		mu.Unlock()
		if n%2 == 1 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	req, _ = http.NewRequest("GET", srv.URL+"/", nil)
	if resp, body := send(t, s, req); body != "ok" || Info(resp).Attempts != 2 {
		t.Fatalf("%q %d", body, Info(resp).Attempts)
	}
	req, _ = http.NewRequest("POST", srv.URL+"/", strings.NewReader("x"))
	_, err = s.Do(req)
	if !errors.As(err, &e) || e.Attempts != 1 || e.Stage == "connect" {
		t.Fatalf("%v attempts=%d stage=%s", err, e.Attempts, e.Stage)
	}
	// a cancelled context ends the retries
	srv2, seen := flakyServer(t, 10, 503, "")
	slow := NewRetry(5)
	slow.Backoff, slow.Statuses = 10*time.Second, []int{503}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ = http.NewRequestWithContext(ctx, "GET", srv2.URL+"/", nil)
	start := time.Now()
	if _, err = retrySession(t, slow).Do(req); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	if len(seen()) != 1 {
		t.Fatalf("%v", seen())
	}
}

func TestRetryOptions(t *testing.T) {
	// without WithRetry a request is sent once; ContextWithRetry sets one request's policy
	srv, seen := flakyServer(t, 1, 503, "")
	s := retrySession(t, Retry{})
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	if resp, _ := send(t, s, req); resp.StatusCode != 503 || Info(resp).Attempts != 1 {
		t.Fatal(resp.StatusCode)
	}
	r := Retry{Total: 1, Statuses: []int{503}}
	req, _ = http.NewRequestWithContext(ContextWithRetry(context.Background(), r), "GET", srv.URL+"/", nil)
	if resp, _ := send(t, s, req); resp.StatusCode != 200 || len(seen()) != 2 {
		t.Fatalf("%d %v", resp.StatusCode, seen())
	}
	for _, bad := range []Retry{{Total: -1}, {Backoff: -1}, {MaxBackoff: -1}, {Statuses: []int{99}}, {Statuses: []int{600}}} {
		_, err := NewSession(WithRetry(bad))
		var e *Error
		if !errors.As(err, &e) || e.Kind != "session_configuration" || !strings.HasPrefix(e.Message, "retries: ") {
			t.Errorf("%+v: %v", bad, err)
		}
		req, _ = http.NewRequestWithContext(ContextWithRetry(context.Background(), bad), "GET", srv.URL+"/", nil)
		if _, err := s.Do(req); !errors.As(err, &e) || e.Kind != "session_configuration" {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	p := NewRetry(3)
	for attempt, limit := range map[int]time.Duration{1: 500 * time.Millisecond, 2: time.Second, 3: 2 * time.Second,
		70: 30 * time.Second} {
		for i := 0; i < 20; i++ {
			if d := p.pause(attempt); d < limit/2 || d > limit {
				t.Fatalf("attempt %d: %v", attempt, d)
			}
		}
	}
}

// TestRetryLargeReplayableBody: a body with GetBody is sent again whatever its size
// (over 1 MiB it is streamed), as Python retries a bytes body; one without GetBody is
// sent once, as Python does not retry an iterator body.
func TestRetryLargeReplayableBody(t *testing.T) {
	var mu sync.Mutex
	var sizes []int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		mu.Lock()
		sizes = append(sizes, n)
		first := len(sizes) == 1
		mu.Unlock()
		if first {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	s := retrySession(t, Retry{Total: 2, Statuses: []int{503}})
	const size = 2 << 20
	req, _ := http.NewRequest("PUT", srv.URL, strings.NewReader(strings.Repeat("x", size)))
	resp, _ := send(t, s, req)
	mu.Lock()
	got := append([]int64(nil), sizes...)
	sizes = nil
	mu.Unlock()
	if resp.StatusCode != 200 || Info(resp).Attempts != 2 || len(got) != 2 || got[0] != size || got[1] != size {
		t.Fatalf("status %d attempts %d sizes %v", resp.StatusCode, Info(resp).Attempts, got)
	}
	req, _ = http.NewRequest("PUT", srv.URL, io.NopCloser(strings.NewReader(strings.Repeat("x", size))))
	resp, _ = send(t, s, req)
	mu.Lock()
	got = append([]int64(nil), sizes...)
	mu.Unlock()
	if resp.StatusCode != 503 || Info(resp).Attempts != 1 || len(got) != 1 {
		t.Fatalf("status %d attempts %d sizes %v", resp.StatusCode, Info(resp).Attempts, got)
	}
}
