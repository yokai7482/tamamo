package tamamo

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yokai7482/tamamo/native"
)

// within fails the test when f does not return in time (a regression here would hang:
// the sessions of these tests have no time limits).
func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		buf := make([]byte, 1<<20)
		t.Fatalf("%s did not end within %v\n%s", what, d, buf[:runtime.Stack(buf, true)])
	}
}

// settledGoroutines waits until the goroutine count drops to base (or 10 s pass).
func settledGoroutines(base int) int {
	n := runtime.NumGoroutine()
	for i := 0; i < 100 && n > base; i++ {
		time.Sleep(100 * time.Millisecond)
		runtime.GC()
		n = runtime.NumGoroutine()
	}
	return n
}

func kindOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// TestCloseAbortsInflight: Close ends requests waiting for their response (kind
// "cancelled") and bodies being read (kind "stream_closed"), over HTTP/1.1 and HTTP/2,
// with Timeouts{} (no limits).
func TestCloseAbortsInflight(t *testing.T) {
	for _, version := range []string{"1.1", "2"} {
		t.Run(version, func(t *testing.T) {
			release := make(chan struct{})
			srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/stream" {
					_, _ = io.WriteString(w, "first")
					w.(http.Flusher).Flush()
				}
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			defer close(release)
			s, err := NewSession(WithProfile("chrome_160"), WithVerify(false), WithTrustEnv(false),
				WithTimeout(Timeouts{}), WithHTTPVersion(version))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			req, _ := http.NewRequest("GET", srv.URL+"/stream", nil)
			resp, err := s.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			const n = 10
			var wg sync.WaitGroup
			errs := make(chan error, n)
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					req, _ := http.NewRequest("GET", srv.URL+"/wait", nil)
					resp, err := s.Do(req)
					if resp != nil {
						resp.Body.Close()
					}
					errs <- err
				}()
			}
			// a pending body read ends too
			readErr := make(chan error, 1)
			go func() {
				_, err := io.ReadAll(resp.Body)
				readErr <- err
			}()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) && intOf(native.DebugStats()["inflight"]) < n {
				time.Sleep(20 * time.Millisecond)
			}
			time.Sleep(200 * time.Millisecond)
			_ = s.Close()
			within(t, 10*time.Second, "the requests after Close", wg.Wait)
			close(errs)
			for err := range errs {
				// "session_closed": one that had not reached the engine before Close
				if k := kindOf(err); k != "cancelled" && k != "session_closed" {
					t.Errorf("pending Do: %v (kind %q)", err, k)
				}
			}
			select {
			case err := <-readErr:
				if k := kindOf(err); k != "stream_closed" {
					t.Errorf("body read: %v (kind %q)", err, k)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the body read did not end after Close")
			}
			n2 := 0
			s.requests.Range(func(any, any) bool { n2++; return true })
			s.streams.Range(func(any, any) bool { n2++; return true })
			if n2 != 0 {
				t.Errorf("%d requests or streams still registered", n2)
			}
		})
	}
}

// TestCloseAbortsBodyOfDerivedSession: a body of a request through a derived engine
// session (another proxy route) ends on Close too.
func TestCloseAbortsBodyOfDerivedSession(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	// a forward proxy on loopback that answers itself and keeps the body open
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer proxy.Close()
	s, err := NewSession(WithProfile("chrome_160"), WithTrustEnv(true), WithTimeout(Timeouts{}),
		withEnviron([]string{"HTTP_PROXY=" + proxy.URL}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req, _ := http.NewRequest("GET", "http://origin.invalid/", nil)
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	derived := 0
	s.derived.Range(func(any, any) bool { derived++; return true })
	if derived == 0 {
		t.Fatal("the request did not use a derived session")
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	var rerr error
	within(t, 10*time.Second, "the body read after Close", func() { _, rerr = io.ReadAll(resp.Body) })
	if kindOf(rerr) != "stream_closed" {
		t.Fatalf("body read: %v", rerr)
	}
}

// TestCloseEndsRetryPause: a request waiting to be retried ends at Close, not after
// its pause.
func TestCloseEndsRetryPause(t *testing.T) {
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	s := insecureSession(t, WithTrustEnv(false), WithRetry(Retry{Total: 2, Statuses: []int{503},
		MaxBackoff: 120 * time.Second}))
	time.AfterFunc(500*time.Millisecond, func() { _ = s.Close() })
	var err error
	within(t, 10*time.Second, "a retry pause after Close", func() {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		var resp *http.Response
		if resp, err = s.Do(req); resp != nil {
			resp.Body.Close()
		}
	})
	if kindOf(err) != "session_closed" {
		t.Fatalf("error %v", err)
	}
}

// TestStreamedUploadBodyClosed: a streamed request body whose Read blocks forever is
// closed once the response arrives (the RoundTripper contract), so its pump goroutine
// ends.
func TestStreamedUploadBodyClosed(t *testing.T) {
	for _, version := range []string{"1.1", "2"} {
		t.Run(version, func(t *testing.T) {
			var target string
			if version == "2" {
				srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, "early") // answers without reading the body
				}))
				target = srv.URL
			} else {
				// net/http's HTTP/1.1 server reads an unread body before it answers, so
				// a raw one: it answers after the request's headers and reads nothing
				target, _ = rawServer(t, "http/1.1", func(c net.Conn) {
					r := bufio.NewReader(c)
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if line == "\r\n" {
							break
						}
					}
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly")
					_, _ = io.Copy(io.Discard, c) // until the client closes the connection
				})
			}
			s := insecureSession(t, WithTrustEnv(false), WithHTTPVersion(version), WithTimeout(Timeouts{}))
			// a first request: the connection's goroutines are not counted as leaks
			if _, err := getBody(t, s, target); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			base := runtime.NumGoroutine()
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() { _, _ = pw.Write([]byte("first")) }() // then it never writes nor closes
			req, _ := http.NewRequest("POST", target, pr)
			var resp *http.Response
			var err error
			within(t, 10*time.Second, "the request", func() { resp, err = s.Do(req) })
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(b) != "early" {
				t.Fatalf("body %q", b)
			}
			if n := settledGoroutines(base); n > base {
				buf := make([]byte, 1<<20)
				stacks := buf[:runtime.Stack(buf, true)]
				t.Fatalf("goroutines %d > %d (pumpUpload alive: %v)", n, base,
					bytes.Contains(stacks, []byte("pumpUpload")))
			}
			// closed, not drained: a Read fails at once (it would block on an open pipe)
			var perr error
			within(t, 5*time.Second, "a Read of the request body", func() { _, perr = pr.Read(make([]byte, 1)) })
			if !errors.Is(perr, io.ErrClosedPipe) {
				t.Errorf("the request body is not closed: %v", perr)
			}
		})
	}
}

// TestStreamedUploadDuplex: an HTTP/2 server may answer before it reads the body; the
// upload goes on while the response's body is read (it ended with the response's
// headers, and the server's reset of the stream failed the body).
func TestStreamedUploadDuplex(t *testing.T) {
	for _, mode := range []string{"echo", "late"} {
		t.Run(mode, func(t *testing.T) {
			srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				if mode == "late" {
					// the body is not read: it comes while the upload still waits
					time.Sleep(300 * time.Millisecond)
					_, _ = io.WriteString(w, "late")
					return
				}
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("the server's read: %v", err)
				}
				_, _ = w.Write(b)
			}))
			s := insecureSession(t, WithTrustEnv(false), WithHTTPVersion("2"), WithTimeout(Timeouts{Total: 5 * time.Second}))
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() { _, _ = pw.Write([]byte("first")) }()
			req, _ := http.NewRequest("POST", srv.URL, pr)
			var resp *http.Response
			var err error
			within(t, 10*time.Second, "the request", func() { resp, err = s.Do(req) })
			if err != nil {
				t.Fatal(err)
			}
			if mode == "echo" {
				// the rest of the body goes after the response's headers
				go func() {
					_, _ = pw.Write([]byte(" second"))
					_ = pw.Close()
				}()
			}
			var b []byte
			within(t, 10*time.Second, "the body", func() { b, err = io.ReadAll(resp.Body) })
			_ = resp.Body.Close()
			want := map[string]string{"echo": "first second", "late": "late"}[mode]
			if err != nil || string(b) != want {
				t.Fatalf("body %q, error %v (kind %q), want %q", b, err, kindOf(err), want)
			}
			// the response's end ends the upload: its body is closed
			var perr error
			within(t, 5*time.Second, "a Read of the request body", func() { _, perr = pr.Read(make([]byte, 1)) })
			if !errors.Is(perr, io.ErrClosedPipe) {
				t.Errorf("the request body is not closed: %v", perr)
			}
		})
	}
}

// TestStreamedUploadEndsOnCancel: a cancel or Session.Close ends the upload of a request
// whose response body the caller neither reads nor closes.
func TestStreamedUploadEndsOnCancel(t *testing.T) {
	for _, mode := range []string{"cancel", "close"} {
		t.Run(mode, func(t *testing.T) {
			srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				select { // the body is not read
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
			}))
			s := insecureSession(t, WithTrustEnv(false), WithHTTPVersion("2"), WithTimeout(Timeouts{Total: 30 * time.Second}))
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() { _, _ = pw.Write([]byte("first")) }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL, pr)
			var err error
			within(t, 10*time.Second, "the request", func() { _, err = s.Do(req) })
			if err != nil {
				t.Fatal(err)
			}
			if mode == "cancel" {
				cancel()
			} else {
				_ = s.Close()
			}
			var perr error
			within(t, 5*time.Second, "a Read of the request body", func() { _, perr = pr.Read(make([]byte, 1)) })
			if !errors.Is(perr, io.ErrClosedPipe) {
				t.Errorf("the request body is not closed: %v", perr)
			}
		})
	}
}

// TestStreamedUploadCancelDuringCall: a cancel while the call runs fails it as
// cancelled, not as an unknown upload (the upload ended before the engine took it).
func TestStreamedUploadCancelDuringCall(t *testing.T) {
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	s := insecureSession(t, WithTrustEnv(false), WithTimeout(Timeouts{Total: 10 * time.Second}))
	for i := 0; i < 300; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		pr, pw := io.Pipe()
		go func() { _, _ = pw.Write([]byte("body")); _ = pw.Close() }()
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL, pr)
		time.AfterFunc(time.Duration(i%40)*25*time.Microsecond, cancel)
		var resp *http.Response
		var err error
		within(t, 15*time.Second, "the request", func() { resp, err = s.Do(req) })
		if err == nil {
			_ = resp.Body.Close()
		} else if kindOf(err) != "cancelled" {
			t.Fatalf("attempt %d: %v (kind %q), want cancelled", i, err, kindOf(err))
		}
		cancel()
	}
}

// TestStreamedUploadCancelWhileReading: an HTTP/2 response that came before the whole
// body went; a cancel while a Read of it waits fails the Read as cancelled, not as the
// request body's closed pipe (the upload ends after the request is cancelled).
func TestStreamedUploadCancelWhileReading(t *testing.T) {
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select { // the body is not read
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	s := insecureSession(t, WithTrustEnv(false), WithHTTPVersion("2"), WithTimeout(Timeouts{Total: 30 * time.Second}))
	// one cancel per request: a second one, after the body ended, would leave the engine
	// a tombstone (a cancel of a request it does not know)
	tombstones := intOf(native.DebugStats()["tombstones"])
	for i := 0; i < 300; i++ {
		pr, pw := io.Pipe()
		go func() { _, _ = pw.Write([]byte("first")) }()
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL, pr)
		var resp *http.Response
		var err error
		within(t, 10*time.Second, "the request", func() { resp, err = s.Do(req) })
		if err != nil {
			t.Fatal(err)
		}
		read := make(chan error, 1)
		go func() {
			_, rerr := resp.Body.Read(make([]byte, 16))
			read <- rerr
		}()
		time.Sleep(time.Millisecond)
		cancel()
		var rerr error
		within(t, 10*time.Second, "the Read", func() { rerr = <-read })
		if kindOf(rerr) != "cancelled" {
			t.Fatalf("attempt %d: %v (kind %q), want cancelled", i, rerr, kindOf(rerr))
		}
		_ = resp.Body.Close()
		_ = pw.Close()
	}
	if n := intOf(native.DebugStats()["tombstones"]); n > tombstones {
		t.Errorf("%d tombstones left in the engine by cancels after the body ended", n-tombstones)
	}
}

// TestStreamedUploadBodyClosedOnError: the body is closed when the request fails too.
func TestStreamedUploadBodyClosedOnError(t *testing.T) {
	s := insecureSession(t, WithTrustEnv(false), WithTimeout(Timeouts{Connect: 5 * time.Second}))
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest("POST", "https://127.0.0.1:1/", pr) // nothing listens on port 1
	var err error
	within(t, 15*time.Second, "the request", func() { _, err = s.Do(req) })
	if err == nil {
		t.Fatal("no error")
	}
	var perr error
	within(t, 5*time.Second, "a Read of the request body", func() { _, perr = pr.Read(make([]byte, 1)) })
	if !errors.Is(perr, io.ErrClosedPipe) {
		t.Errorf("the request body is not closed: %v", perr)
	}
}

// TestProxyErrorsHideCredentials: an invalid proxy URL's error never shows its user
// name or password, from WithProxy or from the environment.
func TestProxyErrorsHideCredentials(t *testing.T) {
	bad := []string{
		"http://user:s3cret@ho st:8080",   // a space in the host
		"http://user:s3cret@[::1:8080",    // a missing ]
		"http://user:s3cret@host:80\x7f",  // a control character
		"http://user:s3cret@h%zz:80",      // an invalid escape in the host
		"http://user:s3%zzcret@host:8080", // and in the password
		"http://user:s3cret@[::1]x:80",    // a bad port
	}
	for _, p := range bad {
		_, err := NewSession(WithProxy(p))
		if err == nil {
			t.Errorf("%q: no error", p)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, "user") || strings.Contains(msg, "s3") {
			t.Errorf("WithProxy(%q): %s", p, msg)
		}
		_, err = NewSession(WithTrustEnv(true), withEnviron([]string{"HTTPS_PROXY=" + p}))
		if err == nil {
			t.Errorf("HTTPS_PROXY=%q: no error", p)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, "user") || strings.Contains(msg, "s3") ||
			!strings.Contains(msg, "HTTPS_PROXY") {
			t.Errorf("HTTPS_PROXY=%q: %s", p, msg)
		}
	}
}
