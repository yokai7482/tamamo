package tamamo

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// testCert returns httptest's certificate (for 127.0.0.1 and example.com) and a PEM
// file of it to trust.
func testCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	cert := srv.TLS.Certificates[0]
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	srv.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, path
}

// rawServer accepts TLS connections offering alpn and hands each to serve.
func rawServer(t *testing.T, alpn string, serve func(net.Conn)) (string, string) {
	t.Helper()
	cert, ca := testCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		NextProtos: []string{alpn}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				serve(c)
			}()
		}
	}()
	return "https://" + ln.Addr().String() + "/path?q=1", ca
}

// wireNames: the header names as sent, lower case, without the ones the transport
// adds (Host, Content-Length, Connection) and the pseudo-headers.
func wireNames(fields [][2]string) []string {
	var out []string
	for _, f := range fields {
		n := strings.ToLower(f[0])
		if strings.HasPrefix(n, ":") || n == "host" || n == "content-length" || n == "connection" {
			continue
		}
		out = append(out, n)
	}
	return out
}

// expectedOrder: the header order the session's payload asks for (headerOrder, or
// h1HeaderOrder over HTTP/1.1), lower case, for the names actually sent.
func expectedOrder(t *testing.T, s *Session, req *http.Request, h1 bool, sent []string) []string {
	t.Helper()
	plan, err := s.buildRequest(req, nil, s.timeouts, requestBody{}, "x")
	if err != nil {
		t.Fatal(err)
	}
	order, _ := plan.payload["headerOrder"].([]string)
	if h1 {
		if o, ok := plan.payload["h1HeaderOrder"].([]string); ok {
			order = o
		}
	}
	if !h1 {
		extra, _ := plan.payload["h2Headers"].([][2]string)
		for _, kv := range extra {
			order = append(order, kv[0])
		}
	}
	var out []string
	for _, n := range order {
		if contains(sent, strings.ToLower(n)) {
			out = append(out, strings.ToLower(n))
		}
	}
	return out
}

func profileUA(t *testing.T, profile string) string {
	t.Helper()
	h, _, err := DefaultHeaders(profile, "")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range h {
		if strings.EqualFold(k, "user-agent") {
			return v[0]
		}
	}
	t.Fatal("no User-Agent")
	return ""
}

func TestHeaderOrderHTTP1(t *testing.T) {
	got := make(chan [][2]string, 1)
	url, ca := rawServer(t, "http/1.1", func(c net.Conn) {
		r := bufio.NewReader(c)
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		var fields [][2]string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			k, v, _ := strings.Cut(line, ":")
			fields = append(fields, [2]string{k, strings.TrimSpace(v)})
		}
		got <- fields
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok")
	})
	s, err := NewSession(WithProfile("chrome_160"), WithCAFile(ca), WithHTTPVersion("1.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req, _ := http.NewRequest("GET", url, nil)
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" || resp.StatusCode != 200 || resp.ProtoMajor != 1 {
		t.Fatalf("response %d %s %q", resp.StatusCode, resp.Proto, body)
	}
	fields := <-got
	if fields[0][0] != "Host" {
		t.Errorf("first header %q, want Host", fields[0][0])
	}
	sent := wireNames(fields)
	req2, _ := http.NewRequest("GET", url, nil)
	if want := expectedOrder(t, s, req2, true, sent); strings.Join(sent, ",") != strings.Join(want, ",") {
		t.Errorf("header order\n got %v\nwant %v", sent, want)
	}
	ua := ""
	for _, f := range fields {
		if f[0] == "User-Agent" || f[0] == "user-agent" {
			ua = f[1]
		}
	}
	if ua != profileUA(t, "chrome_160") {
		t.Errorf("User-Agent %q", ua)
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" || resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("TLS state %+v", resp.TLS)
	}
}

func TestHeaderOrderHTTP2(t *testing.T) {
	got := make(chan [][2]string, 1)
	url, ca := rawServer(t, "h2", func(c net.Conn) {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(c, preface); err != nil {
			return
		}
		fr := http2.NewFramer(c, c)
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		_ = fr.WriteSettings()
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = fr.WriteSettingsAck()
				}
			case *http2.MetaHeadersFrame:
				var fields [][2]string
				for _, hf := range f.Fields {
					fields = append(fields, [2]string{hf.Name, hf.Value})
				}
				got <- fields
				var buf bytes.Buffer
				enc := hpack.NewEncoder(&buf)
				_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = enc.WriteField(hpack.HeaderField{Name: "content-length", Value: "2"})
				_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: buf.Bytes(),
					EndHeaders: true})
				_ = fr.WriteData(f.StreamID, true, []byte("ok"))
			}
		}
	})
	s, err := NewSession(WithProfile("chrome_160"), WithCAFile(ca))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req, _ := http.NewRequest("GET", url, nil)
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" || resp.ProtoMajor != 2 {
		t.Fatalf("response %s %q", resp.Proto, body)
	}
	fields := <-got
	var pseudo []string
	for _, f := range fields {
		if strings.HasPrefix(f[0], ":") {
			pseudo = append(pseudo, f[0])
		}
	}
	if strings.Join(pseudo, ",") != ":method,:authority,:scheme,:path" {
		t.Errorf("pseudo-header order %v", pseudo)
	}
	sent := wireNames(fields)
	req2, _ := http.NewRequest("GET", url, nil)
	if want := expectedOrder(t, s, req2, false, sent); strings.Join(sent, ",") != strings.Join(want, ",") {
		t.Errorf("header order\n got %v\nwant %v", sent, want)
	}
	for _, f := range fields {
		if f[0] == "user-agent" && f[1] != profileUA(t, "chrome_160") {
			t.Errorf("user-agent %q", f[1])
		}
	}
	info := Info(resp)
	if info == nil || info.Protocol != "HTTP/2.0" || info.ALPN != "h2" || info.Fingerprint == nil {
		t.Errorf("info %+v", info)
	}
}

// newTLSServer is an httptest TLS server speaking HTTP/2 and HTTP/1.1.
func newTLSServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func insecureSession(t *testing.T, opts ...Option) *Session {
	t.Helper()
	s, err := NewSession(append([]Option{WithProfile("chrome_160"), WithVerify(false)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStreamingBody(t *testing.T) {
	release := make(chan struct{})
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first,")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "second")
	}))
	s := insecureSession(t)
	resp, err := s.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, err := resp.Body.Read(buf)
	if err != nil || string(buf[:n]) != "first," {
		t.Fatalf("first read %q %v", buf[:n], err)
	}
	close(release)
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "second" {
		t.Fatalf("rest %q %v", rest, err)
	}
	if _, err := resp.Body.Read(buf); err != io.EOF {
		t.Fatalf("read after EOF: %v", err)
	}
}

func TestGzipDecoded(t *testing.T) {
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, strings.Repeat("hello ", 100))
		_ = zw.Close()
	}))
	resp, err := insecureSession(t).Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != strings.Repeat("hello ", 100) || !resp.Uncompressed || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("body %d bytes, uncompressed %v, header %v", len(body), resp.Uncompressed, resp.Header)
	}
}

func echoServer(t *testing.T) *httptest.Server {
	return newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("X-Content-Type", r.Header.Get("Content-Type"))
		w.Header().Set("X-Length", strconv.FormatInt(r.ContentLength, 10))
		w.Header().Set("X-Method", r.Method)
		_, _ = w.Write(data)
	}))
}

func TestUploadBodies(t *testing.T) {
	srv := echoServer(t)
	s := insecureSession(t)
	big := bytes.Repeat([]byte("0123456789abcdef"), 200_000) // 3.2 MB: through the upload pipe
	cases := []struct {
		name   string
		body   func() io.Reader
		length int64
		want   []byte
	}{
		{"bytes", func() io.Reader { return bytes.NewReader([]byte("hello")) }, 5, []byte("hello")},
		{"large replayable", func() io.Reader { return bytes.NewReader(big) }, int64(len(big)), big},
		{"stream unknown length", func() io.Reader { return io.MultiReader(bytes.NewReader(big[:100_000]), strings.NewReader("end")) }, -1,
			append(append([]byte(nil), big[:100_000]...), "end"...)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", srv.URL+"/up", c.body())
			resp, err := s.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil || !bytes.Equal(got, c.want) {
				t.Fatalf("echo %d bytes (want %d) %v", len(got), len(c.want), err)
			}
			if ct := resp.Header.Get("X-Content-Type"); ct != "application/octet-stream" {
				t.Errorf("Content-Type %q", ct)
			}
		})
	}
	// a Content-Type of the request is kept
	req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(`{"a":1}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if ct := resp.Header.Get("X-Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type %q", ct)
	}
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n == 0 {
		return 0, errors.New("source broke")
	}
	f.n--
	return copy(p, "chunk"), nil
}

func TestUploadSourceError(t *testing.T) {
	srv := echoServer(t)
	s := insecureSession(t)
	req, _ := http.NewRequest("POST", srv.URL, io.NopCloser(&failingReader{n: 3}))
	resp, err := s.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("no error")
	}
	if !strings.Contains(err.Error(), "source broke") {
		t.Fatalf("error %v", err)
	}
}

func TestCancelWhileWaiting(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}))
	s := insecureSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	start := time.Now()
	_, err := s.Do(req)
	var te *Error
	if !errors.As(err, &te) || te.Kind != "cancelled" || !errors.Is(err, context.Canceled) {
		t.Fatalf("error %#v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancel took %v", time.Since(start))
	}
}

func TestCancelWhileReadingBody(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "part")
		w.(http.Flusher).Flush()
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}))
	s := insecureSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	resp, err := s.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.AfterFunc(300*time.Millisecond, cancel)
	_, err = io.ReadAll(resp.Body)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("read error %v", err)
	}
}

func TestDeadlineAndTimeouts(t *testing.T) {
	hold := make(chan struct{})
	defer close(hold)
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}))
	s := insecureSession(t)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	_, err := s.Do(req)
	var te *Error
	if !errors.As(err, &te) || !te.Timeout() {
		t.Fatalf("deadline error %#v", err)
	}

	req, _ = http.NewRequestWithContext(ContextWithTimeouts(context.Background(), Timeouts{Read: 300 * time.Millisecond}),
		"GET", srv.URL, nil)
	start := time.Now()
	_, err = s.Do(req)
	if !errors.As(err, &te) || te.Kind != "read_timeout" {
		t.Fatalf("read timeout error %#v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("timeout took %v", time.Since(start))
	}
}

func TestRedirectAndCookies(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" cookie="+r.Header.Get("Cookie"))
		mu.Unlock()
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
			http.Redirect(w, r, "/home", http.StatusFound)
		default:
			fmt.Fprintf(w, "%s %s", r.Method, r.Header.Get("Content-Type"))
		}
	}))
	s := insecureSession(t)
	resp, err := s.Client().Post(srv.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("a=1"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "GET " || resp.Request.URL.Path != "/home" || resp.Request.Method != "GET" {
		t.Fatalf("final %q %s %s", body, resp.Request.Method, resp.Request.URL)
	}
	info := Info(resp)
	if len(info.History) != 1 || info.History[0].StatusCode != 302 {
		t.Fatalf("history %+v", info.History)
	}
	// the session keeps the cookie for the next request
	resp, err = s.Client().Get(srv.URL + "/again")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	saw := strings.Join(seen, "|")
	mu.Unlock()
	if want := "POST /login cookie=|GET /home cookie=sid=abc|GET /again cookie=sid=abc"; saw != want {
		t.Fatalf("server saw %v", saw)
	}

	// a Transport makes one hop and keeps no cookies
	tr, err := NewTransport(WithVerify(false))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/login", nil)
	resp, err = tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/home" {
		t.Fatalf("transport %d %v", resp.StatusCode, resp.Header)
	}
}

func TestErrors(t *testing.T) {
	if _, err := NewSession(WithProfile("chrome_9999")); err == nil || !strings.Contains(err.Error(), "did you mean") {
		t.Errorf("unknown profile: %v", err)
	}
	if _, err := NewSession(WithHTTPVersion("3"), WithDisableHTTP3()); err == nil {
		t.Error("http3 + disable_http3 accepted")
	}
	if _, err := NewSession(WithProxy("127.0.0.1:8080")); err == nil || !strings.Contains(err.Error(), "no scheme") {
		t.Errorf("proxy without scheme: %v", err)
	}
	if _, err := NewSession(WithJA3(CustomTLS{JA3: "771,4865"})); err == nil {
		t.Error("bad ja3 accepted")
	}
	s := insecureSession(t)
	req, _ := http.NewRequest("GET", "ftp://example.com/", nil)
	if _, err := s.Do(req); err == nil || err.(*Error).Kind != "invalid_request" {
		t.Errorf("ftp URL: %v", err)
	}
	// a closed port fails to connect
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	req, _ = http.NewRequest("GET", "https://"+addr+"/", nil)
	_, err := s.Do(req)
	var te *Error
	if !errors.As(err, &te) || te.Kind != "connect" {
		t.Errorf("closed port: %#v", err)
	}
	_ = s.Close()
	req, _ = http.NewRequest("GET", "https://"+addr+"/", nil)
	if _, err := s.Do(req); err == nil {
		t.Error("closed session sent a request")
	}
}

func TestProfilesAndDefaultHeaders(t *testing.T) {
	names := Profiles()
	if len(names) < 100 || !contains(names, "chrome_160") || !contains(names, "firefox_147") && !contains(names, latestChrome) {
		t.Fatalf("profiles %d", len(names))
	}
	h, order, err := DefaultHeaders("chrome_160", "")
	if err != nil || len(h) == 0 || len(order) != len(h) {
		t.Fatalf("default headers %v %v %v", h, order, err)
	}
	if _, _, err := DefaultHeaders("chrome_160", "plan9"); err == nil {
		t.Error("unknown OS accepted")
	}
}

// TestExtraHeaderOrder: ContextWithExtraHeaderOrder keeps the profile's headers where
// the profile sends them (also one the request sets) and sends the added headers
// after them, the named ones in the given order, then the others sorted.
func TestExtraHeaderOrder(t *testing.T) {
	got := make(chan [][2]string, 2)
	url, ca := rawServer(t, "http/1.1", func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			var fields [][2]string
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimRight(line, "\r\n")
				if line == "" {
					break
				}
				k, v, _ := strings.Cut(line, ":")
				fields = append(fields, [2]string{k, strings.TrimSpace(v)})
			}
			got <- fields
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
	})
	s, err := NewSession(WithProfile("chrome_160"), WithCAFile(ca), WithHTTPVersion("1.1"), WithTrustEnv(false))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	send := func(ctx context.Context) []string {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		for _, n := range []string{"X-Gamma", "X-Zeta", "X-Beta", "X-Alpha", "Accept-Language"} {
			req.Header.Set(n, "v")
		}
		resp, err := s.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return wireNames(<-got)
	}
	plain := send(context.Background())
	ordered := send(ContextWithExtraHeaderOrder(context.Background(), "x-zeta", "X-Alpha", "Accept-Language"))
	extras := func(names []string) (profile, added []string) {
		for _, n := range names {
			if strings.HasPrefix(n, "x-") {
				added = append(added, n)
			} else {
				profile = append(profile, n)
			}
		}
		return
	}
	pp, pa := extras(plain)
	op, oa := extras(ordered)
	if strings.Join(pa, ",") != "x-alpha,x-beta,x-gamma,x-zeta" {
		t.Errorf("added headers without an order: %v", pa)
	}
	if strings.Join(oa, ",") != "x-zeta,x-alpha,x-beta,x-gamma" {
		t.Errorf("added headers with ContextWithExtraHeaderOrder: %v", oa)
	}
	// the profile's headers (Accept-Language among them) keep the profile's order
	if strings.Join(op, ",") != strings.Join(pp, ",") || len(op) < 5 {
		t.Errorf("profile order changed\n got %v\nwant %v", op, pp)
	}
	_, order := s.Headers()
	var want []string
	for _, n := range order {
		if containsFold(op, n) {
			want = append(want, strings.ToLower(n))
		}
	}
	if strings.Join(op, ",") != strings.Join(want, ",") {
		t.Errorf("profile headers\n got %v\nwant %v", op, want)
	}
	// the added headers follow the profile's
	if last := ordered[len(op)-1]; strings.HasPrefix(last, "x-") {
		t.Errorf("an added header among the profile's: %v", ordered)
	}
}
