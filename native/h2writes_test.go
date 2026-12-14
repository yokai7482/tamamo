package main

import (
	"bufio"
	"bytes"
	"context"
	stdtls "crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	tls "github.com/bogdanfinn/utls"
	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// slowReader reads at most rate bytes a second.
type slowReader struct {
	r    io.Reader
	rate int
}

func (s slowReader) Read(p []byte) (int, error) {
	if len(p) > 4096 {
		p = p[:4096]
	}
	n, err := s.r.Read(p)
	time.Sleep(time.Duration(n) * time.Second / time.Duration(s.rate))
	return n, err
}

// slowH2Server: an HTTP/2 server over TLS that reads rate bytes a second through
// small socket buffers, and allows frames of 1 MB and windows of 1 GB. It answers
// "ok" to a request once it is read; on /stream it sends a byte every 50 ms, in a
// padded DATA frame if pad; and if ping, it sends a PING every 50 ms.
func slowH2Server(t *testing.T, rate int, pad, ping bool) string {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*net.TCPConn).SetReadBuffer(32 << 10)
			go serveSlowH2(stdtls.Server(c, cfg), rate, pad, ping)
		}
	}()
	return ln.Addr().String()
}

func serveSlowH2(c net.Conn, rate int, pad, ping bool) {
	defer c.Close()
	if _, err := io.ReadFull(c, make([]byte, 24)); err != nil {
		return
	}
	fr := xhttp2.NewFramer(c, slowReader{c, rate})
	fr.SetMaxReadFrameSize(1 << 24)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var wmu sync.Mutex
	write := func(f func() error) error { wmu.Lock(); defer wmu.Unlock(); return f() }
	done := make(chan struct{})
	defer close(done)
	every := func(f func() error) {
		for {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
			}
			if write(f) != nil {
				return
			}
		}
	}
	_ = write(func() error {
		_ = fr.WriteSettings(xhttp2.Setting{ID: xhttp2.SettingMaxFrameSize, Val: 1 << 20},
			xhttp2.Setting{ID: xhttp2.SettingInitialWindowSize, Val: 1 << 30})
		return fr.WriteWindowUpdate(0, 1<<30)
	})
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	respond := func(id uint32, body string) {
		_ = write(func() error {
			hbuf.Reset()
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			if err := fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: id, BlockFragment: hbuf.Bytes(), EndHeaders: true}); err != nil {
				return err
			}
			if body != "" {
				return fr.WriteData(id, true, []byte(body))
			}
			return nil
		})
	}
	if ping {
		go every(func() error { return fr.WritePing(false, [8]byte{1}) })
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *xhttp2.SettingsFrame:
			if !f.IsAck() {
				_ = write(fr.WriteSettingsAck)
			}
		case *xhttp2.PingFrame:
			if !f.IsAck() {
				_ = write(func() error { return fr.WritePing(true, f.Data) })
			}
		case *xhttp2.MetaHeadersFrame:
			id := f.StreamID
			switch {
			case f.PseudoValue("path") == "/stream":
				respond(id, "")
				go every(func() error {
					if pad {
						return fr.WriteDataPadded(id, false, []byte("x"), make([]byte, 8))
					}
					return fr.WriteData(id, false, []byte("x"))
				})
			case f.StreamEnded():
				respond(id, "ok")
			}
		case *xhttp2.DataFrame:
			if f.StreamEnded() {
				respond(f.StreamID, "ok")
			}
		}
	}
}

// The read loop waits for no write: a request body written to a server that reads
// slowly holds the connection's writes for as long as a DATA frame takes, while
// the server sends what has to be answered (the padding of DATA frames, which is
// given back at once, and PINGs) and a request starts. The connection stays read,
// its PINGs are answered, and nothing fails or goes out again, as in Chrome.
func TestH2ReadLoopWaitsForNoWrite(t *testing.T) {
	for _, v := range []struct {
		name      string
		pad, ping bool
	}{{"padded DATA", true, false}, {"server PINGs", false, true}} {
		t.Run(v.name, func(t *testing.T) {
			addr := slowH2Server(t, 1<<20, v.pad, v.ping)
			tr := pingTransport(http2.PingPolicy{PrefaceAfter: 300 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond, Resends: 2})
			var dials atomic.Int32
			tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
				dials.Add(1)
				raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				_ = raw.(*net.TCPConn).SetWriteBuffer(32 << 10)
				conn := tls.Client(raw, cfg)
				if err := conn.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				return conn, nil
			}
			defer tr.CloseIdleConnections()
			base := "https://" + addr
			if err := pingGet(t, tr, base+"/"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			sreq, _ := http.NewRequestWithContext(ctx, "GET", base+"/stream", nil)
			sresp, err := tr.RoundTrip(sreq)
			if err != nil {
				t.Fatal(err)
			}
			serr := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, sresp.Body)
				serr <- err
			}()
			post := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(make([]byte, 2<<20)))
				resp, err := tr.RoundTrip(req)
				if err == nil {
					_, err = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
				}
				post <- err
			}()
			time.Sleep(500 * time.Millisecond)
			if err := pingGet(t, tr, base+"/"); err != nil { // its HEADERS wait for the body's DATA
				t.Errorf("a GET during the upload: %v", err)
			}
			if err := <-post; err != nil {
				t.Errorf("the upload: %v", err)
			}
			select {
			case err := <-serr:
				t.Errorf("the streamed response ended: %v", err)
			default:
				_ = sresp.Body.Close()
				<-serr
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("%d connections, want 1: a PING failed and a request went out again", n)
			}
		})
	}
}

// A request ends by its context when its connection's writes are stuck behind
// a server that stopped reading: the HEADERS of a DELETE wait behind the body of
// a POST, whose write holds the connection's write lock, and the body's writer
// stays blocked in that write. Both requests end at their deadlines, as Chrome's
// end with their frames still queued, and the DELETE, whose HEADERS did not go
// out, is never sent, also once the server reads again: as in Chrome, a stream
// takes its ID and the HPACK state as its HEADERS go out, and a request that
// ended drops them. The connection, whose write has blocked for long, takes no
// new request: a GET goes out at once on a new connection, rather than waiting
// behind the write until its own timeout, and the stuck one closes once its last
// stream ends.
func TestH2RequestEndsByItsContextBehindAStuckWrite(t *testing.T) {
	var deletes atomic.Int32
	addr, conns := stallServerH(t, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.Method == "DELETE" {
			deletes.Add(1)
		}
		stallHandler(w, r)
	}))
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	conns()[0].stall.Store(true)

	type end struct {
		err  error
		late time.Duration // past the deadline
	}
	ends := func(method, path string, body []byte, d time.Duration) <-chan end {
		done := make(chan end, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), d)
			defer cancel()
			var r io.Reader
			if body != nil {
				r = bytes.NewReader(body)
			}
			req, _ := http.NewRequestWithContext(ctx, method, base+path, r)
			start := time.Now()
			resp, err := tr.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			done <- end{err, time.Since(start) - d}
		}()
		return done
	}
	wantDeadline := func(name string, ch <-chan end) {
		t.Helper()
		select {
		case e := <-ch:
			if !errors.Is(e.err, context.DeadlineExceeded) {
				t.Errorf("%s: %v, want context.DeadlineExceeded", name, e.err)
			}
			if e.late > time.Second {
				t.Errorf("%s ended %v after its deadline", name, e.late)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s still running 10 s after its deadline", name)
		}
	}
	post := ends("POST", "/", make([]byte, 64<<20), 4*time.Second)
	time.Sleep(500 * time.Millisecond)
	wantDeadline("DELETE", ends("DELETE", "/probe", nil, time.Second))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/probe", nil)
	req.Header.Set("X-Probe", "on a new connection")
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("GET behind the stuck connection: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(got) != "on a new connection" {
		t.Errorf("GET behind the stuck connection: %q, %v", got, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("GET behind the stuck connection took %v", took)
	}
	if n := len(conns()); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}

	wantDeadline("POST", post)
	conns()[0].resume()
	select {
	case <-conns()[0].served:
	case <-time.After(10 * time.Second):
		t.Error("the stuck connection is still open once its last stream ended")
	}
	time.Sleep(200 * time.Millisecond)
	if n := deletes.Load(); n != 0 {
		t.Errorf("the DELETE that ended before its HEADERS went out was sent %d times", n)
	}
}

// pauseConn: a client's connection whose writes block while it is paused.
type pauseConn struct {
	net.Conn
	mu   sync.Mutex
	gate chan struct{} // non-nil: paused
}

func (c *pauseConn) pause() { c.mu.Lock(); c.gate = make(chan struct{}); c.mu.Unlock() }

func (c *pauseConn) unpause() {
	c.mu.Lock()
	if c.gate != nil {
		close(c.gate)
		c.gate = nil
	}
	c.mu.Unlock()
}

func (c *pauseConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	g := c.gate
	c.mu.Unlock()
	if g != nil {
		<-g
	}
	return c.Conn.Write(p)
}

// A body writer that took send window and found its request ended while it
// waited for the connection gives the window back: else, after a few such
// requests, the connection's window is gone and its uploads hang.
func TestH2StoppedBodyWriterGivesBackItsWindow(t *testing.T) {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// a connection window of 64 KiB, given back as the server reads
	srv := &xhttp2.Server{MaxUploadBufferPerConnection: 65535, MaxUploadBufferPerStream: 1 << 20}
	h := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if c.(*stdtls.Conn).Handshake() == nil {
					srv.ServeConn(c, &xhttp2.ServeConnOpts{Handler: h})
				}
				_ = c.Close()
			}()
		}
	}()
	var pc atomic.Pointer[pauseConn]
	var dials atomic.Int32
	tr := pingTransport(http2.PingPolicy{})
	tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
		dials.Add(1)
		raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		p := &pauseConn{Conn: conn}
		pc.Store(p)
		return p, nil
	}
	defer tr.CloseIdleConnections()
	base := "https://" + ln.Addr().String()
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		pr, pw := io.Pipe()
		req, _ := http.NewRequestWithContext(ctx, "POST", base+"/up", pr)
		req.ContentLength = 1 << 20
		posted := make(chan struct{})
		go func() {
			defer close(posted)
			if resp, err := tr.RoundTrip(req); err == nil {
				_ = resp.Body.Close()
			}
		}()
		time.Sleep(100 * time.Millisecond) // its HEADERS went out, its writer waits for the body
		pc.Load().pause()
		got := make(chan error, 1)
		go func() { got <- pingGet(t, tr, base+"/") }() // a write that holds the connection
		time.Sleep(50 * time.Millisecond)
		go func() { _, _ = pw.Write(make([]byte, 16384)) }() // the writer takes window and waits
		time.Sleep(100 * time.Millisecond)
		cancel()
		<-posted
		time.Sleep(50 * time.Millisecond)
		pc.Load().unpause()
		if err := <-got; err != nil {
			t.Fatalf("round %d: GET %v", i, err)
		}
		_ = pw.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/up", bytes.NewReader(make([]byte, 100<<10)))
	resp, err := tr.RoundTrip(req)
	var got []byte
	if err == nil {
		got, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	if err != nil || string(got) != "ok" || dials.Load() != 1 {
		t.Fatalf("upload after the stopped writers: %q, %v, %d connections", got, err, dials.Load())
	}
}

// A request whose HEADERS waited in the queue of a reused connection that the
// server ended (a restart, a load balancer) was not sent: it goes on a new
// connection, as Chrome resends it.
func TestH2QueuedHeadersOfAnEndedConnGoOnANewOne(t *testing.T) {
	addr, conns := stallServer(t)
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	conns()[0].stall.Store(true)
	posted := make(chan struct{})
	go func() {
		defer close(posted)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(make([]byte, 64<<20)))
		if resp, err := tr.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	time.Sleep(500 * time.Millisecond) // the upload's write blocks
	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", base+"/probe", nil)
		req.Header.Set("X-Probe", "resent")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			got <- result{"", err}
			return
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		got <- result{string(b), err}
	}()
	time.Sleep(300 * time.Millisecond) // its HEADERS wait in the queue
	_ = conns()[0].Conn.NetConn().Close()
	r := <-got
	if r.err != nil || r.body != "resent" {
		t.Fatalf("GET whose HEADERS were queued: %q, %v", r.body, r.err)
	}
	if n := len(conns()); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
	<-posted
}

// slowWriteConn: a socket whose writes wait d each once slow is set.
type slowWriteConn struct {
	net.Conn
	slow atomic.Bool
	d    time.Duration
}

func (c *slowWriteConn) Write(p []byte) (int, error) {
	if c.slow.Load() {
		time.Sleep(c.d)
	}
	return c.Conn.Write(p)
}

// Requests that share a new connection which the server ends before it answers
// a request were not sent and fail at once, as in Chrome, which resends a
// request only on a connection that has shown it works (SpdySession::IsReused:
// a HEADERS, DATA or PUSH_PROMISE frame, not the SETTINGS that every server
// sends): they do not go round new connections with backoff. A connection that
// this client ends for the server's protocol error gives that error to them.
func TestH2NewConnEndedBeforeAFrameFailsItsQueuedRequests(t *testing.T) {
	// an empty SETTINGS frame, and one with SETTINGS_INITIAL_WINDOW_SIZE 2^31
	settings := []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}
	badSettings := []byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x80, 0, 0, 0}
	for _, tc := range []struct {
		name  string
		send  func(c net.Conn)
		check func(err error) bool
		want  string
	}{
		{"nothing", func(c net.Conn) { time.Sleep(500 * time.Millisecond) }, isNotSent, "NotSentError"},
		{"settings", func(c net.Conn) {
			_, _ = c.Write(settings)
			time.Sleep(500 * time.Millisecond)
		}, isNotSent, "NotSentError"},
		{"bad settings", func(c net.Conn) {
			time.Sleep(900 * time.Millisecond) // every request has taken the connection
			_, _ = c.Write(badSettings)
			time.Sleep(time.Second)
		}, func(err error) bool {
			var ce http2.ConnectionError
			return errors.As(err, &ce) && http2.ErrCode(ce) == http2.ErrCodeFlowControl && !isNotSent(err)
		}, "the FLOW_CONTROL_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := httptest.NewTLSServer(nil)
			cert.Close()
			ln, err := stdtls.Listen("tcp", "127.0.0.1:0",
				&stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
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
						defer c.Close()
						if c.(*stdtls.Conn).Handshake() != nil {
							return
						}
						go func() { _, _ = io.Copy(io.Discard, c) }()
						tc.send(c) // then the end
					}()
				}
			}()
			tr := pingTransport(http2.PingPolicy{})
			var dials atomic.Int32
			tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
				dials.Add(1)
				raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				slow := &slowWriteConn{Conn: raw, d: 300 * time.Millisecond}
				conn := tls.Client(slow, cfg)
				if err := conn.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				slow.slow.Store(true) // the HEADERS wait in the queue
				return conn, nil
			}
			defer tr.CloseIdleConnections()
			start := time.Now()
			var wg sync.WaitGroup
			took := make([]time.Duration, 4)
			errs := make([]error, 4)
			for i := range took {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+ln.Addr().String()+"/", nil)
					resp, err := tr.RoundTrip(req)
					if err == nil {
						_ = resp.Body.Close()
					}
					took[i], errs[i] = time.Since(start), err
				}()
				time.Sleep(20 * time.Millisecond)
			}
			wg.Wait()
			for i, err := range errs {
				if !tc.check(err) || took[i] > 2*time.Second {
					t.Errorf("request %d: %T %v after %v, want %s within 2 s", i, err, err, took[i], tc.want)
				}
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("%d connections, want 1", n)
			}
		})
	}
}

func isNotSent(err error) bool {
	var ns *http2.NotSentError
	return errors.As(err, &ns)
}

// A slow uplink that moves a large DATA frame on is not a stuck connection: a
// request that ends meanwhile leaves the connection to the next ones.
func TestH2SlowUplinkIsNotStuck(t *testing.T) {
	addr := slowH2Server(t, 128<<10, false, false)
	tr := pingTransport(http2.PingPolicy{})
	var dials atomic.Int32
	tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
		dials.Add(1)
		raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		_ = raw.(*net.TCPConn).SetWriteBuffer(32 << 10)
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return conn, nil
	}
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	posted := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// one DATA frame of 512 KB (the most that Go's transport puts in one), 4 s
		// at 128 KB/s
		req, _ := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(make([]byte, 512<<10)))
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		posted <- err
	}()
	time.Sleep(1500 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/", nil)
	if resp, err := tr.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
	}
	cancel()
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	if err := <-posted; err != nil {
		t.Fatal(err)
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A connection that ends for the server's protocol error sends no HEADERS that
// waited in its queue before its GOAWAY: their requests fail with the error, as
// Chrome's StartGoingAway fails the streams it did not send, and are not resent.
func TestH2ProtocolErrorSendsNoQueuedHeaders(t *testing.T) {
	for _, release := range []time.Duration{50 * time.Millisecond, time.Second} {
		t.Run(release.String(), func(t *testing.T) {
			var probes atomic.Int32
			addr, conns := stallServerH(t, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				if r.URL.Path == "/probe" {
					probes.Add(1)
				}
				stallHandler(w, r)
			}))
			tr := pingTransport(http2.PingPolicy{})
			defer tr.CloseIdleConnections()
			base := "https://" + addr
			if err := pingGet(t, tr, base+"/"); err != nil {
				t.Fatal(err)
			}
			conns()[0].stall.Store(true)
			posted := make(chan struct{})
			go func() {
				defer close(posted)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(make([]byte, 64<<20)))
				if resp, err := tr.RoundTrip(req); err == nil {
					_ = resp.Body.Close()
				}
			}()
			time.Sleep(500 * time.Millisecond) // the upload's write blocks
			got := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, "GET", base+"/probe", nil)
				resp, err := tr.RoundTrip(req)
				if err == nil {
					_ = resp.Body.Close()
				}
				got <- err
			}()
			time.Sleep(300 * time.Millisecond) // its HEADERS wait in the queue
			// a connection WINDOW_UPDATE of 0: PROTOCOL_ERROR
			var frame bytes.Buffer
			_ = xhttp2.NewFramer(&frame, nil).WriteRawFrame(xhttp2.FrameWindowUpdate, 0, 0, []byte{0, 0, 0, 0})
			if _, err := conns()[0].Conn.Write(frame.Bytes()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(release) // the stuck write moves on before the GOAWAY's 250 ms, or not
			conns()[0].resume()
			err := <-got
			var ce http2.ConnectionError
			if !errors.As(err, &ce) || http2.ErrCode(ce) != http2.ErrCodeProtocol {
				t.Errorf("GET: %T %v, want the PROTOCOL_ERROR", err, err)
			}
			<-posted
			time.Sleep(200 * time.Millisecond)
			if n := probes.Load(); n != 0 {
				t.Errorf("the queued GET was sent %d times", n)
			}
			if n := len(conns()); n != 1 {
				t.Errorf("%d connections, want 1", n)
			}
		})
	}
}

// recordConn: a server's raw connection that keeps the lengths of the TLS
// records that the client sent with application data.
type recordConn struct {
	net.Conn
	mu   sync.Mutex
	buf  []byte
	lens []int
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.buf = append(c.buf, p[:n]...)
	for len(c.buf) >= 5 && len(c.buf) >= 5+int(c.buf[3])<<8|int(c.buf[4]) {
		l := int(c.buf[3])<<8 | int(c.buf[4])
		if c.buf[0] == 23 {
			c.lens = append(c.lens, l)
		}
		c.buf = c.buf[5+l:]
	}
	c.mu.Unlock()
	return n, err
}

// A request body goes out in TLS records filled up to 16 KiB, as BoringSSL and
// NSS fill them, and not in the records of Go's adaptive sizing (~1.4 KB at
// first, growing over the first 128 KB): over HTTP/2 a record for each DATA
// frame (Chrome 158 on the wire: 16401 bytes each), over HTTP/1.1 as well.
func TestTLSRecordsFilled(t *testing.T) {
	for _, h1 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http1=%v", h1), func(t *testing.T) {
			cert := httptest.NewTLSServer(nil)
			cert.Close()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			protos := []string{"h2", "http/1.1"}
			if h1 {
				protos = []string{"http/1.1"}
			}
			cfg := &stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: protos}
			conns := make(chan *recordConn, 4)
			handler := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_, _ = io.WriteString(w, "ok")
			})
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					rc := &recordConn{Conn: c}
					conns <- rc
					tc := stdtls.Server(rc, cfg)
					go func() {
						if tc.Handshake() != nil {
							return
						}
						defer tc.Close()
						if tc.ConnectionState().NegotiatedProtocol == "h2" {
							(&xhttp2.Server{}).ServeConn(tc, &xhttp2.ServeConnOpts{Handler: handler})
							return
						}
						br := bufio.NewReader(tc)
						for {
							req, err := stdhttp.ReadRequest(br)
							if err != nil {
								return
							}
							_, _ = io.Copy(io.Discard, req.Body)
							if _, err := io.WriteString(tc, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
								return
							}
						}
					}()
				}
			}()
			payload := map[string]any{
				"requestMethod": "POST", "requestUrl": "https://" + ln.Addr().String() + "/",
				"requestBody": base64.StdEncoding.EncodeToString(make([]byte, 60000)), "isByteRequest": true,
				"tlsClientIdentifier": "chrome_160", "sessionId": fmt.Sprintf("records-%v", h1),
				"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
				"insecureSkipVerify": true, "forceHttp1": h1}
			raw, _ := json.Marshal(payload)
			defer removePatchedSession(fmt.Sprintf("records-%v", h1))
			if out := runCall(raw); out["status"] != 200 {
				t.Fatalf("%v", out)
			}
			rc := <-conns
			rc.mu.Lock()
			lens := append([]int(nil), rc.lens...)
			rc.mu.Unlock()
			full := 0
			for _, l := range lens {
				if l == 16384+17 { // TLS 1.3: a byte of content type and a 16-byte tag
					full++
				}
			}
			// 60000 bytes: 3 full records and the rest, over HTTP/2 a record per
			// 16375-byte DATA frame with its header. Less than the first send window
			// (65535), which no frame then waits for: the server's WINDOW_UPDATE would
			// cut one when it comes late
			if full != 3 {
				t.Fatalf("records %v: %d full ones, want 3", lens, full)
			}
		})
	}
}
