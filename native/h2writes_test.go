package native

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
	"os"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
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
	// the first connection's writes block when it is paused: the system's socket
	// buffers do not always stop a write to a server that stopped reading (Windows
	// runners keep taking some on loopback)
	var first atomic.Pointer[pauseConn]
	dial := tr.DialTLSContext
	tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
		conn, err := dial(ctx, network, address, cfg)
		if err != nil {
			return nil, err
		}
		p := &pauseConn{Conn: conn}
		first.CompareAndSwap(nil, p)
		return p, nil
	}
	defer tr.CloseIdleConnections()
	// a test that fails while the connection is paused leaves no writer waiting
	// at the gate
	t.Cleanup(func() {
		if p := first.Load(); p != nil {
			p.unpause()
		}
	})
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}

	type end struct {
		err  error
		late time.Duration // past the deadline
	}
	ends := func(method, path string, body io.Reader, d time.Duration) <-chan end {
		done := make(chan end, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), d)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, method, base+path, body)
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
	upload := &countingReader{r: bytes.NewReader(make([]byte, 64<<20))}
	post := ends("POST", "/", upload, 6*time.Second)
	for deadline := time.Now().Add(5 * time.Second); upload.n.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the upload's body is not read")
		}
	}
	// pause the connection: the upload's next write waits at the gate, and only
	// then does the server stop reading (at its next read). The DELETE starts
	// once that write waits, so when the DELETE ends, the write has been blocked
	// for at least the DELETE's 1 s timeout (stuckWriteAfter), however long the
	// write that was in flight at the pause took to finish (Windows runners keep
	// accepting data on loopback)
	blocked := first.Load().pause()
	paused := upload.n.Load()
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("the upload's write does not wait on the paused connection")
	}
	conns()[0].stall.Store(true)
	wantDeadline("DELETE", ends("DELETE", "/probe", nil, time.Second))
	if n := len(conns()); n != 1 {
		t.Fatalf("%d connections before the GET, want 1", n)
	}
	if n := upload.n.Load(); n-paused > 1<<20 {
		t.Fatalf("the upload went on while its connection was paused: %d bytes, then %d", paused, n)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/probe", nil)
	req.Header.Set("X-Probe", "on a new connection")
	start := time.Now()
	// where the GET waits, if it does
	dump := time.AfterFunc(5*time.Second, func() { _ = pprof.Lookup("goroutine").WriteTo(os.Stderr, 2) })
	resp, err := tr.RoundTrip(req)
	dump.Stop()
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
	first.Load().unpause()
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

// countingReader counts what was read of it.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// pauseConn: a client's connection whose writes block while it is paused.
type pauseConn struct {
	net.Conn
	mu      sync.Mutex
	gate    chan struct{} // non-nil: paused
	blocked chan struct{} // closed by the first write that waits at the gate
}

// pause: writes block from now on. The returned channel closes when the first
// write waits.
func (c *pauseConn) pause() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gate, c.blocked = make(chan struct{}), make(chan struct{})
	return c.blocked
}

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
	if g != nil && c.blocked != nil {
		close(c.blocked)
		c.blocked = nil
	}
	c.mu.Unlock()
	if g != nil {
		<-g
	}
	return c.Conn.Write(p)
}

// NetConn: the connection under TLS, which the transport closes when a TLS
// close waits to send its close_notify to a server that stopped reading
// (closeConn), as on a connection without pauseConn. Else that close takes the
// TLS close's own limit, 5 s.
func (c *pauseConn) NetConn() net.Conn {
	if nc, ok := c.Conn.(interface{ NetConn() net.Conn }); ok {
		return nc.NetConn()
	}
	return nil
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

// gateConn: a client's socket whose writes past the first pass ones wait until
// open, or until it is closed (as the transport does when it gives the
// connection up), and then go on, to the closed socket in that case. A write
// returns lag after its bytes went out.
type gateConn struct {
	net.Conn
	pass atomic.Int32
	gate chan struct{}
	once sync.Once
	lag  atomic.Int64
	// blocked, unless nil: told when a write waits at the gate
	blocked atomic.Pointer[chan struct{}]
}

func newGateConn(c net.Conn) *gateConn {
	g := &gateConn{Conn: c, gate: make(chan struct{})}
	g.pass.Store(1 << 30)
	return g
}

func (c *gateConn) open() { c.once.Do(func() { close(c.gate) }) }

func (c *gateConn) Write(p []byte) (int, error) {
	if c.pass.Add(-1) < 0 {
		if blocked := c.blocked.Load(); blocked != nil {
			select {
			case *blocked <- struct{}{}:
			default:
			}
		}
		<-c.gate
	}
	n, err := c.Conn.Write(p)
	time.Sleep(time.Duration(c.lag.Load()))
	return n, err
}

func (c *gateConn) Close() error { c.open(); return c.Conn.Close() }

// gatedTransport: a transport whose connections are gateConns: the first one in
// *first; dials counts them. After the handshake a connection writes one more
// time (the preface) before its writes wait, unless more is set.
func gatedTransport(dials *atomic.Int32, first *atomic.Pointer[gateConn], more bool) *http2.Transport {
	tr := pingTransport(http2.PingPolicy{})
	tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
		n := dials.Add(1)
		raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		g := newGateConn(raw)
		conn := tls.Client(g, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		if !more {
			g.pass.Store(1)
		}
		if n == 1 {
			first.Store(g)
		}
		return conn, nil
	}
	return tr
}

// rawH2Server: an HTTP/2 server that sends hello after the TLS handshake (its
// SETTINGS, or nothing) and answers each request on its nth connection with the
// frames of answer(n, stream), unless answer or they are nil. send writes bytes
// on its latest connection; end closes it.
func rawH2Server(t *testing.T, hello []byte, answer func(n int32, stream uint32) []byte) (addr string,
	send func([]byte), end func()) {
	return rawH2FrameServer(t, hello, func(n int32, f xhttp2.Frame) []byte {
		if h, ok := f.(*xhttp2.HeadersFrame); ok && answer != nil {
			return answer(n, h.StreamID)
		}
		return nil
	})
}

// rawH2FrameServer: rawH2Server that answers each frame f of the client's on its
// nth connection with the frames of answer(n, f), unless they are nil.
func rawH2FrameServer(t *testing.T, hello []byte, answer func(n int32, f xhttp2.Frame) []byte) (addr string,
	send func([]byte), end func()) {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0",
		&stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var last net.Conn
	var lastW *sync.Mutex
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := conns.Add(1)
			go func() {
				defer c.Close()
				if c.(*stdtls.Conn).Handshake() != nil {
					return
				}
				wmu := new(sync.Mutex)
				if len(hello) > 0 {
					_, _ = c.Write(hello)
				}
				mu.Lock()
				last, lastW = c, wmu
				mu.Unlock()
				if _, err := io.ReadFull(c, make([]byte, len(xhttp2.ClientPreface))); err != nil {
					return
				}
				fr := xhttp2.NewFramer(nil, c)
				for {
					f, err := fr.ReadFrame()
					if err != nil {
						return
					}
					if out := answer(n, f); out != nil {
						wmu.Lock()
						_, _ = c.Write(out)
						wmu.Unlock()
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), func(b []byte) {
			mu.Lock()
			c, w := last, lastW
			mu.Unlock()
			w.Lock()
			_, _ = c.Write(b)
			w.Unlock()
		}, func() {
			mu.Lock()
			c := last
			mu.Unlock()
			_ = c.Close()
		}
}

// h2Gets: n GETs to addr, 20 ms apart, each in its own goroutine; wait gives
// their errors and when each ended.
func h2Gets(tr *http2.Transport, addr string, n int) (wait func() ([]error, []time.Time)) {
	errs, ended := make([]error, n), make([]time.Time, n)
	var wg sync.WaitGroup
	for i := range n {
		if i > 0 {
			time.Sleep(20 * time.Millisecond)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
			resp, err := tr.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			errs[i], ended[i] = err, time.Now()
		}()
	}
	return func() ([]error, []time.Time) { wg.Wait(); return errs, ended }
}

// answer200: a response of status 200 on every connection (rawH2Server).
func answer200(_ int32, stream uint32) []byte {
	return responseFrames(stream, false, status200)
}

var (
	status200 = hpack.HeaderField{Name: ":status", Value: "200"}
	badField  = hpack.HeaderField{Name: "Bad Name", Value: "x"} // an invalid field name
)

// responseFrames: a response that ends stream, with fields: a HEADERS frame, or
// with split a HEADERS frame of the first field and a CONTINUATION of the rest.
func responseFrames(stream uint32, split bool, fields ...hpack.HeaderField) []byte {
	var block, out bytes.Buffer
	enc := hpack.NewEncoder(&block)
	first := 0
	for i, field := range fields {
		_ = enc.WriteField(field)
		if i == 0 {
			first = block.Len()
		}
	}
	fr := xhttp2.NewFramer(&out, nil)
	if !split {
		first = block.Len()
	}
	_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes()[:first],
		EndStream: true, EndHeaders: !split})
	if split {
		_ = fr.WriteContinuation(stream, true, block.Bytes()[first:])
	}
	return out.Bytes()
}

// goAwayFrame: a GOAWAY of the server's.
func goAwayFrame(last uint32, code xhttp2.ErrCode) []byte {
	var out bytes.Buffer
	_ = xhttp2.NewFramer(&out, nil).WriteGoAway(last, code, nil)
	return out.Bytes()
}

// resetFrame: a RST_STREAM of the server's.
func resetFrame(stream uint32, code xhttp2.ErrCode) []byte {
	var out bytes.Buffer
	_ = xhttp2.NewFramer(&out, nil).WriteRSTStream(stream, code)
	return out.Bytes()
}

var (
	// an empty SETTINGS frame, and one with SETTINGS_INITIAL_WINDOW_SIZE 2^31
	emptySettings = []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}
	badSettings   = []byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x80, 0, 0, 0}
)

func isNotSent(err error) bool {
	var ns *http2.NotSentError
	return errors.As(err, &ns)
}

// isFlowControlError: the FLOW_CONTROL_ERROR of badSettings, as a request that
// went out or one that did not, but not as a connection that failed to set up.
func isFlowControlError(err error) bool {
	var ce http2.ConnectionError
	return errors.As(err, &ce) && http2.ErrCode(ce) == http2.ErrCodeFlowControl && !isNotSent(err)
}

// Requests that share a new connection which the server ends before it answers
// a request were not sent and fail at once, as in Chrome, which resends a
// request only on a connection that has shown it works (SpdySession::IsReused:
// a HEADERS, DATA or PUSH_PROMISE frame, not the SETTINGS that every server
// sends): they do not go round new connections with backoff. A connection that
// this client ends for the server's protocol error gives that error to them:
// while the HEADERS of the first request are being written (stuck past the
// GOAWAY's 250 ms, the connection is closed under it), or once they have gone out
// and the queued ones meet the error.
func TestH2NewConnEndedBeforeAFrameFailsItsQueuedRequests(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hello []byte
		bad   bool          // the server sends badSettings, else it closes the connection
		open  time.Duration // the write goes on this long after the server's end
		check func(err error) bool
		want  string
	}{
		{"nothing", nil, false, 0, isNotSent, "NotSentError"},
		{"settings", emptySettings, false, 0, isNotSent, "NotSentError"},
		{"bad settings, stuck write", emptySettings, true, 0, isFlowControlError, "the FLOW_CONTROL_ERROR"},
		{"bad settings, write goes on", emptySettings, true, 50 * time.Millisecond, isFlowControlError,
			"the FLOW_CONTROL_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, send, end := rawH2Server(t, tc.hello, nil)
			var dials atomic.Int32
			var first atomic.Pointer[gateConn]
			tr := gatedTransport(&dials, &first, false)
			defer tr.CloseIdleConnections()
			wait0 := h2Gets(tr, addr, 1)
			time.Sleep(300 * time.Millisecond) // connected, its HEADERS wait at the gate, SETTINGS came
			waitN := h2Gets(tr, addr, 3)
			time.Sleep(200 * time.Millisecond) // their HEADERS wait in the queue
			ended := time.Now()
			if tc.bad {
				send(badSettings)
			} else {
				end()
			}
			if tc.open > 0 {
				time.Sleep(tc.open)
				first.Load().open()
			}
			errs, at := wait0()
			errsN, atN := waitN()
			errs, at = append(errs, errsN...), append(at, atN...)
			for i, err := range errs {
				if !tc.check(err) || at[i].Sub(ended) > 2*time.Second {
					t.Errorf("request %d: %T %v after %v, want %s within 2 s", i, err, err, at[i].Sub(ended), tc.want)
				}
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("%d connections, want 1", n)
			}
		})
	}
}

// On a connection that has worked, the requests whose HEADERS are being written
// or wait in the queue when this client ends it for the server's protocol error
// fail with that error and do not go out again, as Chrome's DoDrainSession fails
// them (it resends none for an HTTP/2 protocol error).
func TestH2ProvenConnProtocolErrorFailsItsQueuedRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		open time.Duration
	}{{"stuck write", 0}, {"write goes on", 50 * time.Millisecond}} {
		t.Run(tc.name, func(t *testing.T) {
			addr, send, _ := rawH2Server(t, emptySettings, answer200)
			var dials atomic.Int32
			var first atomic.Pointer[gateConn]
			tr := gatedTransport(&dials, &first, true)
			defer tr.CloseIdleConnections()
			if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
				t.Fatal(errs[0])
			}
			first.Load().pass.Store(0)
			wait := h2Gets(tr, addr, 3)
			time.Sleep(300 * time.Millisecond) // the first HEADERS wait at the gate, the rest in the queue
			ended := time.Now()
			send(badSettings)
			if tc.open > 0 {
				time.Sleep(tc.open)
				first.Load().open()
			}
			errs, at := wait()
			for i, err := range errs {
				if !isFlowControlError(err) || at[i].Sub(ended) > 2*time.Second {
					t.Errorf("request %d: %T %v after %v, want the FLOW_CONTROL_ERROR within 2 s", i, err, err,
						at[i].Sub(ended))
				}
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("%d connections, want 1", n)
			}
		})
	}
}

// A response whose header block is refused (an invalid field: a stream error)
// shows that the server answers on the connection, as Chrome counts the HEADERS
// (or PUSH_PROMISE) before it decodes them, whichever frame of the block holds
// the field: a request whose HEADERS waited in its queue when it was lost goes
// again on a new connection.
func TestH2InvalidResponseHeadersShowTheConnWorks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame func(stream uint32) []byte
	}{
		{"headers", func(stream uint32) []byte { return responseFrames(stream, false, status200, badField) }},
		{"continuation", func(stream uint32) []byte { return responseFrames(stream, true, status200, badField) }},
		{"push promise", func(stream uint32) []byte {
			var block, out bytes.Buffer
			_ = hpack.NewEncoder(&block).WriteField(badField)
			_ = xhttp2.NewFramer(&out, nil).WritePushPromise(xhttp2.PushPromiseParam{StreamID: stream,
				PromiseID: 2, BlockFragment: block.Bytes(), EndHeaders: true})
			return out.Bytes()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _, end := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
				if n == 1 {
					return tc.frame(stream)
				}
				return answer200(n, stream)
			})
			var dials atomic.Int32
			var first atomic.Pointer[gateConn]
			tr := gatedTransport(&dials, &first, true)
			defer tr.CloseIdleConnections()
			errs, _ := h2Gets(tr, addr, 1)()
			var se http2.StreamError
			if !errors.As(errs[0], &se) || se.Code != http2.ErrCodeProtocol {
				t.Fatalf("the invalid response: %T %v", errs[0], errs[0])
			}
			first.Load().pass.Store(0)
			wait := h2Gets(tr, addr, 2)
			time.Sleep(300 * time.Millisecond) // the first HEADERS wait at the gate, the second in the queue
			end()
			errs, _ = wait()
			if errs[1] != nil {
				t.Errorf("the queued request: %T %v", errs[1], errs[1])
			}
			if n := dials.Load(); n != 2 {
				t.Errorf("%d connections, want 2", n)
			}
		})
	}
}

// A request that the server's GOAWAY without an error refused keeps that refusal
// when the connection then fails for the server's protocol error: it goes again
// on a new connection, as Chrome failed it at the GOAWAY
// (ERR_HTTP2_SERVER_REFUSED_STREAM) and resent it. So does the one whose HEADERS
// were being written, above the GOAWAY's last stream ID. One that asks for
// HTTP/1.1 is as a stream that it did not process: each request goes once more
// on a new connection of its own.
func TestH2GoAwayRefusalOutlivesALaterProtocolError(t *testing.T) {
	for _, tc := range []struct {
		code  xhttp2.ErrCode
		dials int32
	}{{xhttp2.ErrCodeNo, 2}, {xhttp2.ErrCodeHTTP11Required, 3}} {
		t.Run(tc.code.String(), func(t *testing.T) {
			addr, send, _ := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
				if n == 1 && stream > 1 {
					return nil
				}
				return answer200(n, stream)
			})
			var dials atomic.Int32
			var first atomic.Pointer[gateConn]
			tr := gatedTransport(&dials, &first, true)
			defer tr.CloseIdleConnections()
			if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
				t.Fatal(errs[0])
			}
			first.Load().pass.Store(0)
			wait := h2Gets(tr, addr, 2)
			time.Sleep(300 * time.Millisecond) // the first HEADERS wait at the gate, the second in the queue
			send(append(goAwayFrame(1, tc.code), badSettings...))
			errs, _ := wait()
			for i, err := range errs {
				if err != nil {
					t.Errorf("request %d: %T %v", i, err, err)
				}
			}
			if n := dials.Load(); n != tc.dials {
				t.Errorf("%d connections, want %d", n, tc.dials)
			}
		})
	}
}

// A request keeps the refusal of the GOAWAY that refused it: one without an
// error goes again on a new connection, even when a later GOAWAY of the
// connection carries an error (INTERNAL_ERROR) before the request ends, as
// Chrome failed the stream at the first GOAWAY (ERR_HTTP2_SERVER_REFUSED_STREAM)
// and resent it.
func TestH2GoAwayRefusalKeepsItsCode(t *testing.T) {
	addr, send, end := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
		if n == 1 && stream > 1 {
			return nil
		}
		return answer200(n, stream)
	})
	var dials atomic.Int32
	var first atomic.Pointer[gateConn]
	tr := gatedTransport(&dials, &first, true)
	defer tr.CloseIdleConnections()
	if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
		t.Fatal(errs[0])
	}
	first.Load().pass.Store(0)
	wait := h2Gets(tr, addr, 1)
	time.Sleep(300 * time.Millisecond) // its HEADERS wait at the gate
	send(append(goAwayFrame(1, xhttp2.ErrCodeNo), goAwayFrame(1, xhttp2.ErrCodeInternal)...))
	time.Sleep(100 * time.Millisecond)
	end()
	if errs, _ := wait(); errs[0] != nil {
		t.Errorf("%T %v", errs[0], errs[0])
	}
	if n := dials.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// Each GOAWAY refuses the streams above its own last stream ID with its own code:
// after GOAWAY(5, INTERNAL_ERROR), GOAWAY(1, NO_ERROR) refuses streams 3 and 5
// without an error, and they go again on a new connection, as Chrome's OnGoAway
// takes each frame's code (ERR_HTTP2_SERVER_REFUSED_STREAM). After
// GOAWAY(5, HTTP_1_1_REQUIRED) as well (Chrome drains the session at the first
// frame and fails stream 1 too; only the per-frame code is checked here), where
// the later frame's code keeps them from going each on a connection of its own.
func TestH2GoAwayRefusalIsItsFramesOwn(t *testing.T) {
	for _, code := range []xhttp2.ErrCode{xhttp2.ErrCodeInternal, xhttp2.ErrCodeHTTP11Required} {
		t.Run(code.String(), func(t *testing.T) {
			addr, send, _ := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
				if n == 1 {
					return nil
				}
				return answer200(n, stream)
			})
			var dials atomic.Int32
			var first atomic.Pointer[gateConn]
			tr := gatedTransport(&dials, &first, true)
			defer tr.CloseIdleConnections()
			wait := h2Gets(tr, addr, 3)
			time.Sleep(300 * time.Millisecond) // streams 1, 3 and 5 went out
			frames := append(goAwayFrame(5, code), goAwayFrame(1, xhttp2.ErrCodeNo)...)
			send(append(frames, responseFrames(1, false, status200)...))
			errs, _ := wait()
			for i, err := range errs {
				if err != nil {
					t.Errorf("request %d: %T %v", i, err, err)
				}
			}
			if n := dials.Load(); n != 2 {
				t.Errorf("%d connections, want 2", n)
			}
		})
	}
}

// A request that the server's GOAWAY with an error refused fails with it, and
// does not go again when a PING of the connection then fails: Chrome failed it at
// the GOAWAY (ERR_HTTP2_PROTOCOL_ERROR), before the PING.
func TestH2GoAwayRefusalOutlivesALostPing(t *testing.T) {
	addr, send, _ := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
		if n == 1 && stream > 1 {
			return nil
		}
		return answer200(n, stream)
	})
	var dials atomic.Int32
	var first atomic.Pointer[gateConn]
	tr := gatedTransport(&dials, &first, true)
	tr.Pings = http2.PingPolicy{IdleAfter: 600 * time.Millisecond, IdleTimeout: 300 * time.Millisecond, Resends: 2}
	defer tr.CloseIdleConnections()
	if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
		t.Fatal(errs[0])
	}
	first.Load().pass.Store(0)
	wait := h2Gets(tr, addr, 1)
	time.Sleep(300 * time.Millisecond) // its HEADERS wait at the gate
	send(goAwayFrame(1, xhttp2.ErrCodeEnhanceYourCalm))
	errs, _ := wait() // the idle PING waits behind them, and fails
	var goAway http2.GoAwayError
	if !isNotSent(errs[0]) || !errors.As(errs[0], &goAway) || goAway.ErrCode != http2.ErrCodeEnhanceYourCalm {
		t.Errorf("%T %v, want the GOAWAY's ENHANCE_YOUR_CALM", errs[0], errs[0])
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A connection whose PING failed reads nothing more while its GOAWAY goes out
// (here held by a write that does not go on), as Chrome's draining session: a
// GOAWAY with an error that comes then refuses no request. The request that
// the PING ended goes again on a new connection (Resends).
func TestH2LostPingConnReadsNothingMore(t *testing.T) {
	pinged := make(chan struct{}, 1)
	addr, send, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		switch f := f.(type) {
		case *xhttp2.HeadersFrame:
			if n == 1 && f.StreamID > 1 {
				return nil
			}
			return answer200(n, f.StreamID)
		case *xhttp2.PingFrame:
			if n == 1 && !f.IsAck() {
				select {
				case pinged <- struct{}{}:
				default:
				}
			}
		}
		return nil
	})
	var dials atomic.Int32
	var first atomic.Pointer[gateConn]
	tr := gatedTransport(&dials, &first, true)
	tr.Pings = http2.PingPolicy{IdleAfter: 300 * time.Millisecond, IdleTimeout: 300 * time.Millisecond, Resends: 2}
	defer tr.CloseIdleConnections()
	if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
		t.Fatal(errs[0])
	}
	blocked := make(chan struct{}, 1)
	first.Load().blocked.Store(&blocked)
	wait := h2Gets(tr, addr, 1) // stream 3 goes out, with no answer
	select {
	case <-pinged:
	case <-time.After(5 * time.Second):
		t.Fatal("no PING")
	}
	first.Load().pass.Store(0) // the GOAWAY after the PING's failure waits at the gate
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("no GOAWAY")
	}
	send(goAwayFrame(1, xhttp2.ErrCodeEnhanceYourCalm))
	if errs, _ := wait(); errs[0] != nil {
		t.Errorf("%T %v, want a response on a new connection", errs[0], errs[0])
	}
	if n := dials.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// ... and a malformed frame of a stream that comes then is dropped too: the body
// being read ends with the PING's failure, as Chrome's draining session fails its
// streams with ERR_HTTP2_PING_FAILED, not with the frame's stream error.
func TestH2LostPingConnDropsAStreamError(t *testing.T) {
	pinged := make(chan struct{}, 1)
	addr, send, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		switch f := f.(type) {
		case *xhttp2.HeadersFrame:
			if n == 1 && f.StreamID > 1 { // a response whose body goes on
				var block, out bytes.Buffer
				_ = hpack.NewEncoder(&block).WriteField(status200)
				fr := xhttp2.NewFramer(&out, nil)
				_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: f.StreamID,
					BlockFragment: block.Bytes(), EndHeaders: true})
				_ = fr.WriteData(f.StreamID, false, []byte("abc"))
				return out.Bytes()
			}
			return answer200(n, f.StreamID)
		case *xhttp2.PingFrame:
			if n == 1 && !f.IsAck() {
				select {
				case pinged <- struct{}{}:
				default:
				}
			}
		}
		return nil
	})
	var dials atomic.Int32
	var first atomic.Pointer[gateConn]
	tr := gatedTransport(&dials, &first, true)
	tr.Pings = http2.PingPolicy{IdleAfter: 300 * time.Millisecond, IdleTimeout: 300 * time.Millisecond, Resends: 2}
	defer tr.CloseIdleConnections()
	if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
		t.Fatal(errs[0])
	}
	blocked := make(chan struct{}, 1)
	first.Load().blocked.Store(&blocked)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b := make([]byte, 3); func() error { _, err := io.ReadFull(resp.Body, b); return err }() != nil {
		t.Fatal("no body")
	}
	select {
	case <-pinged:
	case <-time.After(5 * time.Second):
		t.Fatal("no PING")
	}
	first.Load().pass.Store(0) // the GOAWAY after the PING's failure waits at the gate
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("no GOAWAY")
	}
	send(responseFrames(3, false, badField)) // its trailers, with an invalid field
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, http2.ErrPingFailed) {
		t.Errorf("body: %T %v, want the PING's failure", err, err)
	}
}

// A response that came before its stream's reset is the request's: the reset
// ends its body, as in Chrome, whichever the request saw first (the write's lag
// lets both come while its HEADERS are being written).
func TestH2ResponseBeforeAResetIsTheRequests(t *testing.T) {
	addr, _, _ := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
		if stream == 1 {
			return answer200(n, stream)
		}
		var block, out bytes.Buffer
		_ = hpack.NewEncoder(&block).WriteField(status200)
		fr := xhttp2.NewFramer(&out, nil)
		_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: stream, BlockFragment: block.Bytes(),
			EndHeaders: true})
		_ = fr.WriteRSTStream(stream, xhttp2.ErrCodeInternal)
		return out.Bytes()
	})
	var dials atomic.Int32
	var first atomic.Pointer[gateConn]
	tr := gatedTransport(&dials, &first, true)
	defer tr.CloseIdleConnections()
	if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
		t.Fatal(errs[0])
	}
	first.Load().lag.Store(int64(30 * time.Millisecond))
	for i := range 20 {
		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("try %d: %T %v, want the response", i, err, err)
		}
		_, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var se http2.StreamError
		if !errors.As(err, &se) || se.Code != http2.ErrCodeInternal {
			t.Fatalf("try %d: the body: %T %v, want the reset's INTERNAL_ERROR", i, err, err)
		}
	}
}

// A request that waits for a stream of the connection (StrictMaxConcurrentStreams)
// gets the server's GOAWAY at once, and goes on a new connection, as Chrome's
// pending stream requests do; it does not wait for the connection to end. It is
// refused by that GOAWAY, without an error, whatever GOAWAY comes next.
func TestH2GoAwayRefusesARequestThatWaitsForAStream(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frames []byte
	}{
		{"one", goAwayFrame(1, xhttp2.ErrCodeNo)},
		{"then an error", append(goAwayFrame(1, xhttp2.ErrCodeNo), goAwayFrame(1, xhttp2.ErrCodeInternal)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oneStream := []byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1} // SETTINGS_MAX_CONCURRENT_STREAMS 1
			addr, send, _ := rawH2Server(t, oneStream, func(n int32, stream uint32) []byte {
				if n == 1 {
					return nil // the first request waits for its response
				}
				return answer200(n, stream)
			})
			var dials atomic.Int32
			var first atomic.Pointer[gateConn]
			tr := gatedTransport(&dials, &first, true)
			tr.StrictMaxConcurrentStreams = true
			defer tr.CloseIdleConnections()
			wait := h2Gets(tr, addr, 2)
			time.Sleep(300 * time.Millisecond) // the first request has the stream, the second waits for it
			refused := time.Now()
			send(tc.frames)
			time.AfterFunc(1500*time.Millisecond, func() { _ = first.Load().Close() }) // the first request ends
			errs, at := wait()
			if errs[1] != nil || at[1].Sub(refused) > time.Second {
				t.Errorf("the waiting request: %T %v after %v, want a response at once", errs[1], errs[1],
					at[1].Sub(refused))
			}
			if n := dials.Load(); n != 2 {
				t.Errorf("%d connections, want 2", n)
			}
		})
	}
}

// A GOAWAY with an error that refuses a stream fails its request, even if a
// REFUSED_STREAM of the stream follows it: Chrome removes the stream at the
// GOAWAY (ERR_HTTP2_PROTOCOL_ERROR), and the reset finds none. Before, either
// could end the request when both came while its HEADERS were being written (the
// write's lag), and the reset sent it again.
func TestH2GoAwayWithAnErrorOutranksALaterRefusedStream(t *testing.T) {
	for i := range 20 {
		addr, _, _ := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
			if stream == 1 {
				return answer200(n, stream)
			}
			return append(goAwayFrame(1, xhttp2.ErrCodeEnhanceYourCalm),
				resetFrame(stream, xhttp2.ErrCodeRefusedStream)...)
		})
		var dials atomic.Int32
		var first atomic.Pointer[gateConn]
		tr := gatedTransport(&dials, &first, true)
		if errs, _ := h2Gets(tr, addr, 1)(); errs[0] != nil {
			t.Fatal(errs[0])
		}
		first.Load().lag.Store(int64(30 * time.Millisecond))
		errs, _ := h2Gets(tr, addr, 1)()
		tr.CloseIdleConnections()
		var goAway http2.GoAwayError
		if !isNotSent(errs[0]) || !errors.As(errs[0], &goAway) || goAway.ErrCode != http2.ErrCodeEnhanceYourCalm {
			t.Fatalf("try %d: %T %v, want the GOAWAY's ENHANCE_YOUR_CALM", i, errs[0], errs[0])
		}
		if n := dials.Load(); n != 1 {
			t.Fatalf("try %d: %d connections, want 1", i, n)
		}
	}
}

// A request whose context ends while it is set up to go again (its body by
// GetBody, after a REFUSED_STREAM) does not go out again: it takes no connection.
func TestH2RefusedRequestEndedByItsContextIsNotResent(t *testing.T) {
	refused := make(chan struct{})
	addr, _, _ := rawH2Server(t, emptySettings, func(n int32, stream uint32) []byte {
		if stream == 1 {
			close(refused)
			return resetFrame(stream, xhttp2.ErrCodeRefusedStream)
		}
		return answer200(n, stream)
	})
	var dials atomic.Int32
	var first atomic.Pointer[gateConn]
	tr := gatedTransport(&dials, &first, true)
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var conns atomic.Int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { conns.Add(1) },
	})
	// the body's writer has taken the body when the reset comes, so that the
	// request goes again with a copy (GetBody)
	body := io.MultiReader(readerFunc(func([]byte) (int, error) { <-refused; return 0, io.EOF }))
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", body)
	req.ContentLength = -1
	req.GetBody = func() (io.ReadCloser, error) {
		cancel()
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	resp, err := tr.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("%T %v, want context.Canceled", err, err)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("the request took a connection %d times, want 1", n)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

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
