package main

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"errors"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/httptrace"
	tls "github.com/bogdanfinn/utls"
	xhttp2 "golang.org/x/net/http2"
)

// freshConnServer: an HTTP/2 server that ends its first `bad` connections right
// after the TLS handshake, as `end` says (a GOAWAY, a reset; "late-goaway": the
// first after the request), and serves the rest; conns counts the connections.
func freshConnServer(t *testing.T, end string, bad int32) (addr string, conns *atomic.Int32) {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conns = new(atomic.Int32)
	srv := &xhttp2.Server{}
	ok := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) { _, _ = io.WriteString(w, "ok") })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			i := conns.Add(1)
			go func() {
				tc := c.(*stdtls.Conn)
				if err := tc.Handshake(); err != nil || i > bad {
					if err == nil {
						srv.ServeConn(tc, &xhttp2.ServeConnOpts{Handler: ok})
					}
					_ = c.Close()
					return
				}
				goAway := func() {
					fr := xhttp2.NewFramer(tc, tc)
					_ = fr.WriteSettings()
					_ = fr.WriteGoAway(0, xhttp2.ErrCodeNo, []byte("draining"))
					_ = tc.CloseWrite()
					_ = tc.SetReadDeadline(time.Now().Add(time.Second))
					_, _ = io.Copy(io.Discard, tc)
					_ = tc.Close()
				}
				switch end {
				case "goaway":
					goAway()
				case "late-goaway": // the first one after the request's HEADERS
					if i == 1 {
						_, _ = io.ReadFull(tc, make([]byte, len(xhttp2.ClientPreface)))
						fr := xhttp2.NewFramer(nil, tc)
						for {
							f, err := fr.ReadFrame()
							if _, ok := f.(*xhttp2.HeadersFrame); ok || err != nil {
								break
							}
						}
					}
					goAway()
				case "reset":
					_ = tc.NetConn().(*net.TCPConn).SetLinger(0)
					_ = tc.NetConn().Close()
				}
			}()
		}
	}()
	return ln.Addr().String(), conns
}

// freshConnPost: a POST over a new connection; the pause after GotConn lets the
// read loop see the server's end before the request goes out. got: GotConn came
// (else the connection failed to set up, in tamamo's connect stage).
func freshConnPost(t *testing.T, addr string) (took time.Duration, got bool, err error) {
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			conn := tls.Client(raw, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { got = true; time.Sleep(100 * time.Millisecond) },
	})
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return time.Since(start), got, err
}

// A server that drains (GOAWAY) a new connection gets the request on the next one.
func TestFreshConnGoAwayIsTriedOnceMore(t *testing.T) {
	addr, conns := freshConnServer(t, "goaway", 1)
	if took, _, err := freshConnPost(t, addr); err != nil {
		t.Fatalf("after %v: %v", took, err)
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// The once more does not depend on retries for other reasons: the request that a
// GOAWAY refused after it went out (retried at once) still gets it on the next
// new connection, which the server drains before the request.
func TestFreshConnGoAwayTriedOnceMoreAfterARetry(t *testing.T) {
	addr, conns := freshConnServer(t, "late-goaway", 2)
	if took, _, err := freshConnPost(t, addr); err != nil || took > 900*time.Millisecond {
		t.Fatalf("after %v: %v", took, err)
	}
	if n := conns.Load(); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}
}

// A server that drains every new connection: its GOAWAY after the second, at once
// (no backoff of 1, 2, 4... s), as not sent.
func TestFreshConnGoAwayTwiceFails(t *testing.T) {
	addr, conns := freshConnServer(t, "goaway", 1000)
	took, _, err := freshConnPost(t, addr)
	var notSent *http2.NotSentError
	var goAway http2.GoAwayError
	if !errors.As(err, &notSent) || !errors.As(err, &goAway) || goAway.DebugData != "draining" {
		t.Fatalf("%T: %v", err, err)
	}
	if n := conns.Load(); n != 2 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 2 at once", n, took)
	}
}

// A reset of a new connection (as by a TLS 1.3 server that refuses the client
// certificate): its error at once, as not sent. A reset before the preface went
// out fails to set the connection up, before GotConn, so in the connect stage.
func TestFreshConnResetFails(t *testing.T) {
	addr, conns := freshConnServer(t, "reset", 1000)
	took, got, err := freshConnPost(t, addr)
	var notSent *http2.NotSentError
	if got != errors.As(err, &notSent) || err == nil {
		t.Fatalf("GotConn %v, %T: %v", got, err, err)
	}
	if kind, stage := classifyError(err, nil); got && (kind != "connect" || stage != "connect") {
		t.Errorf("%v: %s at %s, want connect", err, kind, stage)
	}
	if n := conns.Load(); n != 1 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 1 at once", n, took)
	}
}

// failingConn: one end of a pipe whose writes fail with writeErr once fail is
// set; its reads then end with readErr (or give frames, then io.EOF: what the
// server sent before it closed), or (neither) wait for the close and end with
// net.ErrClosed, as a socket's.
type failingConn struct {
	net.Conn
	fail     atomic.Bool
	writeErr error
	readErr  error
	frames   *bytes.Reader
	failed   chan struct{}
	closed   chan struct{}
	once     sync.Once
	close    sync.Once
}

func newFailingConn(writeErr, readErr error) *failingConn {
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, server) }()
	return &failingConn{Conn: client, writeErr: writeErr, readErr: readErr,
		failed: make(chan struct{}), closed: make(chan struct{})}
}

func (c *failingConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		c.once.Do(func() { close(c.failed) })
		return 0, c.writeErr
	}
	return c.Conn.Write(p)
}

func (c *failingConn) Read(p []byte) (int, error) {
	if c.readErr != nil || c.frames != nil {
		select {
		case <-c.failed:
		case <-c.closed:
		}
		select {
		case <-c.failed: // the alert (the frames) came before the close
			if c.frames == nil {
				return 0, c.readErr
			}
			if c.frames.Len() > 0 {
				return c.frames.Read(p)
			}
			return 0, io.EOF
		default:
			return 0, net.ErrClosed
		}
	}
	n, err := c.Conn.Read(p)
	if errors.Is(err, io.ErrClosedPipe) {
		err = net.ErrClosed
	}
	return n, err
}

func (c *failingConn) Close() error {
	c.close.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// failedHeadersPost: a POST over conn, a new connection whose writes fail from
// GotConn on, so at the request's HEADERS; dials counts the connections, and a
// second one fails with errSecondConn.
func failedHeadersPost(t *testing.T, conn *failingConn, body io.Reader) (dials int32, err error) {
	var n atomic.Int32
	tr := &http2.Transport{
		DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			if n.Add(1) > 1 {
				return nil, errSecondConn
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { conn.fail.Store(true) },
	})
	req, err := http.NewRequestWithContext(ctx, "POST", "https://example.test/", body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return n.Load(), err
}

var errSecondConn = errors.New("a second connection")

// The HEADERS of the first request on a new connection fail to go out, as the
// server reset it: not sent, with the write's error (the read loop saw only the close).
func TestFreshConnHeadersResetIsNotSent(t *testing.T) {
	reset := &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.ECONNRESET)}
	dials, err := failedHeadersPost(t, newFailingConn(reset, nil), nil)
	var notSent *http2.NotSentError
	if !errors.As(err, &notSent) || !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("%T: %v", err, err)
	}
	if kind, stage := classifyError(err, nil); kind != "connect" || stage != "connect" {
		t.Errorf("%v: %s at %s, want connect", err, kind, stage)
	}
	if dials != 1 {
		t.Errorf("%d connections, want 1", dials)
	}
}

// closeCounter is a request body that counts its Close calls and its reads.
type closeCounter struct {
	io.Reader
	closes, reads atomic.Int32
}

func (c *closeCounter) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.Reader.Read(p)
}

func (c *closeCounter) Close() error {
	c.closes.Add(1)
	return nil
}

// The request that is not sent closes its body, which no writer read, once, as
// the RoundTripper contract asks.
func TestFreshConnHeadersResetClosesTheBody(t *testing.T) {
	reset := &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.ECONNRESET)}
	body := &closeCounter{Reader: bytes.NewReader([]byte("body"))}
	_, err := failedHeadersPost(t, newFailingConn(reset, nil), body)
	var notSent *http2.NotSentError
	if !errors.As(err, &notSent) {
		t.Fatalf("%T: %v", err, err)
	}
	if n, r := body.closes.Load(), body.reads.Load(); n != 1 || r != 0 {
		t.Errorf("body closed %d times, read %d times; want 1, 0", n, r)
	}
}

// ... or as the server refused the client certificate (TLS 1.3 sends the alert
// after the handshake): not sent, with the alert the read loop got rather than
// the write's "use of closed network connection".
func TestFreshConnHeadersAfterAlertIsNotSent(t *testing.T) {
	alert := errors.New("remote error: tls: certificate required")
	closed := &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}
	dials, err := failedHeadersPost(t, newFailingConn(closed, alert), nil)
	var notSent *http2.NotSentError
	if !errors.As(err, &notSent) || !errors.Is(err, alert) {
		t.Fatalf("%T: %v", err, err)
	}
	if kind, stage := classifyError(err, nil); kind != "tls" || stage != "connect" {
		t.Errorf("%v: %s at %s, want tls at connect", err, kind, stage)
	}
	if dials != 1 {
		t.Errorf("%d connections, want 1", dials)
	}
}

// ... or as the server drained it (GOAWAY): tried once more on a new connection,
// a body by GetBody, and without GetBody the body itself, which no writer read.
func TestFreshConnHeadersAfterGoAway(t *testing.T) {
	var frames bytes.Buffer
	if err := http2.NewFramer(&frames, nil).WriteGoAway(0, http2.ErrCodeNo, nil); err != nil {
		t.Fatal(err)
	}
	closed := &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}
	goAwayConn := func() *failingConn {
		conn := newFailingConn(closed, nil)
		conn.frames = bytes.NewReader(frames.Bytes())
		return conn
	}
	dials, err := failedHeadersPost(t, goAwayConn(), bytes.NewReader([]byte("body")))
	if !errors.Is(err, errSecondConn) || dials != 2 {
		t.Errorf("GetBody: %d connections, %T: %v", dials, err, err)
	}
	dials, err = failedHeadersPost(t, goAwayConn(), io.MultiReader(bytes.NewReader([]byte("body"))))
	if !errors.Is(err, errSecondConn) || dials != 2 {
		t.Errorf("no GetBody: %d connections, %T: %v", dials, err, err)
	}
}

// The copy of the body that the retry took (GetBody) is closed when the retry
// gets no connection; the request's own body is left as it was, for net/http.
func TestRetryBodyCopyClosedWithoutAConnection(t *testing.T) {
	var frames bytes.Buffer
	if err := http2.NewFramer(&frames, nil).WriteGoAway(0, http2.ErrCodeNo, nil); err != nil {
		t.Fatal(err)
	}
	conn := newFailingConn(&net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}, nil)
	conn.frames = bytes.NewReader(frames.Bytes())
	var n atomic.Int32
	tr := &http2.Transport{
		DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			if n.Add(1) > 1 {
				return nil, errSecondConn
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { conn.fail.Store(true) },
	})
	own := &closeCounter{Reader: bytes.NewReader([]byte("body"))}
	var copies []*closeCounter
	req, err := http.NewRequestWithContext(ctx, "POST", "https://example.test/", own)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 4
	req.GetBody = func() (io.ReadCloser, error) {
		c := &closeCounter{Reader: bytes.NewReader([]byte("body"))}
		copies = append(copies, c)
		return c, nil
	}
	if _, err := tr.RoundTrip(req); !errors.Is(err, errSecondConn) {
		t.Fatalf("%T: %v", err, err)
	}
	if len(copies) != 1 || copies[0].closes.Load() != 1 {
		t.Errorf("%d copies, the first closed %d times", len(copies), copies[0].closes.Load())
	}
	if n := own.closes.Load(); n != 1 {
		t.Errorf("the request's own body closed %d times, want 1 (the retry took a copy)", n)
	}
}

// On a reused connection a failed HEADERS write did not send the request (a
// header block that the server got in part is not processed): it goes on a new
// connection, as Chrome resends a request that a reused connection lost before
// its response. Once, when the new connection fails as well: its error.
func TestReusedConnHeadersResetGoesOnANewConn(t *testing.T) {
	addr, _ := freshConnServer(t, "goaway", 0)
	var dials atomic.Int32
	var fail atomic.Bool
	var failAll atomic.Bool
	reset := &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.ECONNRESET)}
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
			n := dials.Add(1)
			raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			conn := tls.Client(raw, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			if n == 1 || failAll.Load() {
				return &resetConn{Conn: conn, fail: &fail, err: reset}, nil
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	post := func() error {
		req, err := http.NewRequest("POST", "https://"+addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		return err
	}
	if err := post(); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := post(); err != nil || dials.Load() != 2 {
		t.Fatalf("%d connections, %T: %v", dials.Load(), err, err)
	}

	// the new connection fails too: no third one, the error is the reset
	tr.CloseIdleConnections()
	fail.Store(false)
	dials.Store(0)
	if err := post(); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	failAll.Store(true)
	err := post()
	if !errors.Is(err, syscall.ECONNRESET) || dials.Load() != 2 {
		t.Fatalf("%d connections, %T: %v", dials.Load(), err, err)
	}
}

// resetConn: a connection whose writes fail with err once fail is set
type resetConn struct {
	net.Conn
	fail *atomic.Bool
	err  error
}

func (c *resetConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, c.err
	}
	return c.Conn.Write(p)
}
