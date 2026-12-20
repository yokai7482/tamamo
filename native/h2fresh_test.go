package native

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
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// freshConnServer: an HTTP/2 server that ends its first `bad` connections right
// after the TLS handshake, as `end` says (a GOAWAY without an error, "calm": with
// ENHANCE_YOUR_CALM, "http11": with HTTP_1_1_REQUIRED, a reset; "late-goaway",
// "late-calm": the first after the request; "flow": SETTINGS that break the
// protocol), and
// serves the rest; conns counts the connections.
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
					code := xhttp2.ErrCodeNo
					switch end {
					case "calm", "late-calm":
						code = xhttp2.ErrCodeEnhanceYourCalm
					case "http11":
						code = xhttp2.ErrCodeHTTP11Required
					}
					_ = fr.WriteGoAway(0, code, []byte("draining"))
					_ = tc.CloseWrite()
					_ = tc.SetReadDeadline(time.Now().Add(time.Second))
					_, _ = io.Copy(io.Discard, tc)
					_ = tc.Close()
				}
				switch end {
				case "goaway", "calm", "http11":
					goAway()
				case "late-goaway", "late-calm": // the first one after the request's HEADERS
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
				case "flow": // SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1: a FLOW_CONTROL_ERROR
					_ = xhttp2.NewFramer(tc, tc).WriteSettings(xhttp2.Setting{ID: xhttp2.SettingInitialWindowSize, Val: 1 << 31})
					_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
					_, _ = io.Copy(io.Discard, tc)
					_ = tc.Close()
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
	return freshConnPostWith(t, addr, http2.PingPolicy{})
}

// freshConnPostWith: freshConnPost under the PingPolicy p (its Resends).
func freshConnPostWith(t *testing.T, addr string, p http2.PingPolicy) (took time.Duration, got bool, err error) {
	return freshConnPostOn(t, addr, p, http2.StreamPolicy{})
}

// freshConnPostOn: freshConnPostWith under the StreamPolicy s too.
func freshConnPostOn(t *testing.T, addr string, p http2.PingPolicy, s http2.StreamPolicy) (took time.Duration,
	got bool, err error) {
	tr := &http2.Transport{
		Pings:           p,
		Streams:         s,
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

// A server that drains (GOAWAY without an error) a new connection gets the
// request on the next one, whatever its method.
func TestFreshConnGoAwayIsTriedAgain(t *testing.T) {
	addr, conns := freshConnServer(t, "goaway", 1)
	if took, _, err := freshConnPost(t, addr); err != nil {
		t.Fatalf("after %v: %v", took, err)
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// A GOAWAY that refused the request after it went out (its stream above the last
// stream ID) and one of a new connection before it count together, as Chrome's
// ERR_HTTP2_SERVER_REFUSED_STREAM (kMaxRetryAttempts): two resends, at once.
func TestFreshConnGoAwayRefusalsCountTogether(t *testing.T) {
	addr, conns := freshConnServer(t, "late-goaway", 2)
	if took, _, err := freshConnPost(t, addr); err != nil || took > 900*time.Millisecond {
		t.Fatalf("after %v: %v", took, err)
	}
	if n := conns.Load(); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}
	addr, conns = freshConnServer(t, "late-goaway", 3)
	took, _, err := freshConnPost(t, addr)
	var goAway http2.GoAwayError
	if !isNotSent(err) || !errors.As(err, &goAway) || took > 900*time.Millisecond {
		t.Fatalf("after %v: %T %v", took, err, err)
	}
	if n := conns.Load(); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}
}

// A server that drains every new connection: its GOAWAY after the second resend,
// at once (no backoff of 1, 2, 4... s), as not sent; up to 9 resends with
// Firefox's PingPolicy.Resends.
func TestFreshConnGoAwayFailsAfterTheResends(t *testing.T) {
	for _, tc := range []struct {
		resends int
		conns   int32
	}{{0, 3}, {2, 3}, {9, 10}} {
		addr, conns := freshConnServer(t, "goaway", 1000)
		took, _, err := freshConnPostWith(t, addr, http2.PingPolicy{Resends: tc.resends})
		var goAway http2.GoAwayError
		if !isNotSent(err) || !errors.As(err, &goAway) || goAway.DebugData != "draining" {
			t.Fatalf("Resends %d: %T: %v", tc.resends, err, err)
		}
		if n := conns.Load(); n != tc.conns || took > 3*time.Second {
			t.Errorf("Resends %d: %d connections in %v, want %d at once", tc.resends, n, took, tc.conns)
		}
	}
}

// A new connection that this client closes for the server's protocol error (here a
// SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1) while the request that dialed it waits
// after GotConn: the request fails with that error at once, as when its HEADERS waited
// in the queue (Chrome's ERR_HTTP2_FLOW_CONTROL_ERROR), and is not sent again. It
// found the connection unusable, and failed as not sent (a ConnectError, which
// retries= repeated) or, before the read loop's end, went on a new connection
func TestFreshConnProtocolErrorBeforeTheRequestFails(t *testing.T) {
	addr, conns := freshConnServer(t, "flow", 1000)
	took, got, err := freshConnPost(t, addr)
	var ce http2.ConnectionError
	if !got || isNotSent(err) || !errors.As(err, &ce) || http2.ErrCode(ce) != http2.ErrCodeFlowControl {
		t.Fatalf("GotConn %v: %T: %v", got, err, err)
	}
	if kind, _ := classifyError(err, nil); kind != "request" {
		t.Errorf("kind %q, want request", kind)
	}
	if n := conns.Load(); n != 1 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 1 at once", n, took)
	}
}

// A GOAWAY with an error fails the request that it refused at once, as Chrome's
// ERR_HTTP2_PROTOCOL_ERROR, which it does not resend.
func TestFreshConnGoAwayWithAnErrorFails(t *testing.T) {
	addr, conns := freshConnServer(t, "calm", 1000)
	took, _, err := freshConnPost(t, addr)
	var goAway http2.GoAwayError
	if !isNotSent(err) || !errors.As(err, &goAway) || goAway.ErrCode != http2.ErrCodeEnhanceYourCalm {
		t.Fatalf("%T: %v", err, err)
	}
	if n := conns.Load(); n != 1 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 1 at once", n, took)
	}
}

// Under StreamPolicy.ResendAnyGoAway (Firefox, whose Http2Session::RecvGoAway
// closes the streams it did not process with NS_ERROR_NET_RESET, which
// nsHttpTransaction restarts) a GOAWAY with an error refuses the request as one
// without: it goes again at once on a new connection, whether the GOAWAY came
// before it went out or after (its stream above the last stream ID), within the
// resends, then fails as not sent; HTTP_1_1_REQUIRED still goes once. Before (and
// still for Chrome), it failed at once.
func TestFreshConnGoAwayWithAnErrorIsResentAsFirefox(t *testing.T) {
	if !h2StreamsFor("firefox_147").ResendAnyGoAway || !h2StreamsFor("tor_145").ResendAnyGoAway ||
		h2StreamsFor("chrome_160").ResendAnyGoAway || h2StreamsFor("safari_ios_18_0").ResendAnyGoAway {
		t.Error("ResendAnyGoAway: want Firefox and Tor only")
	}
	ff := http2.StreamPolicy{ResendAnyGoAway: true}
	for _, tc := range []struct {
		end          string
		bad, resends int32
		conns        int32
		code         http2.ErrCode
	}{
		{"calm", 2, 0, 3, 0},
		{"late-calm", 2, 0, 3, 0},
		{"calm", 1000, 0, 3, http2.ErrCodeEnhanceYourCalm},
		{"late-calm", 1000, 0, 3, http2.ErrCodeEnhanceYourCalm},
		{"calm", 1000, 9, 10, http2.ErrCodeEnhanceYourCalm},
		{"http11", 1000, 9, 2, http2.ErrCodeHTTP11Required},
	} {
		addr, conns := freshConnServer(t, tc.end, tc.bad)
		took, _, err := freshConnPostOn(t, addr, http2.PingPolicy{Resends: int(tc.resends)}, ff)
		var goAway http2.GoAwayError
		if tc.code == 0 && err != nil || tc.code != 0 && (!isNotSent(err) || !errors.As(err, &goAway) ||
			goAway.ErrCode != tc.code) {
			t.Errorf("%s, %d bad, Resends %d: %T %v", tc.end, tc.bad, tc.resends, err, err)
		}
		if n := conns.Load(); n != tc.conns || took > 3*time.Second {
			t.Errorf("%s, %d bad, Resends %d: %d connections in %v, want %d at once", tc.end, tc.bad,
				tc.resends, n, took, tc.conns)
		}
	}
}

// Under http2.WithResends (the racer), a request that the server's GOAWAY
// refused comes back to the caller (ResendError) with the request to send again,
// its body ready, instead of going on a new connection of the transport; sent
// again with the same context, it keeps the count: after 2 resends the refusal is
// its error, as without Resends. A REFUSED_STREAM reset still goes again on the
// same connection.
func TestGoAwayRefusalIsHandedBackUnderResends(t *testing.T) {
	addr, conns := freshConnServer(t, "goaway", 1000)
	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(http2.WithResends(context.Background()), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", strings.NewReader("hello"))
	for i := 1; i <= 3; i++ {
		_, err := tr.RoundTrip(req)
		var back *http2.ResendError
		var goAway http2.GoAwayError
		switch {
		case i < 3 && errors.As(err, &back) && errors.As(err, &goAway) && back.Req != nil:
			if n := conns.Load(); n != int32(i) {
				t.Fatalf("resend %d: %d connections, want %d", i, n, i)
			}
			req = back.Req
		case i == 3 && isNotSent(err) && errors.As(err, &goAway) && !errors.As(err, &back):
		default:
			t.Fatalf("attempt %d: %T %v", i, err, err)
		}
	}
	if n := conns.Load(); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}

	addr, refused, _ := refusingServer(t, 2)
	ctx2, cancel2 := context.WithTimeout(http2.WithResends(context.Background()), 10*time.Second)
	defer cancel2()
	req, _ = http.NewRequestWithContext(ctx2, "POST", "https://"+addr+"/", strings.NewReader("hello"))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if n := refused.Load(); n != 2 {
		t.Errorf("%d refused, want 2", n)
	}
}

// A REFUSED_STREAM goes again also when the body's writer sees the stream end
// first: the reset is told before the stream is done. A server that answers a
// request before its body made the writer report errStreamClosed now and then.
func TestRefusedStreamWithAnEarlyAnswerGoesAgain(t *testing.T) {
	addr, refused, _ := refusingServerEarly(t, 1<<30, true)
	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	for i := 0; i < 300; i++ {
		refused.Store(1<<30 - 2) // two refusals, then the answer
		ctx, cancel := context.WithTimeout(http2.WithResends(context.Background()), 10*time.Second)
		body := "hello"
		if i%2 == 1 {
			body = strings.Repeat("x", 200<<10) // still being written at the reset
		}
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", strings.NewReader(body))
		resp, err := tr.RoundTrip(req)
		cancel()
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_ = resp.Body.Close()
	}
}

// A GOAWAY that asks for HTTP/1.1 before the request went out: the request goes
// once more, on a connection of its own, and then fails as not processed.
func TestFreshConnGoAwayHTTP11RequiredIsTriedOnce(t *testing.T) {
	addr, conns := freshConnServer(t, "http11", 1000)
	took, _, err := freshConnPost(t, addr)
	var goAway http2.GoAwayError
	if !isNotSent(err) || !errors.As(err, &goAway) || goAway.ErrCode != http2.ErrCodeHTTP11Required {
		t.Fatalf("%T: %v", err, err)
	}
	if n := conns.Load(); n != 2 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 2 at once", n, took)
	}
}

// A request that the server refuses with REFUSED_STREAM goes again at once,
// whatever its method, on the same connection, which can take it: twice, as
// Chrome (ERR_HTTP2_SERVER_REFUSED_STREAM, kMaxRetryAttempts), up to 9 times
// with Firefox's PingPolicy.Resends; then the refusal is its error. Before, Go's
// retries waited 1, 2, 4... s between them.
func TestRefusedStreamIsResentAtOnce(t *testing.T) {
	for _, tc := range []struct {
		refuse, resends int32
		ok              bool
	}{{2, 0, true}, {3, 0, false}, {9, 9, true}, {10, 9, false}} {
		addr, refused, conns := refusingServer(t, tc.refuse)
		start := time.Now()
		_, _, err := freshConnPostWith(t, addr, http2.PingPolicy{Resends: int(tc.resends)})
		took := time.Since(start)
		var se http2.StreamError
		if tc.ok && err != nil || !tc.ok && (!isNotSent(err) || !errors.As(err, &se) || se.Code != http2.ErrCodeRefusedStream) {
			t.Errorf("refused %d, Resends %d: %T %v", tc.refuse, tc.resends, err, err)
		}
		want := tc.refuse
		if !tc.ok {
			want = tc.resends + 1
			if tc.resends == 0 {
				want = 3
			}
		}
		if n := refused.Load(); n != want || conns.Load() != 1 || took > 2*time.Second {
			t.Errorf("refused %d, Resends %d: %d refusals, %d connections in %v, want %d, 1 at once",
				tc.refuse, tc.resends, n, conns.Load(), took, want)
		}
	}
}

// refusingServer: an HTTP/2 server that resets the first `refuse` streams with
// REFUSED_STREAM and answers the rest with 200; refused counts the resets.
func refusingServer(t *testing.T, refuse int32) (addr string, refused, conns *atomic.Int32) {
	return refusingServerEarly(t, refuse, false)
}

// refusingServerEarly: refusingServer that, with early, answers at a request's
// HEADERS, while its body may still be on the way.
func refusingServerEarly(t *testing.T, refuse int32, early bool) (addr string, refused, conns *atomic.Int32) {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	refused, conns = new(atomic.Int32), new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer c.Close()
				if c.(*stdtls.Conn).Handshake() != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, len(xhttp2.ClientPreface))); err != nil {
					return
				}
				fr := xhttp2.NewFramer(c, c)
				_ = fr.WriteSettings()
				answering := map[uint32]bool{}
				for {
					f, err := fr.ReadFrame()
					if err != nil {
						return
					}
					// the response goes once the request's body is in (its END_STREAM)
					id, ended := f.Header().StreamID, false
					switch f := f.(type) {
					case *xhttp2.HeadersFrame:
						if refused.Load() < refuse {
							refused.Add(1)
							_ = fr.WriteRSTStream(id, xhttp2.ErrCodeRefusedStream)
							continue
						}
						answering[id], ended = true, f.StreamEnded() || early
					case *xhttp2.DataFrame:
						ended = answering[id] && f.StreamEnded()
					}
					if !ended {
						continue
					}
					delete(answering, id)
					var block bytes.Buffer
					_ = hpack.NewEncoder(&block).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
					_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: id, BlockFragment: block.Bytes(),
						EndStream: true, EndHeaders: true})
				}
			}()
		}
	}()
	return ln.Addr().String(), refused, conns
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
	return failedHeadersPostOn(t, conn, body, http2.StreamPolicy{})
}

// failedHeadersPostOn: failedHeadersPost under the StreamPolicy s.
func failedHeadersPostOn(t *testing.T, conn *failingConn, body io.Reader, s http2.StreamPolicy) (dials int32,
	err error) {
	var n atomic.Int32
	tr := &http2.Transport{
		Streams: s,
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

// ... or with an error (ENHANCE_YOUR_CALM): not sent, with the GOAWAY, as Chrome
// (ERR_HTTP2_PROTOCOL_ERROR); under StreamPolicy.ResendAnyGoAway (Firefox: the
// stream's NS_ERROR_NET_RESET restarts it) tried once more on a new connection.
func TestFreshConnHeadersAfterGoAwayWithAnError(t *testing.T) {
	var frames bytes.Buffer
	if err := http2.NewFramer(&frames, nil).WriteGoAway(0, http2.ErrCodeEnhanceYourCalm, nil); err != nil {
		t.Fatal(err)
	}
	closed := &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}
	for _, any := range []bool{false, true} {
		conn := newFailingConn(closed, nil)
		conn.frames = bytes.NewReader(frames.Bytes())
		dials, err := failedHeadersPostOn(t, conn, nil, http2.StreamPolicy{ResendAnyGoAway: any})
		var goAway http2.GoAwayError
		if any && (!errors.Is(err, errSecondConn) || dials != 2) || !any && (dials != 1 || !isNotSent(err) ||
			!errors.As(err, &goAway) || goAway.ErrCode != http2.ErrCodeEnhanceYourCalm) {
			t.Errorf("ResendAnyGoAway %v: %d connections, %T: %v", any, dials, err, err)
		}
	}
}

// A server that drains every new connection before the request's HEADERS go out
// on it (their write fails, the read loop saw the GOAWAY): the request goes again
// at once twice, counted as the other refusals (maxAttempts), and then fails as
// not sent, rather than going round new connections until its timeout.
func TestFreshConnHeadersAfterGoAwayFailAfterTheResends(t *testing.T) {
	var frames bytes.Buffer
	if err := http2.NewFramer(&frames, nil).WriteGoAway(0, http2.ErrCodeNo, nil); err != nil {
		t.Fatal(err)
	}
	closed := &net.OpError{Op: "write", Net: "tcp", Err: net.ErrClosed}
	var dials atomic.Int32
	var last atomic.Pointer[failingConn]
	tr := &http2.Transport{
		DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			if dials.Add(1) > 10 {
				return nil, errSecondConn
			}
			conn := newFailingConn(closed, nil)
			conn.frames = bytes.NewReader(frames.Bytes())
			last.Store(conn)
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { last.Load().fail.Store(true) },
	})
	req, err := http.NewRequestWithContext(ctx, "POST", "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	var goAway http2.GoAwayError
	if !isNotSent(err) || !errors.As(err, &goAway) || goAway.ErrCode != http2.ErrCodeNo {
		t.Fatalf("%T: %v", err, err)
	}
	if n := dials.Load(); n != 3 || time.Since(start) > 2*time.Second {
		t.Errorf("%d connections in %v, want 3 at once", n, time.Since(start))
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
