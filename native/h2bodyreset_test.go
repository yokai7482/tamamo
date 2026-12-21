package native

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// openResponse: a 200 whose stream stays open (a HEADERS frame without END_STREAM).
func openResponse(stream uint32) []byte {
	var block, out bytes.Buffer
	_ = hpack.NewEncoder(&block).WriteField(status200)
	_ = xhttp2.NewFramer(&out, nil).WriteHeaders(xhttp2.HeadersFrameParam{StreamID: stream,
		BlockFragment: block.Bytes(), EndHeaders: true})
	return out.Bytes()
}

// A request body that fails after a 2xx response: the stream is reset, and the
// response body's read ends with the body's error instead of waiting for data that
// will not come. DATA that the server sent before it saw the reset is dropped, and
// the connection goes on.
func TestH2BodyErrorEndsTheResponse(t *testing.T) {
	var resets, conns atomic.Int32
	addr, _, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		conns.Store(n)
		switch f := f.(type) {
		case *xhttp2.HeadersFrame:
			if f.StreamEnded() {
				return answer200(n, f.StreamID)
			}
			return openResponse(f.StreamID)
		case *xhttp2.RSTStreamFrame:
			if f.ErrCode == xhttp2.ErrCodeCancel {
				resets.Add(1)
			}
			// late data of the reset stream
			var out bytes.Buffer
			_ = xhttp2.NewFramer(&out, nil).WriteData(f.StreamID, false, []byte("late"))
			return out.Bytes()
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", pr)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("the body broke")
	_ = pw.CloseWithError(boom)
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(resp.Body)
		read <- err
	}()
	select {
	case err := <-read:
		if !errors.Is(err, boom) {
			t.Errorf("the response body's read: %v, want %v", err, boom)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the response body's read waits after the stream was reset")
	}
	_ = resp.Body.Close()
	deadline := time.Now().Add(5 * time.Second)
	for resets.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := resets.Load(); n != 1 {
		t.Errorf("%d RST_STREAM (CANCEL), want 1", n)
	}

	// the late DATA did not end the connection
	time.Sleep(100 * time.Millisecond)
	get, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
	resp, err = tr.RoundTrip(get)
	if err != nil {
		t.Fatalf("a request after the reset: %v", err)
	}
	_ = resp.Body.Close()
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A body that fails before the response: a response that comes after the reset
// (the writer holds, testHookBodyReset) does not reopen the pipe that the reset
// closed (pipe.setBuffer): its body ends with the body's error instead of waiting.
func TestH2BodyErrorBeforeTheResponse(t *testing.T) {
	addr, _, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		if f, ok := f.(*xhttp2.RSTStreamFrame); ok {
			return openResponse(f.StreamID)
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	held, release := holdTestHook(t, true)
	boom := errors.New("the body broke")
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", io.MultiReader(strings.NewReader("x"),
		&failingReader{boom}))
	resp, err := tr.RoundTrip(req) // the response: the writer has not returned
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-held:
	default:
		t.Fatal("the response came before the reset")
	}
	release()
	defer resp.Body.Close()
	if err := readWithin(resp.Body, 5*time.Second); !errors.Is(err, boom) {
		t.Errorf("the response body's read: %v, want %v", err, boom)
	}
}

// The writer resets the stream as its body fails while the server's last DATA, with
// END_STREAM, comes: the read loop drops it, and the response body ends with the
// body's error, not cleanly without the data (the reset closes the pipe as it
// marks the stream: markResetLocked).
func TestH2BodyResetEndsTheBodyBeforeALateEndStream(t *testing.T) {
	acked := make(chan struct{})
	var once sync.Once
	addr, _, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		switch f := f.(type) {
		case *xhttp2.HeadersFrame:
			return append(openResponse(f.StreamID), h2Frame(func(fr *xhttp2.Framer) error {
				return fr.WriteData(f.StreamID, false, []byte("head"))
			})...)
		case *xhttp2.RSTStreamFrame:
			// the rest of the response with END_STREAM, sent before the server saw
			// the reset; the PING's ACK: the read loop took them
			return append(h2Frame(func(fr *xhttp2.Framer) error { return fr.WriteData(f.StreamID, true, []byte("tail")) }),
				h2Frame(func(fr *xhttp2.Framer) error { return fr.WritePing(false, [8]byte{'r', 's', 't'}) })...)
		case *xhttp2.PingFrame:
			if f.IsAck() && f.Data == [8]byte{'r', 's', 't'} {
				once.Do(func() { close(acked) })
			}
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", pr)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b := make([]byte, 4); func() error { _, err := io.ReadFull(resp.Body, b); return err }() != nil ||
		string(b) != "head" {
		t.Fatalf("the response's first DATA: %q", b)
	}
	// the writer holds after the reset until the read loop took the last DATA
	http2.SetTestHooks(func() {
		select {
		case <-acked:
		case <-ctx.Done():
		}
	}, nil)
	defer http2.SetTestHooks(nil, nil)
	boom := errors.New("the body broke")
	_ = pw.CloseWithError(boom)
	select {
	case <-acked:
	case <-ctx.Done():
		t.Fatal("no PING ACK")
	}
	if err := readWithin(resp.Body, 5*time.Second); !errors.Is(err, boom) {
		t.Errorf("the response body's read: %v, want %v", err, boom)
	}
}

// DATA that the read loop holds as the request body fails and the stream is reset
// (testHookBeforeBodyData) finds the pipe closed: the data is dropped, its window
// is the connection's again (one WINDOW_UPDATE on stream 0), and the connection
// goes on; with END_STREAM, the stream ends as any does, and a Connection: close
// request on a connection that is not single-use (NewClientConn) closes it once
// idle.
func TestH2DataAfterTheResetGivesBackItsWindow(t *testing.T) {
	t.Run("data", func(t *testing.T) { testDataAfterTheReset(t, false) })
	t.Run("end stream, connection close", func(t *testing.T) { testDataAfterTheReset(t, true) })
}

func testDataAfterTheReset(t *testing.T, closeReq bool) {
	var conns atomic.Int32
	var reset atomic.Bool
	rst, acked := make(chan struct{}), make(chan struct{})
	var rstOnce, ackOnce sync.Once
	var mu sync.Mutex
	var updates []uint32 // stream 0's, after the reset
	addr, _, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		conns.Store(n)
		switch f := f.(type) {
		case *xhttp2.HeadersFrame:
			if f.StreamEnded() {
				return answer200(n, f.StreamID)
			}
			return openResponse(f.StreamID)
		case *xhttp2.DataFrame:
			if len(f.Data()) > 0 {
				return h2Frame(func(fr *xhttp2.Framer) error {
					return fr.WriteData(f.StreamID, closeReq, []byte("late"))
				})
			}
		case *xhttp2.RSTStreamFrame:
			reset.Store(true)
			rstOnce.Do(func() { close(rst) })
			return h2Frame(func(fr *xhttp2.Framer) error { return fr.WritePing(false, [8]byte{'w', 'u'}) })
		case *xhttp2.WindowUpdateFrame:
			if f.StreamID == 0 && reset.Load() {
				mu.Lock()
				updates = append(updates, f.Increment)
				mu.Unlock()
			}
		case *xhttp2.PingFrame:
			if f.IsAck() && f.Data == [8]byte{'w', 'u'} {
				ackOnce.Do(func() { close(acked) })
			}
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var rt http.RoundTripper = tr
	closed := make(chan struct{})
	if closeReq {
		c, err := tr.DialTLSContext(ctx, "tcp", addr, tr.TLSClientConfig)
		if err != nil {
			t.Fatal(err)
		}
		cc, err := tr.NewClientConn(&closeNotifyConn{Conn: c, closed: closed})
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		rt = cc
	}
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", pr)
	req.Close = closeReq
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	held, release := holdTestHook(t, false)
	go func() { _, _ = pw.Write([]byte("a")) }()
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("no DATA")
	}
	boom := errors.New("the body broke")
	_ = pw.CloseWithError(boom)
	select {
	case <-rst:
	case <-ctx.Done():
		t.Fatal("no RST_STREAM")
	}
	release()
	if closeReq {
		// the connection closes as the stream ended (the PING gets no ACK)
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the Connection: close request's connection stays open after its stream ended")
		}
	} else {
		select {
		case <-acked:
		case <-ctx.Done():
			t.Fatal("no PING ACK: the late DATA ended the connection")
		}
		mu.Lock()
		got := append([]uint32(nil), updates...)
		mu.Unlock()
		if len(got) != 1 || got[0] != 4 {
			t.Errorf("WINDOW_UPDATE on stream 0 after the reset: %v, want [4]", got)
		}
	}
	if err := readWithin(resp.Body, 5*time.Second); !errors.Is(err, boom) {
		t.Errorf("the response body's read: %v, want %v", err, boom)
	}
	_ = resp.Body.Close()
	if closeReq {
		return
	}
	get, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+"/", nil)
	resp, err = tr.RoundTrip(get)
	if err != nil {
		t.Fatalf("a request after the reset: %v", err)
	}
	_ = resp.Body.Close()
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// closeNotifyConn: a connection that closes closed as it closes.
type closeNotifyConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *closeNotifyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A body error that wraps io.EOF: the reset is no clean end of the response (a
// reader sees errors.Is(err, io.EOF) as one: readStream), and the body's error is
// still found.
func TestH2BodyResetIsNoCleanEnd(t *testing.T) {
	addr, _, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		if f, ok := f.(*xhttp2.HeadersFrame); ok {
			return openResponse(f.StreamID)
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", pr)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	boom := &brokenBodyError{}
	_ = pw.CloseWithError(fmt.Errorf("%w: %w", boom, io.EOF))
	err = readWithin(resp.Body, 5*time.Second)
	var broken *brokenBodyError
	if errors.Is(err, io.EOF) || !errors.Is(err, boom) || !errors.As(err, &broken) {
		t.Errorf("the response body's read: %v (io.EOF: %v), want %v", err, errors.Is(err, io.EOF), boom)
	}
}

type brokenBodyError struct{}

func (*brokenBodyError) Error() string { return "the body broke" }

// holdTestHook: http2.SetTestHooks with a hook (testHookBodyReset when bodyReset,
// else testHookBeforeBodyData) that holds its first caller until release; held is
// closed as it does. The hooks are removed at the test's end.
func holdTestHook(t *testing.T, bodyReset bool) (held <-chan struct{}, release func()) {
	h, r := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	hook := func() {
		if first.CompareAndSwap(false, true) {
			close(h)
			select {
			case <-r:
			case <-time.After(10 * time.Second):
			}
		}
	}
	if bodyReset {
		http2.SetTestHooks(hook, nil)
	} else {
		http2.SetTestHooks(nil, hook)
	}
	var once sync.Once
	release = func() { once.Do(func() { close(r) }) }
	t.Cleanup(func() {
		release()
		http2.SetTestHooks(nil, nil)
	})
	return h, release
}

var errReadWaits = errors.New("the read waits")

// readWithin: the error that ends a read of all of r, or errReadWaits when the read
// still waits after d.
func readWithin(r io.Reader, d time.Duration) error {
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(r)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		return errReadWaits
	}
}

// h2Frame: the bytes of the frames that write writes.
func h2Frame(write func(fr *xhttp2.Framer) error) []byte {
	var out bytes.Buffer
	_ = write(xhttp2.NewFramer(&out, nil))
	return out.Bytes()
}

// A request whose trailers cannot be encoded (larger than the server's
// SETTINGS_MAX_HEADER_LIST_SIZE) after its response came: the stream is reset and
// the response body ends with the error instead of waiting.
func TestH2TrailerErrorEndsTheResponse(t *testing.T) {
	settings := h2Frame(func(fr *xhttp2.Framer) error {
		return fr.WriteSettings(xhttp2.Setting{ID: xhttp2.SettingMaxHeaderListSize, Val: 1000})
	})
	addr, _, _ := rawH2FrameServer(t, settings, func(n int32, f xhttp2.Frame) []byte {
		if f, ok := f.(*xhttp2.HeadersFrame); ok && !f.StreamEnded() {
			return openResponse(f.StreamID)
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", pr)
	req.Trailer = http.Header{"X-Big": nil}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	req.Trailer.Set("X-Big", strings.Repeat("b", 2000))
	_ = pw.Close()
	if err := readWithin(resp.Body, 5*time.Second); err == nil || err == errReadWaits ||
		!strings.Contains(err.Error(), "header list") {
		t.Errorf("the response body's read: %v, want the trailers' error", err)
	}
}

type failingReader struct{ err error }

func (r *failingReader) Read([]byte) (int, error) { return 0, r.err }

// The Host of a request is a host: anything else is refused before HEADERS go out.
func TestH2InvalidHostIsRefused(t *testing.T) {
	var headers atomic.Int32
	addr, _, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		if h, ok := f.(*xhttp2.HeadersFrame); ok {
			headers.Add(1)
			return answer200(n, h.StreamID)
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	for _, host := range []string{"a b", "a\x00b", "a\tb", "a/b@c", "a\"b"} {
		req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
		req.Host = host
		if resp, err := tr.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
			t.Errorf("Host %q was sent", host)
		} else if !strings.Contains(err.Error(), "invalid Host header") {
			t.Errorf("Host %q: %v", host, err)
		} else if kind, _ := classifyError(err, nil); kind != "invalid_request" {
			t.Errorf("Host %q: %v is a %s error", host, err, kind)
		}
	}
	req, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
	req.Host = "example.com:443"
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if n := headers.Load(); n != 1 {
		t.Errorf("%d HEADERS, want 1", n)
	}
}
