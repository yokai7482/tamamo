package native

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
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

// A body that fails before the response: the request fails with its error, and a
// response that comes after the reset does not reopen the pipe.
func TestH2BodyErrorBeforeTheResponse(t *testing.T) {
	answer := make(chan uint32, 1)
	addr, send, _ := rawH2FrameServer(t, emptySettings, func(n int32, f xhttp2.Frame) []byte {
		if f, ok := f.(*xhttp2.RSTStreamFrame); ok {
			answer <- f.StreamID
		}
		return nil
	})
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	boom := errors.New("the body broke")
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", io.MultiReader(strings.NewReader("x"),
		&failingReader{boom}))
	done := make(chan error, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		done <- err
	}()
	select {
	case stream := <-answer:
		send(openResponse(stream))
	case <-ctx.Done():
		t.Fatal("no RST_STREAM")
	}
	select {
	case err := <-done:
		if !errors.Is(err, boom) {
			t.Errorf("%v, want %v", err, boom)
		}
	case <-ctx.Done():
		t.Fatal("the request waits after the stream was reset")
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
