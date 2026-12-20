package native

import (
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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
	xhttp2 "golang.org/x/net/http2"
)

// tapConn: a server's TLS connection that keeps what the client sent. In a hole
// (hole set) it goes dead without a reset: what the client sends is kept but not
// delivered, and what the server sends is dropped. Slow (slow set), what the
// server sends goes out 512 bytes every 25 ms.
type tapConn struct {
	*stdtls.Conn
	mu   sync.Mutex
	got  bytes.Buffer
	hole atomic.Bool
	slow atomic.Bool
}

func (c *tapConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		c.mu.Lock()
		c.got.Write(p[:n])
		c.mu.Unlock()
		if err != nil || !c.hole.Load() {
			return n, err
		}
	}
}

func (c *tapConn) Write(p []byte) (int, error) {
	if c.hole.Load() {
		return len(p), nil
	}
	if !c.slow.Load() {
		return c.Conn.Write(p)
	}
	for i := 0; i < len(p); i += 512 {
		if _, err := c.Conn.Write(p[i:min(i+512, len(p))]); err != nil {
			return i, err
		}
		time.Sleep(25 * time.Millisecond)
	}
	return len(p), nil
}

// writeFrame writes a frame of the server's own, whole in one write.
func (c *tapConn) writeFrame(t *testing.T, write func(*xhttp2.Framer) error) {
	var buf bytes.Buffer
	if err := write(xhttp2.NewFramer(&buf, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
}

// frames: the frames the client sent so far, one word each ("HEADERS:3",
// "PING:0000000000000001", "GOAWAY:PROTOCOL_ERROR:Failed ping."); PING ACKs and
// other frames are left out.
func (c *tapConn) frames(t *testing.T) []string {
	c.mu.Lock()
	raw := append([]byte(nil), c.got.Bytes()...)
	c.mu.Unlock()
	if !bytes.HasPrefix(raw, []byte(xhttp2.ClientPreface)) {
		t.Fatalf("no client preface: %q", raw)
	}
	fr := xhttp2.NewFramer(nil, bytes.NewReader(raw[len(xhttp2.ClientPreface):]))
	var out []string
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return out
		}
		switch f := f.(type) {
		case *xhttp2.PingFrame:
			if !f.IsAck() {
				out = append(out, fmt.Sprintf("PING:%x", f.Data))
			}
		case *xhttp2.GoAwayFrame:
			out = append(out, fmt.Sprintf("GOAWAY:%v:%s", f.ErrCode, f.DebugData()))
		case *xhttp2.HeadersFrame:
			out = append(out, fmt.Sprintf("HEADERS:%d", f.StreamID))
		}
	}
}

// dataSizes: the sizes of the client's DATA frames with data so far.
func (c *tapConn) dataSizes(t *testing.T) []int {
	c.mu.Lock()
	raw := append([]byte(nil), c.got.Bytes()...)
	c.mu.Unlock()
	if !bytes.HasPrefix(raw, []byte(xhttp2.ClientPreface)) {
		t.Fatalf("no client preface: %q", raw)
	}
	fr := xhttp2.NewFramer(nil, bytes.NewReader(raw[len(xhttp2.ClientPreface):]))
	fr.SetMaxReadFrameSize(1 << 24)
	var out []int
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return out
		}
		if d, ok := f.(*xhttp2.DataFrame); ok && len(d.Data()) > 0 {
			out = append(out, len(d.Data()))
		}
	}
}

// waitFrames: the frames of c once ok takes them, or after 5 s.
func (c *tapConn) waitFrames(t *testing.T, ok func([]string) bool) []string {
	deadline := time.Now().Add(5 * time.Second)
	for {
		got := c.frames(t)
		if ok(got) || time.Now().After(deadline) {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ending: the frames end with w.
func ending(w string) func([]string) bool {
	return func(got []string) bool { return len(got) > 0 && got[len(got)-1] == w }
}

// pingServer: an HTTP/2 server over TLS whose connections are kept in order;
// /hang answers when the request ends, /echo with the body of the request.
func pingServer(t *testing.T) (addr string, conns func() []*tapConn) {
	addr, conns, _ = deadPingServer(t)
	return addr, conns
}

// deadPingServer: pingServer whose new connections go dead after the TLS
// handshake while deadNew is set.
func deadPingServer(t *testing.T) (addr string, conns func() []*tapConn, deadNew *atomic.Bool) {
	deadNew = new(atomic.Bool)
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var all []*tapConn
	handler := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.URL.Path == "/hang" {
			w.WriteHeader(200)
			w.(stdhttp.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if r.URL.Path == "/echo" {
			_, _ = io.Copy(w, r.Body)
			return
		}
		if r.URL.Path == "/big" {
			_, _ = w.Write(bytes.Repeat([]byte("x"), 20000))
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := &tapConn{Conn: c.(*stdtls.Conn)}
			mu.Lock()
			all = append(all, tc)
			mu.Unlock()
			go func() {
				if tc.Handshake() == nil {
					tc.hole.Store(deadNew.Load())
					(&xhttp2.Server{}).ServeConn(tc, &xhttp2.ServeConnOpts{Handler: handler})
				}
				_ = tc.Close()
			}()
		}
	}()
	return ln.Addr().String(), func() []*tapConn {
		mu.Lock()
		defer mu.Unlock()
		return append([]*tapConn(nil), all...)
	}, deadNew
}

func pingTransport(p http2.PingPolicy) *http2.Transport {
	return &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
		DialTLSContext: func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			// small socket buffers: a write to a server that stopped reading (stallConn)
			// blocks at once, also where the system grows them (Windows, macOS)
			_ = raw.(*net.TCPConn).SetWriteBuffer(64 << 10)
			conn := tls.Client(raw, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		},
		Pings: p,
	}
}

func pingGet(t *testing.T, rt http.RoundTripper, url string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	_, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return err
}

// allWords: every word is w.
func allWords(words []string, w string) bool {
	for _, x := range words {
		if x != w {
			return false
		}
	}
	return true
}

func equalWords(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Chrome: a request after a pause sends a PING right after its HEADERS; its
// payload counts. Within the check of the last PING, or after a read, none.
func TestChromePrefacePing(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{PrefaceAfter: 500 * time.Millisecond, PrefaceTimeout: 500 * time.Millisecond})
	defer tr.CloseIdleConnections()
	url := "https://" + addr + "/"
	for i, pause := range []time.Duration{0, 750 * time.Millisecond, 0, 750 * time.Millisecond} {
		time.Sleep(pause)
		if err := pingGet(t, tr, url); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if n := len(conns()); n != 1 {
		t.Fatalf("%d connections", n)
	}
	want := []string{"HEADERS:1", "HEADERS:3", "PING:0000000000000001", "HEADERS:5", "HEADERS:7", "PING:0000000000000002"}
	got := conns()[0].waitFrames(t, func(got []string) bool { return len(got) >= len(want) })
	if !equalWords(got, want) {
		t.Fatalf("frames %v, want %v", got, want)
	}
}

// Chrome: a connection that went dead is closed when nothing comes within the
// timeout of the PING, with Chrome's GOAWAY; its request fails with
// ErrPingFailed, a connection_closed error, and the next one takes a new connection.
func TestChromePrefacePingLost(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{PrefaceAfter: 500 * time.Millisecond, PrefaceTimeout: 500 * time.Millisecond})
	defer tr.CloseIdleConnections()
	url := "https://" + addr + "/"
	if err := pingGet(t, tr, url); err != nil {
		t.Fatal(err)
	}
	conns()[0].hole.Store(true)
	time.Sleep(750 * time.Millisecond)
	start := time.Now()
	err := pingGet(t, tr, url)
	took := time.Since(start)
	if !errors.Is(err, http2.ErrPingFailed) {
		t.Fatalf("err %v, want ErrPingFailed", err)
	}
	if took < 450*time.Millisecond || took > 3*time.Second {
		t.Errorf("failed after %v, want about 500 ms", took)
	}
	if kind, _ := classifyError(fmt.Errorf("Get %q: %w", url, err), nil); kind != "connection_closed" {
		t.Errorf("kind %q, want connection_closed", kind)
	}
	if err := pingGet(t, tr, url); err != nil {
		t.Fatalf("the next request: %v", err)
	}
	if n := len(conns()); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
	want := []string{"HEADERS:1", "HEADERS:3", "PING:0000000000000001", "GOAWAY:PROTOCOL_ERROR:Failed ping."}
	got := conns()[0].waitFrames(t, ending(want[len(want)-1]))
	if !equalWords(got, want) {
		t.Fatalf("frames %v, want %v", got, want)
	}
}

// Firefox: a PING of zeros after a pause, also with no request; answered, the
// connection stays. Unanswered, it is closed with Firefox's GOAWAY and the
// request on it fails with ErrPingFailed.
func TestFirefoxIdlePing(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{IdleAfter: 300 * time.Millisecond, IdleTimeout: 200 * time.Millisecond})
	defer tr.CloseIdleConnections()
	url := "https://" + addr + "/"
	if err := pingGet(t, tr, url); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1000 * time.Millisecond) // PINGs at about 300 and 600 ms
	if err := pingGet(t, tr, url); err != nil {
		t.Fatal(err)
	}
	got := conns()[0].frames(t)
	if len(got) < 4 || got[0] != "HEADERS:1" || got[len(got)-1] != "HEADERS:3" ||
		!allWords(got[1:len(got)-1], "PING:0000000000000000") {
		t.Fatalf("frames %v, want HEADERS:1, two or more PINGs of zeros, HEADERS:3", got)
	}
	before := len(got)

	// a request that waits for its body on a connection that goes dead
	done := make(chan error, 1)
	go func() { done <- pingGet(t, tr, "https://"+addr+"/hang") }()
	time.Sleep(100 * time.Millisecond)
	conns()[0].hole.Store(true)
	select {
	case err := <-done:
		if !errors.Is(err, http2.ErrPingFailed) {
			t.Fatalf("err %v, want ErrPingFailed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the request did not end")
	}
	got = conns()[0].waitFrames(t, ending("GOAWAY:INTERNAL_ERROR:"))[before:]
	if len(got) < 3 || got[0] != "HEADERS:5" || got[len(got)-1] != "GOAWAY:INTERNAL_ERROR:" ||
		!allWords(got[1:len(got)-1], "PING:0000000000000000") {
		t.Fatalf("frames %v, want HEADERS:5, PINGs of zeros, GOAWAY:INTERNAL_ERROR:", got)
	}
}

// A request that a failed PING ended before its response goes out again at once,
// on a new connection, a POST too (PingPolicy.Resends); a body that cannot be
// read again, once it started to go out, does not.
func TestPingResend(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{PrefaceAfter: 500 * time.Millisecond, PrefaceTimeout: 500 * time.Millisecond, Resends: 2})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	post := func(body io.Reader) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "POST", base+"/echo", body)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	conns()[0].hole.Store(true)
	time.Sleep(750 * time.Millisecond)
	start := time.Now()
	got, err := post(strings.NewReader("hello"))
	took := time.Since(start)
	if err != nil || got != "hello" {
		t.Fatalf("got %q, %v; want hello", got, err)
	}
	if took < 450*time.Millisecond || took > 3*time.Second {
		t.Errorf("answered after %v, want about 500 ms", took)
	}
	if n := len(conns()); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
	if got, want := conns()[1].frames(t), []string{"HEADERS:1"}; !equalWords(got, want) {
		t.Fatalf("frames of the new connection %v, want %v", got, want)
	}

	// GetBody nil: the body went out and is not sent again
	conns()[1].hole.Store(true)
	time.Sleep(750 * time.Millisecond)
	if _, err := post(struct{ io.Reader }{strings.NewReader("hello")}); !errors.Is(err, http2.ErrPingFailed) {
		t.Fatalf("err %v, want ErrPingFailed", err)
	}
	if n := len(conns()); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
}

// Under http2.WithResends (the racer), a request that a failed PING ended comes
// back to the caller (ResendError, ErrPingFailed) with its body ready, and goes
// through on the connection that the caller's resend takes.
func TestPingResendIsHandedBackUnderResends(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{PrefaceAfter: 500 * time.Millisecond, PrefaceTimeout: 500 * time.Millisecond, Resends: 2})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	conns()[0].hole.Store(true)
	time.Sleep(750 * time.Millisecond)
	ctx, cancel := context.WithTimeout(http2.WithResends(context.Background()), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/echo", strings.NewReader("hello"))
	_, err := tr.RoundTrip(req)
	var back *http2.ResendError
	if !errors.As(err, &back) || !errors.Is(err, http2.ErrPingFailed) || back.Req == nil {
		t.Fatalf("%T %v, want a ResendError of ErrPingFailed", err, err)
	}
	if n := len(conns()); n != 1 {
		t.Fatalf("%d connections, want 1: the resend is the caller's", n)
	}
	resp, err := tr.RoundTrip(back.Req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "hello" {
		t.Fatalf("got %q, want hello", b)
	}
}

// The whole call: a POST of a Chromium profile that a failed PING ended goes
// out again with its body.
func TestPingResendCall(t *testing.T) {
	saved := chromeH2Pings
	defer func() { chromeH2Pings = saved }()
	chromeH2Pings = http2.PingPolicy{PrefaceAfter: 300 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond, Resends: 2}
	addr, conns := pingServer(t)
	call := func(method, path, body string) map[string]any {
		payload, _ := json.Marshal(map[string]any{
			"requestMethod": method, "requestUrl": "https://" + addr + path, "requestBody": body,
			"tlsClientIdentifier": "chrome_160", "sessionId": "pings-resend-call",
			"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
			"insecureSkipVerify": true, "isByteResponse": true})
		return runCall(payload)
	}
	defer removePatchedSession("pings-resend-call")
	if out := call("GET", "/", ""); out["status"] != 200 {
		t.Fatalf("%v", out)
	}
	conns()[0].hole.Store(true)
	time.Sleep(450 * time.Millisecond)
	out := call("POST", "/echo", "hello")
	body, _ := base64.StdEncoding.DecodeString(fmt.Sprint(out["body"]))
	if out["status"] != 200 || string(body) != "hello" {
		t.Fatalf("%v %q", out, body)
	}
	if n := len(conns()); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
}

// Resends bounds the resends: on connections that all go dead, the request
// fails with ErrPingFailed after Resends+1 of them.
func TestPingResendLimit(t *testing.T) {
	addr, conns, deadNew := deadPingServer(t)
	deadNew.Store(true)
	tr := pingTransport(http2.PingPolicy{IdleAfter: 200 * time.Millisecond, IdleTimeout: 200 * time.Millisecond, Resends: 2})
	defer tr.CloseIdleConnections()
	if err := pingGet(t, tr, "https://"+addr+"/"); !errors.Is(err, http2.ErrPingFailed) {
		t.Fatalf("err %v, want ErrPingFailed", err)
	}
	all := conns()
	if len(all) != 3 {
		t.Fatalf("%d connections, want 3", len(all))
	}
	for i, c := range all {
		got := c.waitFrames(t, ending("GOAWAY:INTERNAL_ERROR:"))
		if len(got) < 3 || got[0] != "HEADERS:1" || got[len(got)-1] != "GOAWAY:INTERNAL_ERROR:" ||
			!allWords(got[1:len(got)-1], "PING:0000000000000000") {
			t.Fatalf("connection %d: frames %v, want HEADERS:1, PINGs of zeros, GOAWAY:INTERNAL_ERROR:", i, got)
		}
	}
}

// A PING ACK that answers no PING: Chrome closes the connection with its GOAWAY,
// Firefox goes on.
func TestUnexpectedPingAck(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy http2.PingPolicy
		want   []string // the frames of the connection
	}{
		{"chrome", http2.PingPolicy{PrefaceAfter: time.Minute, PrefaceTimeout: time.Minute},
			[]string{"HEADERS:1", "GOAWAY:PROTOCOL_ERROR:Unexpected PING ACK."}},
		{"firefox", http2.PingPolicy{IdleAfter: time.Minute, IdleTimeout: time.Minute},
			[]string{"HEADERS:1", "HEADERS:3"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			addr, conns := pingServer(t)
			tr := pingTransport(c.policy)
			defer tr.CloseIdleConnections()
			url := "https://" + addr + "/"
			if err := pingGet(t, tr, url); err != nil {
				t.Fatal(err)
			}
			conns()[0].writeFrame(t, func(fr *xhttp2.Framer) error { return fr.WritePing(true, [8]byte{1}) })
			if c.name == "chrome" {
				conns()[0].waitFrames(t, ending(c.want[len(c.want)-1]))
			} else {
				time.Sleep(200 * time.Millisecond) // nothing to wait for: Firefox goes on
			}
			if err := pingGet(t, tr, url); err != nil {
				t.Fatal(err)
			}
			if got := conns()[0].waitFrames(t, func(got []string) bool { return len(got) >= len(c.want) }); !equalWords(got, c.want) {
				t.Fatalf("frames %v, want %v", got, c.want)
			}
		})
	}
}

// Any bytes read are a sign of life, as in the browsers: a long frame that comes
// slowly keeps the connection, and a request sent meanwhile is followed by no PING.
func TestPingSlowFrame(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{PrefaceAfter: 300 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	conns()[0].slow.Store(true)
	done := make(chan error, 1)
	go func() { done <- pingGet(t, tr, base+"/big") }() // a DATA frame of 16384 bytes takes about 800 ms
	time.Sleep(400 * time.Millisecond)
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := len(conns()); n != 1 {
		t.Fatalf("%d connections", n)
	}
	if got, want := conns()[0].frames(t), []string{"HEADERS:1", "HEADERS:3", "HEADERS:5"}; !equalWords(got, want) {
		t.Fatalf("frames %v, want %v", got, want)
	}
}

// A connection error sends its GOAWAY, as the browsers do; Go's http2 leaves it
// in the write buffer.
func TestConnectionErrorGoAway(t *testing.T) {
	addr, conns := pingServer(t)
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	url := "https://" + addr + "/"
	if err := pingGet(t, tr, url); err != nil {
		t.Fatal(err)
	}
	conns()[0].writeFrame(t, func(fr *xhttp2.Framer) error {
		return fr.WriteSettings(xhttp2.Setting{ID: xhttp2.SettingInitialWindowSize, Val: 1 << 31})
	})
	conns()[0].waitFrames(t, ending("GOAWAY:FLOW_CONTROL_ERROR:"))
	if err := pingGet(t, tr, url); err != nil {
		t.Fatal(err)
	}
	if n := len(conns()); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
	if got, want := conns()[0].frames(t), []string{"HEADERS:1", "GOAWAY:FLOW_CONTROL_ERROR:"}; !equalWords(got, want) {
		t.Fatalf("frames %v, want %v", got, want)
	}
}

// testJa3PSK: testJa3 with pre_shared_key (41) last
const testJa3PSK = "771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-13-51-45-43-41,29-23-24,0"

// The profiles: Chromium sends Chrome's PINGs, Firefox and Tor Firefox's, other
// clients none; a custom TLS client filled from Chrome sends Chrome's.
func TestProfilePings(t *testing.T) {
	saved := [2]http2.PingPolicy{chromeH2Pings, firefoxH2Pings}
	defer func() { chromeH2Pings, firefoxH2Pings = saved[0], saved[1] }()
	chromeH2Pings = http2.PingPolicy{PrefaceAfter: 200 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond}
	firefoxH2Pings = http2.PingPolicy{IdleAfter: 200 * time.Millisecond, IdleTimeout: 300 * time.Millisecond}
	for _, c := range []struct {
		identifier string
		ja3        string // a custom JA3 filled from the profile, "" for the profile itself
		resumption string // tlsResumption: "on", "off", "" for none
		want       string // the PING after the pause, "" for none
	}{
		{"chrome_160", "", "", "PING:0000000000000001"},
		{"chrome_160", "", "off", "PING:0000000000000001"},
		{"edge_latest", "", "", "PING:0000000000000001"},
		{"firefox_147", "", "", "PING:0000000000000000"},
		{"firefox_147", "", "on", "PING:0000000000000000"},
		{"tor_145", "", "", "PING:0000000000000000"},
		{"safari_ios_18_0", "", "", ""},
		{"chrome_ios_141", "", "", ""},
		{"okhttp4_android_13", "", "", ""},
		{"chrome_160", testJa3, "", "PING:0000000000000001"},
		// tls_resumption= changes the hello of the JA3: the PINGs stay
		{"chrome_160", testJa3, "on", "PING:0000000000000001"},
		{"chrome_160", testJa3PSK, "off", "PING:0000000000000001"},
	} {
		t.Run(fmt.Sprintf("%s-ja3=%v-resumption=%s", c.identifier, c.ja3 != "", c.resumption), func(t *testing.T) {
			addr, conns := pingServer(t)
			in := map[string]any{"requestMethod": "GET", "requestUrl": "https://" + addr + "/",
				"tlsClientIdentifier": c.identifier, "sessionId": fmt.Sprintf("pings-%s-%v-%s", c.identifier, c.ja3 != "", c.resumption),
				"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
				"insecureSkipVerify": true, "followRedirects": false}
			if c.ja3 != "" {
				in["tlsClientIdentifier"] = ""
				in["customTlsClient"] = map[string]any{"ja3String": c.ja3, "chromeDefaultsProfile": c.identifier}
			}
			if c.resumption != "" {
				in["tlsResumption"] = c.resumption == "on"
			}
			raw, _ := json.Marshal(in)
			var req src.RequestInput
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Fatal(err)
			}
			client, id, _, cerr := createPatchedClient(req, raw)
			if cerr != nil {
				t.Fatal(cerr)
			}
			defer removePatchedSession(id)
			get := func() {
				r, _ := http.NewRequest("GET", "https://"+addr+"/", nil)
				resp, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.ProtoMajor != 2 {
					t.Fatalf("HTTP/%d", resp.ProtoMajor)
				}
			}
			get()
			time.Sleep(500 * time.Millisecond) // Chrome's PrefaceAfter and Firefox's IdleAfter: 200 ms
			get()
			pingsOf := func(frames []string) (pings []string) {
				for _, w := range frames {
					if len(w) > 5 && w[:5] == "PING:" {
						pings = append(pings, w)
					}
				}
				return pings
			}
			var pings []string
			if c.want == "" {
				time.Sleep(100 * time.Millisecond)
				pings = pingsOf(conns()[0].frames(t))
			} else {
				pings = pingsOf(conns()[0].waitFrames(t, func(f []string) bool { return len(pingsOf(f)) > 0 }))
			}
			if c.want == "" && len(pings) != 0 || c.want != "" && (len(pings) == 0 || !allWords(pings, c.want)) {
				t.Fatalf("PINGs %v, want %q", pings, c.want)
			}
		})
	}
}

// The DATA frames of a request body are cut as the browser cuts them: Chrome's
// carry 16375 bytes (as Chrome 158 on the wire), those of Chrome 88 and earlier
// 2852 out of each 16 KiB read, Firefox's 16000 at most, whatever frame size the
// server allows (Go's server: 1 MB); other clients fill the frame (16384 bytes
// until the server's SETTINGS come, Go's 512 KB at most), as OkHttp.
func TestProfileDataFrames(t *testing.T) {
	for _, c := range []struct {
		identifier string
		ja3        bool // a custom JA3 filled from the profile
		want       []int // nil: frames filled, of 16384 bytes or more
	}{
		{"chrome_160", false, []int{16375, 16375, 7250}},
		{"edge_latest", false, []int{16375, 16375, 7250}},
		{"chrome_91_android", false, []int{16375, 16375, 7250}},
		{"chrome_83_android", false, []int{2852, 2852, 2852, 2852, 2852, 2124, 2852, 2852, 2852, 2852, 2852, 2124,
			2852, 2852, 1528}},
		{"chrome_160", true, []int{16375, 16375, 7250}},
		{"firefox_147", false, []int{16000, 16000, 8000}},
		{"tor_145", false, []int{16000, 16000, 8000}},
		{"safari_ios_18_0", false, nil},
		{"okhttp4_android_13", false, nil},
	} {
		t.Run(fmt.Sprintf("%s-ja3=%v", c.identifier, c.ja3), func(t *testing.T) {
			addr, conns := pingServer(t)
			in := map[string]any{"requestMethod": "GET", "requestUrl": "https://" + addr + "/",
				"tlsClientIdentifier": c.identifier, "sessionId": fmt.Sprintf("data-%s-%v", c.identifier, c.ja3),
				"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
				"insecureSkipVerify": true, "followRedirects": false}
			if c.ja3 {
				in["tlsClientIdentifier"] = ""
				in["customTlsClient"] = map[string]any{"ja3String": testJa3, "chromeDefaultsProfile": c.identifier}
			}
			raw, _ := json.Marshal(in)
			var req src.RequestInput
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Fatal(err)
			}
			client, id, _, cerr := createPatchedClient(req, raw)
			if cerr != nil {
				t.Fatal(cerr)
			}
			defer removePatchedSession(id)
			r, _ := http.NewRequest("POST", "https://"+addr+"/echo", bytes.NewReader(bytes.Repeat([]byte("x"), 40000)))
			resp, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.ProtoMajor != 2 || len(body) != 40000 {
				t.Fatalf("HTTP/%d, %d bytes", resp.ProtoMajor, len(body))
			}
			got := conns()[0].dataSizes(t)
			if c.want == nil && (len(got) == 0 || got[0] < 16384) || c.want != nil && fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("DATA frames %v, want %v", got, c.want)
			}
		})
	}
}

// stallConn: a server's TLS connection that stops reading once stall is set, so
// that the client's writes fill the socket buffers and block.
type stallConn struct {
	*stdtls.Conn
	stall   atomic.Bool
	gate    chan struct{}
	resumed chan struct{} // closed by resume
	served  chan struct{} // closed once the server is done with the connection
}

func (c *stallConn) Read(p []byte) (int, error) {
	if c.stall.Load() {
		select {
		case <-c.gate:
			return 0, io.EOF
		case <-c.resumed:
		}
	}
	return c.Conn.Read(p)
}

// resume: the connection reads again.
func (c *stallConn) resume() {
	c.stall.Store(false)
	close(c.resumed)
}

// stallServer: an HTTP/2 server over TLS whose connections are kept in order;
// it reads the body of a request and answers "ok", on /stream it sends "part"
// and holds the response open, and on /probe it answers the X-Probe header. Its
// flow control windows let a body fill the socket buffers.
func stallServer(t *testing.T) (addr string, conns func() []*stallConn) {
	return stallServerH(t, stallHandler)
}

// stallHandler is stallServer's handler.
var stallHandler = stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.URL.Path == "/probe" {
		_, _ = io.WriteString(w, r.Header.Get("X-Probe"))
		return
	}
	if r.URL.Path == "/stream" {
		_, _ = io.WriteString(w, "part")
		w.(stdhttp.Flusher).Flush()
		<-r.Context().Done()
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_, _ = io.WriteString(w, "ok")
})

// stallServerH: stallServer with another handler.
func stallServerH(t *testing.T, handler stdhttp.Handler) (addr string, conns func() []*stallConn) {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var all []*stallConn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range all {
			close(c.gate)
			_ = c.Conn.Close()
		}
	})
	srv := &xhttp2.Server{MaxUploadBufferPerConnection: 1 << 30, MaxUploadBufferPerStream: 1 << 30}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			sc := &stallConn{Conn: c.(*stdtls.Conn), gate: make(chan struct{}), resumed: make(chan struct{}),
				served: make(chan struct{})}
			if tc, ok := sc.Conn.NetConn().(*net.TCPConn); ok {
				_ = tc.SetReadBuffer(64 << 10) // as pingTransport's write buffer
			}
			mu.Lock()
			all = append(all, sc)
			mu.Unlock()
			go func() {
				defer close(sc.served)
				if sc.Handshake() == nil {
					srv.ServeConn(sc, &xhttp2.ServeConnOpts{Handler: handler})
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []*stallConn {
		mu.Lock()
		defer mu.Unlock()
		return append([]*stallConn(nil), all...)
	}
}

// A server that stops reading: the body of a request blocks in its write, and a
// second request waits for the write lock holding the connection's lock. The
// PING sent after the first request's HEADERS still fails in time (its check is
// planned when it is queued, as in Chrome), the connection closes without
// waiting for either lock, and both requests, which saw a write error and a
// closed connection, fail with ErrPingFailed and go out again on a new connection.
func TestPingStuckWriter(t *testing.T) {
	addr, conns := stallServer(t)
	tr := pingTransport(http2.PingPolicy{PrefaceAfter: 300 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond, Resends: 2})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	conns()[0].stall.Store(true)
	type result struct {
		name string
		body string
		err  error
		took time.Duration
	}
	out := make(chan result, 2)
	start := time.Now()
	send := func(method string, body []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body) // GetBody: it can go out again
		}
		req, _ := http.NewRequestWithContext(ctx, method, base+"/", r)
		resp, err := tr.RoundTrip(req)
		var got []byte
		if err == nil {
			got, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		out <- result{method, string(got), err, time.Since(start)}
	}
	go send("POST", make([]byte, 16<<20))
	time.Sleep(150 * time.Millisecond)
	go send("GET", nil)
	for i := 0; i < 2; i++ {
		select {
		case r := <-out:
			if r.err != nil || r.body != "ok" {
				t.Errorf("%s: %q, %v", r.name, r.body, r.err)
			}
			if r.took > 5*time.Second {
				t.Errorf("%s answered after %v", r.name, r.took)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("a request did not end: the connection was not closed")
		}
	}
	if n := len(conns()); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// The same stuck writer while a response body is being read: the request whose
// write failed closes the connection again (roundTrip), and the body still ends
// with ErrPingFailed, which the caller may resend, not with the error of that
// close ("force closed via ClientConn.Close").
func TestPingFailureEndsAResponseBodyBeingRead(t *testing.T) {
	for i := 0; i < 3; i++ {
		func() {
			addr, conns := stallServer(t)
			tr := pingTransport(http2.PingPolicy{PrefaceAfter: 300 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond, Resends: 2})
			defer tr.CloseIdleConnections()
			base := "https://" + addr
			if err := pingGet(t, tr, base+"/"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", base+"/stream", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(resp.Body, make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(400 * time.Millisecond)
			conns()[0].stall.Store(true)
			done := make(chan error, 2)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(make([]byte, 16<<20)))
				resp, err := tr.RoundTrip(req)
				if err == nil {
					_, err = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
				}
				done <- err
			}()
			time.Sleep(150 * time.Millisecond)
			go func() { done <- pingGet(t, tr, base+"/") }()
			if _, err := io.ReadAll(resp.Body); !errors.Is(err, http2.ErrPingFailed) {
				t.Errorf("round %d: the response body ended with %v, want ErrPingFailed", i, err)
			}
			for j := 0; j < 2; j++ {
				if err := <-done; err != nil {
					t.Errorf("round %d: %v", i, err)
				}
			}
		}()
	}
}
