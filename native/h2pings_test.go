package main

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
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
	src "github.com/bogdanfinn/tls-client/cffi_src"
	tls "github.com/bogdanfinn/utls"
	xhttp2 "golang.org/x/net/http2"
)

// tapConn: a server's TLS connection that keeps what the client sent. In a hole
// (hole set) it goes dead without a reset: what the client sends is kept but not
// delivered, and what the server sends is dropped.
type tapConn struct {
	*stdtls.Conn
	mu   sync.Mutex
	got  bytes.Buffer
	hole atomic.Bool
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
	return c.Conn.Write(p)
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

// pingServer: an HTTP/2 server over TLS whose connections are kept in order;
// /hang answers when the request ends.
func pingServer(t *testing.T) (addr string, conns func() []*tapConn) {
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
	}
}

func pingTransport(p http2.PingPolicy) *http2.Transport {
	return &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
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
	time.Sleep(100 * time.Millisecond)
	if n := len(conns()); n != 1 {
		t.Fatalf("%d connections", n)
	}
	got := conns()[0].frames(t)
	want := []string{"HEADERS:1", "HEADERS:3", "PING:0000000000000001", "HEADERS:5", "HEADERS:7", "PING:0000000000000002"}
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
	time.Sleep(100 * time.Millisecond)
	got := conns()[0].frames(t)
	want := []string{"HEADERS:1", "HEADERS:3", "PING:0000000000000001", "GOAWAY:PROTOCOL_ERROR:Failed ping."}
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
	time.Sleep(800 * time.Millisecond) // PINGs at about 300 and 600 ms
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
	time.Sleep(100 * time.Millisecond)
	got = conns()[0].frames(t)[before:]
	if len(got) < 3 || got[0] != "HEADERS:5" || got[len(got)-1] != "GOAWAY:INTERNAL_ERROR:" ||
		!allWords(got[1:len(got)-1], "PING:0000000000000000") {
		t.Fatalf("frames %v, want HEADERS:5, PINGs of zeros, GOAWAY:INTERNAL_ERROR:", got)
	}
}

// The profiles: Chromium sends Chrome's PINGs, Firefox and Tor Firefox's, other
// clients none; a custom TLS client filled from Chrome sends Chrome's.
func TestProfilePings(t *testing.T) {
	saved := [2]http2.PingPolicy{chromeH2Pings, firefoxH2Pings}
	defer func() { chromeH2Pings, firefoxH2Pings = saved[0], saved[1] }()
	chromeH2Pings = http2.PingPolicy{PrefaceAfter: 200 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond}
	firefoxH2Pings = http2.PingPolicy{IdleAfter: 200 * time.Millisecond, IdleTimeout: 300 * time.Millisecond}
	for _, c := range []struct {
		identifier string
		ja3        bool
		want       string // the PING after the pause, "" for none
	}{
		{"chrome_160", false, "PING:0000000000000001"},
		{"edge_latest", false, "PING:0000000000000001"},
		{"firefox_147", false, "PING:0000000000000000"},
		{"tor_15", false, "PING:0000000000000000"},
		{"safari_ios_18_0", false, ""},
		{"chrome_ios_141", false, ""},
		{"okhttp4_android_13", false, ""},
		{"chrome_160", true, "PING:0000000000000001"},
	} {
		t.Run(fmt.Sprintf("%s-ja3=%v", c.identifier, c.ja3), func(t *testing.T) {
			addr, conns := pingServer(t)
			in := map[string]any{"requestMethod": "GET", "requestUrl": "https://" + addr + "/",
				"tlsClientIdentifier": c.identifier, "sessionId": "pings-" + c.identifier + fmt.Sprint(c.ja3),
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
			time.Sleep(260 * time.Millisecond)
			get()
			time.Sleep(50 * time.Millisecond)
			var pings []string
			for _, w := range conns()[0].frames(t) {
				if len(w) > 5 && w[:5] == "PING:" {
					pings = append(pings, w)
				}
			}
			if c.want == "" && len(pings) != 0 || c.want != "" && (len(pings) == 0 || !allWords(pings, c.want)) {
				t.Fatalf("PINGs %v, want %q", pings, c.want)
			}
		})
	}
}
