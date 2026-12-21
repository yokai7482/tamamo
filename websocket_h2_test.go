package tamamo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// h2PeerConn: what a wsPeer writes goes out as the response body, flushed
type h2PeerConn struct {
	net.Conn // unused
	w        http.ResponseWriter
	rc       *http.ResponseController
}

func (c h2PeerConn) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if err == nil {
		err = c.rc.Flush()
	}
	return n, err
}

// h2WsServer: an HTTP/2 server that allows extended CONNECT (RFC 8441: net/http
// with GODEBUG=http2xconnect=1), answers a WebSocket's CONNECT with 200 and echoes on
// its stream, and a GET with "ok"; heads gets each CONNECT's header fields.
func h2WsServer(t *testing.T) (string, chan http.Header) {
	t.Helper()
	heads := make(chan http.Header, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			_, _ = w.Write([]byte("ok"))
			return
		}
		h := r.Header.Clone()
		h.Set(":protocol", r.Header.Get(":protocol"))
		heads <- h
		if r.ProtoMajor != 2 || r.Header.Get(":protocol") != "websocket" || r.URL.Path != "/chat" {
			http.Error(w, "not a WebSocket", http.StatusBadRequest)
			return
		}
		w.Header().Set("Set-Cookie", "ws=1; Path=/")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.Flush()
		echo(&wsPeer{conn: h2PeerConn{w: w, rc: rc}, br: bufio.NewReader(r.Body)})
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, heads
}

func TestWebSocketOverHTTP2(t *testing.T) {
	// net/http reads GODEBUG once, at start: without http2xconnect=1 the test runs
	// in a copy of the test binary that has it
	if godebug := os.Getenv("GODEBUG"); !strings.Contains(godebug, "http2xconnect=1") {
		if godebug != "" {
			godebug += ","
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestWebSocketOverHTTP2$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "GODEBUG="+godebug+"http2xconnect=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: TestWebSocketOverHTTP2/firefox_162")) {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	for _, profile := range []string{"chrome_160", "firefox_162"} {
		t.Run(profile, func(t *testing.T) {
			base, heads := h2WsServer(t)
			s := wsSession(t, WithProfile(profile), WithVerify(false))
			u := strings.Replace(base, "127.0.0.1", "localhost", 1)
			origin, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			s.SetCookies(origin, []*http.Cookie{{Name: "sid", Value: "abc"}})
			if strings.HasPrefix(profile, "chrome") { // Chrome takes an HTTP/2 connection the session has
				req, _ := http.NewRequest(http.MethodGet, u+"/", nil)
				resp, err := s.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.ProtoMajor != 2 {
					t.Fatalf("GET over HTTP/%d", resp.ProtoMajor)
				}
			}
			ws, err := s.DialWebSocket(context.Background(), strings.Replace(u, "https://", "wss://", 1)+"/chat",
				http.Header{"Authorization": {"t"}})
			if err != nil {
				t.Fatal(err)
			}
			resp := ws.Response()
			if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || resp.Request.Method != http.MethodConnect {
				t.Fatalf("handshake: %d HTTP/%d %s", resp.StatusCode, resp.ProtoMajor, resp.Request.Method)
			}
			h := <-heads
			for name, want := range map[string]string{":protocol": "websocket", "Authorization": "t",
				"Cookie": "sid=abc", "Sec-Websocket-Version": "13", "Upgrade": "", "Connection": "",
				"Sec-Websocket-Key": ""} {
				if got := h.Get(name); got != want {
					t.Errorf("%s: %q, want %q", name, got, want)
				}
			}
			for _, m := range [][]byte{[]byte("hello"), bytes.Repeat([]byte("x"), 300_000)} {
				if err := ws.Write(context.Background(), BinaryMessage, m); err != nil {
					t.Fatal(err)
				}
				typ, data, err := ws.Read(context.Background())
				if err != nil || typ != BinaryMessage || !bytes.Equal(data, m) {
					t.Fatalf("echo: %v %d %v", typ, len(data), err)
				}
			}
			if err := ws.Close(1000, ""); err != nil {
				t.Fatal(err)
			}
			jarred := false
			for _, c := range s.Cookies(origin) {
				jarred = jarred || c.Name == "ws" && c.Value == "1"
			}
			if !jarred {
				t.Fatal("the 200's Set-Cookie is not in the jar")
			}
		})
	}
}
