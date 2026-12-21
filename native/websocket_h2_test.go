package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	stdtls "crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// wsH2Event: what the test server saw, in order
type wsH2Event struct {
	kind   string // hello, h1, headers, data, end, rst
	alpn   []string
	method string
	pseudo []string
	fields [][2]string
	prio   xhttp2.PriorityParam
	data   string
	code   xhttp2.ErrCode
}

type wsH2Server struct {
	addr string
	opts wsH2Opts
	mu   sync.Mutex
	evs  []wsH2Event
	cond *sync.Cond
}

func (s *wsH2Server) add(e wsH2Event) {
	s.mu.Lock()
	s.evs = append(s.evs, e)
	s.cond.Broadcast()
	s.mu.Unlock()
}

// wait returns the events once one of kind came (or after d)
func (s *wsH2Server) wait(kind string, d time.Duration) []wsH2Event {
	stop := time.AfterFunc(d, func() { s.mu.Lock(); s.cond.Broadcast(); s.mu.Unlock() })
	defer stop.Stop()
	end := time.Now().Add(d)
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		for _, e := range s.evs {
			if e.kind == kind {
				return append([]wsH2Event(nil), s.evs...)
			}
		}
		if time.Now().After(end) {
			return append([]wsH2Event(nil), s.evs...)
		}
		s.cond.Wait()
	}
}

func (s *wsH2Server) count(kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.evs {
		if e.kind == kind {
			n++
		}
	}
	return n
}

// wsH2Opts: what the test server does over HTTP/2
type wsH2Opts struct {
	ext    bool // SETTINGS_ENABLE_CONNECT_PROTOCOL
	refuse bool // a CONNECT gets RST_STREAM (REFUSED_STREAM)
	gzip   bool // a CONNECT's 200 says content-encoding: gzip, content-length: 0
}

// newWsH2Server: a TLS server with ALPN h2 and http/1.1; over HTTP/2 it allows
// extended CONNECT (RFC 8441) when ext says so, answers a CONNECT with 200 and echoes
// its DATA, ends the stream when the client does, answers GET /hang with headers
// and no body, and other requests with "ok"; over HTTP/1.1 it answers a WebSocket
// handshake with 101 and echoes.
func newWsH2Server(t *testing.T, ext bool) *wsH2Server {
	return newWsH2ServerWith(t, wsH2Opts{ext: ext})
}

func newWsH2ServerWith(t *testing.T, opts wsH2Opts) *wsH2Server {
	s := &wsH2Server{opts: opts}
	s.cond = sync.NewCond(&s.mu)
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	cfg := &stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2", "http/1.1"}}
	cfg.GetConfigForClient = func(h *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
		s.add(wsH2Event{kind: "hello", alpn: append([]string(nil), h.SupportedProtos...)})
		return nil, nil
	}
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	var conns sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conns.Done()
				defer func() { _ = c.Close() }()
				tc := c.(*stdtls.Conn)
				if tc.Handshake() != nil {
					return
				}
				if tc.ConnectionState().NegotiatedProtocol == "h2" {
					s.serveH2(tc)
				} else {
					s.serveH1(tc)
				}
			}()
		}
	}()
	return s
}

func (s *wsH2Server) serveH1(c *stdtls.Conn) {
	br := bufio.NewReader(c)
	req, err := stdhttp.ReadRequest(br)
	if err != nil {
		return
	}
	var names [][2]string
	for k := range req.Header {
		names = append(names, [2]string{k, req.Header.Get(k)})
	}
	s.add(wsH2Event{kind: "h1", fields: names})
	sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	_, _ = io.Copy(c, br)
}

func (s *wsH2Server) serveH2(c *stdtls.Conn) {
	ext := s.opts.ext
	br := bufio.NewReader(c)
	preface := make([]byte, len(xhttp2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil {
		return
	}
	fr := xhttp2.NewFramer(c, br)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	settings := []xhttp2.Setting{{ID: xhttp2.SettingMaxConcurrentStreams, Val: 100}}
	if ext {
		settings = append(settings, xhttp2.Setting{ID: xhttp2.SettingEnableConnectProtocol, Val: 1})
	}
	_ = fr.WriteSettings(settings...)
	headers := func(id uint32, end bool, kv ...string) {
		hbuf.Reset()
		for i := 0; i < len(kv); i += 2 {
			_ = enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
		}
		_ = fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: id, BlockFragment: hbuf.Bytes(),
			EndHeaders: true, EndStream: end})
	}
	ws := map[uint32]bool{}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *xhttp2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *xhttp2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *xhttp2.MetaHeadersFrame:
			e := wsH2Event{kind: "headers", method: f.PseudoValue("method"), prio: f.Priority}
			for _, hf := range f.Fields {
				if hf.IsPseudo() {
					e.pseudo = append(e.pseudo, hf.Name)
				} else {
					e.fields = append(e.fields, [2]string{hf.Name, hf.Value})
				}
			}
			s.add(e)
			switch {
			case e.method == "CONNECT" && s.opts.refuse:
				_ = fr.WriteRSTStream(f.StreamID, xhttp2.ErrCodeRefusedStream)
			case e.method == "CONNECT" && s.opts.gzip:
				ws[f.StreamID] = true
				headers(f.StreamID, false, ":status", "200", "content-encoding", "gzip", "content-length", "0")
			case e.method == "CONNECT":
				ws[f.StreamID] = true
				headers(f.StreamID, false, ":status", "200", "sec-websocket-extensions", "permessage-deflate")
			case f.PseudoValue("path") == "/hang":
				headers(f.StreamID, false, ":status", "200")
			default:
				headers(f.StreamID, false, ":status", "200")
				_ = fr.WriteData(f.StreamID, true, []byte("ok"))
			}
		case *xhttp2.DataFrame:
			if n := len(f.Data()); n > 0 {
				s.add(wsH2Event{kind: "data", data: string(f.Data())})
				_ = fr.WriteWindowUpdate(0, uint32(n))
				_ = fr.WriteWindowUpdate(f.StreamID, uint32(n))
				if ws[f.StreamID] {
					if string(f.Data()) == "bye" { // the server ends the stream first
						_ = fr.WriteData(f.StreamID, true, nil)
						delete(ws, f.StreamID)
					} else {
						_ = fr.WriteData(f.StreamID, false, append([]byte(nil), f.Data()...))
					}
				}
			}
			if f.StreamEnded() {
				s.add(wsH2Event{kind: "end"})
				if ws[f.StreamID] {
					_ = fr.WriteData(f.StreamID, true, nil)
					delete(ws, f.StreamID)
				}
			}
		case *xhttp2.RSTStreamFrame:
			s.add(wsH2Event{kind: "rst", code: f.ErrCode})
			delete(ws, f.StreamID)
		case *xhttp2.GoAwayFrame:
			return
		}
	}
}

// wsH2Head: a handshake's HTTP/1.1 head as Python builds it for Chrome ("" for Host
// and Cookie: filled natively)
var wsH2Head = [][2]string{{"Host", ""}, {"Connection", "Upgrade"}, {"Pragma", "no-cache"},
	{"Cache-Control", "no-cache"}, {"User-Agent", "UA"}, {"Upgrade", "websocket"}, {"Origin", "https://o.test"},
	{"Sec-WebSocket-Version", "13"}, {"Accept-Encoding", "gzip, deflate, br, zstd"},
	{"Accept-Language", "en-US,en;q=0.9"}, {"Cookie", ""}, {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="},
	{"Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits"}, {"X-Extra", "1"}}

func wsH2Input(t *testing.T, addr, profile, session, mode string) []byte {
	t.Helper()
	alpn := "h1"
	if strings.HasPrefix(profile, "firefox_") {
		alpn = "firefox"
	}
	raw, err := json.Marshal(map[string]any{
		"tlsClientIdentifier": profile, "sessionId": session, "requestId": "ws-" + session,
		"requestUrl": "wss://" + addr + "/chat?x=1", "requestMethod": "GET",
		"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
		"insecureSkipVerify": true, "followRedirects": false, "wsHeaders": wsH2Head, "wsAlpn": alpn, "wsH2": mode,
		"requestCookies": []map[string]string{{"name": "a", "value": "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// wsH2Warm: a GET over the session, which leaves an HTTP/2 connection in its pool
func wsH2Warm(t *testing.T, addr, profile, session string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"tlsClientIdentifier": profile, "sessionId": session,
		"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
		"insecureSkipVerify": true, "followRedirects": false})
	var in src.RequestInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	client, _, _, cerr := createPatchedClient(in, raw)
	if cerr != nil {
		t.Fatal(cerr)
	}
	req, _ := http.NewRequest("GET", "https://"+addr+"/warm", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("warm-up over HTTP/%d", resp.ProtoMajor)
	}
}

// wsH2Open runs the handshake and checks it came out as want ("HTTP/2.0" or
// "HTTP/1.1"); returns the WebSocket's id
func wsH2Open(t *testing.T, input []byte, want string) string {
	t.Helper()
	res := runWsConnect(input)
	id, _ := res["wsId"].(string)
	if id == "" {
		t.Fatalf("no WebSocket: %v", res)
	}
	if res["usedProtocol"] != want {
		t.Fatalf("usedProtocol %v, want %s", res["usedProtocol"], want)
	}
	return id
}

func wsH2Echo(t *testing.T, id, msg string) {
	t.Helper()
	if r := WsWrite(id, []byte(msg), 2000); r["n"] != len(msg) {
		t.Fatalf("write: %v", r)
	}
	buf := make([]byte, 64)
	got := ""
	for len(got) < len(msg) {
		r := WsRead(id, buf, 2000)
		n, _ := r["n"].(int)
		if n == 0 {
			t.Fatalf("read after %q: %v", got, r)
		}
		got += string(buf[:n])
	}
	if got != msg {
		t.Fatalf("echo %q, want %q", got, msg)
	}
}

func headersEvent(t *testing.T, evs []wsH2Event, method string) wsH2Event {
	t.Helper()
	for _, e := range evs {
		if e.kind == "headers" && e.method == method {
			return e
		}
	}
	t.Fatalf("no %s request: %+v", method, evs)
	return wsH2Event{}
}

func helloCount(evs []wsH2Event) (h2, h1Only int) {
	for _, e := range evs {
		if e.kind != "hello" {
			continue
		}
		if reflect.DeepEqual(e.alpn, []string{"http/1.1"}) {
			h1Only++
		} else {
			h2++
		}
	}
	return
}

func TestWebSocketH2ChromeOnPooledConnection(t *testing.T) {
	s := newWsH2Server(t, true)
	const session = "ws-h2-chrome"
	defer CloseSession(session)
	wsH2Warm(t, s.addr, "chrome_160", session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/2.0")
	evs := s.wait("headers", time.Second)
	if h2, h1 := helloCount(evs); h2 != 1 || h1 != 0 {
		t.Fatalf("connections: %d with h2, %d with http/1.1 only; want the pooled one", h2, h1)
	}
	e := headersEvent(t, evs, "CONNECT")
	if want := []string{":method", ":authority", ":scheme", ":path", ":protocol"}; !reflect.DeepEqual(e.pseudo, want) {
		t.Fatalf("pseudo-headers %v, want %v", e.pseudo, want)
	}
	want := [][2]string{{"pragma", "no-cache"}, {"cache-control", "no-cache"}, {"user-agent", "UA"},
		{"origin", "https://o.test"}, {"sec-websocket-version", "13"}, {"accept-encoding", "gzip, deflate, br, zstd"},
		{"accept-language", "en-US,en;q=0.9"}, {"sec-websocket-extensions", "permessage-deflate; client_max_window_bits"},
		{"x-extra", "1"}, {"cookie", "a=1"}}
	if !reflect.DeepEqual(e.fields, want) {
		t.Fatalf("fields\n%v\nwant\n%v", e.fields, want)
	}
	if want := (xhttp2.PriorityParam{Weight: 146, Exclusive: true}); e.prio != want {
		t.Fatalf("priority %+v, want %+v", e.prio, want)
	}
	wsH2Echo(t, id, "hello")
	wsH2Echo(t, id, strings.Repeat("x", 300000))
	WsClose(id)
	s.wait("end", 2*time.Second)
	time.Sleep(200 * time.Millisecond)
	if s.count("end") != 1 || s.count("rst") != 0 {
		t.Fatalf("Chrome's close: %d END_STREAM, %d RST_STREAM; want END_STREAM only", s.count("end"), s.count("rst"))
	}
}

func TestWebSocketH2ChromeWithoutPooledConnectionUsesHTTP11(t *testing.T) {
	s := newWsH2Server(t, true)
	const session = "ws-h2-chrome-fresh"
	defer CloseSession(session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/1.1")
	defer WsClose(id)
	evs := s.wait("h1", time.Second)
	if h2, h1 := helloCount(evs); h2 != 0 || h1 != 1 {
		t.Fatalf("connections: %d with h2, %d with http/1.1 only; want one with http/1.1 only", h2, h1)
	}
	wsH2Echo(t, id, "hello")
}

func TestWebSocketH2ChromeWithoutExtendedConnectUsesHTTP11(t *testing.T) {
	s := newWsH2Server(t, false)
	const session = "ws-h2-chrome-noext"
	defer CloseSession(session)
	wsH2Warm(t, s.addr, "chrome_160", session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/1.1")
	defer WsClose(id)
	if h2, h1 := helloCount(s.wait("h1", time.Second)); h2 != 1 || h1 != 1 {
		t.Fatalf("connections: %d with h2, %d with http/1.1 only", h2, h1)
	}
}

func TestWebSocketH2ChromeCancelResetsTheStream(t *testing.T) {
	s := newWsH2Server(t, true)
	const session = "ws-h2-chrome-cancel"
	defer CloseSession(session)
	wsH2Warm(t, s.addr, "chrome_160", session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/2.0")
	defer WsClose(id)
	if !Cancel("ws-" + session) {
		t.Fatal("nothing to cancel")
	}
	s.wait("rst", 2*time.Second)
	time.Sleep(200 * time.Millisecond)
	if s.count("rst") != 1 || s.count("end") != 0 {
		t.Fatalf("a cancel: %d RST_STREAM, %d END_STREAM; want one RST_STREAM", s.count("rst"), s.count("end"))
	}
	if r := WsRead(id, make([]byte, 8), 500); r["closed"] != true {
		t.Fatalf("read after the cancel: %v", r)
	}
}

func TestWebSocketH2ServerEndsTheStream(t *testing.T) {
	s := newWsH2Server(t, true)
	const session = "ws-h2-server-end"
	defer CloseSession(session)
	wsH2Warm(t, s.addr, "chrome_160", session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/2.0")
	if r := WsWrite(id, []byte("bye"), 2000); r["n"] != 3 {
		t.Fatalf("write: %v", r)
	}
	if r := WsRead(id, make([]byte, 8), 2000); r["eof"] != true {
		t.Fatalf("read after the server's END_STREAM: %v", r)
	}
	// the stream is half-closed (remote): the closing frame's reply still goes out
	if r := WsWrite(id, []byte("reply"), 2000); r["n"] != 5 {
		t.Fatalf("write after the server's END_STREAM: %v", r)
	}
	WsClose(id)
	evs := s.wait("end", 2*time.Second)
	time.Sleep(200 * time.Millisecond)
	if s.count("end") != 1 || s.count("rst") != 0 {
		t.Fatalf("close after the server's end: %d END_STREAM, %d RST_STREAM", s.count("end"), s.count("rst"))
	}
	var data []string
	for _, e := range evs {
		if e.kind == "data" {
			data = append(data, e.data)
		}
	}
	if !reflect.DeepEqual(data, []string{"bye", "reply"}) {
		t.Fatalf("DATA the server got: %q", data)
	}
}

func TestWebSocketH2ChromeRefusedStreamUsesHTTP11(t *testing.T) {
	s := newWsH2ServerWith(t, wsH2Opts{ext: true, refuse: true})
	const session = "ws-h2-chrome-refused"
	defer CloseSession(session)
	wsH2Warm(t, s.addr, "chrome_160", session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/1.1")
	defer WsClose(id)
	wsH2Echo(t, id, "hello")
	if s.count("h1") != 1 {
		t.Fatalf("%d HTTP/1.1 handshakes after REFUSED_STREAM, want 1", s.count("h1"))
	}
}

func TestWebSocketH2TunnelIsNotDecoded(t *testing.T) {
	s := newWsH2ServerWith(t, wsH2Opts{ext: true, gzip: true})
	const session = "ws-h2-tunnel-raw"
	defer CloseSession(session)
	wsH2Warm(t, s.addr, "chrome_160", session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "chrome_160", session, "chrome"), "HTTP/2.0")
	defer WsClose(id)
	// neither gunzipped nor cut at the content-length of the 200
	wsH2Echo(t, id, "\x81\x05hello")
}

// a cancelled HTTP/2 request gets one RST_STREAM (CANCEL), as in Chrome and
// x/net (upstream fhttp sent none)
func TestHTTP2CancelSendsOneReset(t *testing.T) {
	s := newWsH2Server(t, true)
	raw, _ := json.Marshal(map[string]any{"tlsClientIdentifier": "chrome_160", "sessionId": "h2-cancel",
		"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
		"insecureSkipVerify": true, "followRedirects": false})
	var in src.RequestInput
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	client, _, _, cerr := createPatchedClient(in, raw)
	if cerr != nil {
		t.Fatal(cerr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+s.addr+"/hang", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	evs := s.wait("rst", 2*time.Second)
	time.Sleep(200 * time.Millisecond)
	if s.count("rst") != 1 {
		t.Fatalf("%d RST_STREAM after a cancel, want 1", s.count("rst"))
	}
	for _, e := range evs {
		if e.kind == "rst" && e.code != xhttp2.ErrCodeCancel {
			t.Fatalf("RST_STREAM %v, want CANCEL", e.code)
		}
	}
}

func TestWebSocketH2FirefoxServerEndsTheStream(t *testing.T) {
	s := newWsH2Server(t, true)
	const session = "ws-h2-firefox-server-end"
	defer CloseSession(session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "firefox_162", session, "firefox"), "HTTP/2.0")
	if r := WsWrite(id, []byte("bye"), 2000); r["n"] != 3 {
		t.Fatalf("write: %v", r)
	}
	if r := WsRead(id, make([]byte, 8), 2000); r["eof"] != true {
		t.Fatalf("read after the server's END_STREAM: %v", r)
	}
	WsClose(id)
	s.wait("rst", 2*time.Second)
	time.Sleep(200 * time.Millisecond)
	if s.count("rst") != 1 || s.count("end") != 0 {
		t.Fatalf("close after the server's end: %d RST_STREAM, %d END_STREAM; want one RST_STREAM",
			s.count("rst"), s.count("end"))
	}
}

func TestWebSocketH2FirefoxOnItsFirstConnection(t *testing.T) {
	s := newWsH2Server(t, true)
	const session = "ws-h2-firefox"
	defer CloseSession(session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "firefox_162", session, "firefox"), "HTTP/2.0")
	evs := s.wait("headers", time.Second)
	if h2, h1 := helloCount(evs); h2 != 1 || h1 != 0 {
		t.Fatalf("connections: %d with h2, %d with http/1.1 only; want one", h2, h1)
	}
	e := headersEvent(t, evs, "CONNECT")
	if want := []string{":method", ":path", ":authority", ":scheme", ":protocol"}; !reflect.DeepEqual(e.pseudo, want) {
		t.Fatalf("pseudo-headers %v, want %v", e.pseudo, want)
	}
	if want := (xhttp2.PriorityParam{Weight: 21}); e.prio != want {
		t.Fatalf("priority %+v, want %+v", e.prio, want)
	}
	wsH2Echo(t, id, "hello")
	WsClose(id)
	s.wait("rst", 2*time.Second)
	time.Sleep(200 * time.Millisecond)
	if s.count("rst") != 1 || s.count("end") != 0 {
		t.Fatalf("Firefox's close: %d RST_STREAM, %d END_STREAM; want one RST_STREAM", s.count("rst"), s.count("end"))
	}
	s.mu.Lock()
	for _, e := range s.evs {
		if e.kind == "rst" && e.code != xhttp2.ErrCodeCancel {
			t.Errorf("RST_STREAM %v, want CANCEL", e.code)
		}
	}
	s.mu.Unlock()
}

func TestWebSocketH2FirefoxWithoutExtendedConnectUsesHTTP11(t *testing.T) {
	s := newWsH2Server(t, false)
	const session = "ws-h2-firefox-noext"
	defer CloseSession(session)
	id := wsH2Open(t, wsH2Input(t, s.addr, "firefox_162", session, "firefox"), "HTTP/1.1")
	defer WsClose(id)
	if h2, h1 := helloCount(s.wait("h1", time.Second)); h2 != 1 || h1 != 1 {
		t.Fatalf("connections: %d with h2, %d with http/1.1 only; want h2 then http/1.1", h2, h1)
	}
	wsH2Echo(t, id, "hello")
	// the HTTP/2 connection stays in the session's pool: a second WebSocket goes to
	// HTTP/1.1 at once
	id2 := wsH2Open(t, wsH2Input(t, s.addr, "firefox_162", session, "firefox"), "HTTP/1.1")
	defer WsClose(id2)
	if h2, h1 := helloCount(s.wait("none", 300*time.Millisecond)); h2 != 1 || h1 != 2 {
		t.Fatalf("connections: %d with h2, %d with http/1.1 only", h2, h1)
	}
}

func TestWebSocketH2Headers(t *testing.T) {
	got := wsH2Headers([][2]string{{"Host", ""}, {"Cookie", ""}, {"Connection", "Upgrade"}, {"User-Agent", "U"},
		{"Upgrade", "websocket"}, {"Sec-WebSocket-Key", "k"}, {"X-A", "1"}})
	want := [][2]string{{"user-agent", "U"}, {"x-a", "1"}, {"cookie", ""}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

func TestWsCheckedHeaders(t *testing.T) {
	got, err := wsCheckedHeaders([][2]string{{"Host", ""}, {"Origin", "https://a.example"},
		{"Proxy-Authorization", "Basic eDp5"}, {"proxy-authorization", "x"}, {"Cookie", ""},
		{"Host", "a.example:8443"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[1][0] != "Origin" || got[3][1] != "a.example:8443" {
		t.Errorf("%q", got)
	}
	// a Host as asciiRequest takes it: in the asciiName form, and a host and a port
	// that a request can go to (hostError)
	for value, want := range map[string]string{"b\u00fccher.example": "xn--bcher-kva.example",
		"B\u00dcCHER.example:8443": "xn--bcher-kva.example:8443", "[::1]:8080": "[::1]:8080"} {
		got, err := wsCheckedHeaders([][2]string{{"X", "1"}, {"Host", value}, {"Y", "2"}})
		if err != nil || len(got) != 3 || got[1] != [2]string{"Host", want} || got[2][0] != "Y" {
			t.Errorf("Host %q: %q, %v", value, got, err)
		}
	}
	for _, h := range [][2]string{
		{"Host", "a.example\r\nX: y"}, {"X", "a\nb"}, {"Bad Name", "x"}, {"", "x"}, {"X", "a\x00b"},
		{"Host", "a b"}, {"Host", "a/b"}, {"Host", "a\x7fb"},
		{"Host", "[::1]x"}, {"Host", "[foo]"}, {"Host", "[127.0.0.1]"}, {"Host", "example.com:99999"},
		{"Host", ":80"}, {"Host", "a<b.example"}, {"host", "a..b\u00fc"},
	} {
		if _, err := wsCheckedHeaders([][2]string{h}); err == nil {
			t.Errorf("%q was taken", h)
		} else if strings.Contains(err.Error(), h[1]) && h[1] != "" && h[1] != "x" {
			t.Errorf("%q: the error carries the value: %v", h, err)
		}
	}
}
