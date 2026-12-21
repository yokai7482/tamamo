package tamamo

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// wsPeer is the server side of a loopback WebSocket.
type wsPeer struct {
	conn net.Conn
	br   *bufio.Reader
	head []string // the request head: the request line, then "Name: value" lines
}

func (p *wsPeer) readFrame() (fin, rsv1 bool, opcode int, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(p.br, h[:]); err != nil {
		return
	}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		_, err = io.ReadFull(p.br, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		_, err = io.ReadFull(p.br, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	if err != nil {
		return
	}
	if h[1]&0x80 == 0 {
		err = errors.New("an unmasked client frame")
		return
	}
	var key [4]byte
	if _, err = io.ReadFull(p.br, key[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(p.br, payload); err != nil {
		return
	}
	wsMask(payload, key)
	return h[0]&0x80 != 0, h[0]&0x40 != 0, int(h[0] & 0x0F), payload, nil
}

func (p *wsPeer) writeFrame(fin, rsv1 bool, opcode int, payload []byte) error {
	b0 := byte(opcode)
	if fin {
		b0 |= 0x80
	}
	if rsv1 {
		b0 |= 0x40
	}
	frame := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, byte(n))
	case n < 1<<16:
		frame = append(frame, 126, byte(n>>8), byte(n))
	default:
		frame = append(frame, 127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(n))
	}
	_, err := p.conn.Write(append(frame, payload...))
	return err
}

func (p *wsPeer) header(name string) string {
	for _, line := range p.head[1:] {
		if k, v, ok := strings.Cut(line, ": "); ok && strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// wsServer serves one WebSocket per connection: answer writes the handshake's
// response (nil: a 101 with the accept key), then serve runs.
func wsServer(t *testing.T, answer func(p *wsPeer) string, serve func(p *wsPeer)) (string, chan *wsPeer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	peers := make(chan *wsPeer, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				p := &wsPeer{conn: conn, br: bufio.NewReader(conn)}
				for {
					line, err := p.br.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if line == "" {
						break
					}
					p.head = append(p.head, line)
				}
				peers <- p
				response := ""
				if answer != nil {
					response = answer(p)
				}
				if response == "" {
					sum := sha1.Sum([]byte(p.header("Sec-WebSocket-Key") + wsGUID))
					response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
						"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"
				}
				_, _ = io.WriteString(conn, response)
				if strings.HasPrefix(response, "HTTP/1.1 101") && serve != nil {
					serve(p)
				}
			}()
		}
	}()
	return "ws://" + ln.Addr().String(), peers
}

func accept101(p *wsPeer, extra string) string {
	sum := sha1.Sum([]byte(p.header("Sec-WebSocket-Key") + wsGUID))
	return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n" + extra + "\r\n"
}

// echo answers pings, echoes messages (fragmented ones whole) and close frames.
func echo(p *wsPeer) {
	var parts []byte
	opcode := 0
	for {
		fin, rsv1, op, payload, err := p.readFrame()
		if err != nil {
			return
		}
		switch op {
		case opPing:
			_ = p.writeFrame(true, false, opPong, payload)
		case opClose:
			_ = p.writeFrame(true, false, opClose, payload)
			return
		case opPong:
		default:
			if op != opContinuation {
				opcode = op
			}
			parts = append(parts, payload...)
			if fin {
				_ = p.writeFrame(true, rsv1, opcode, parts)
				parts = nil
			}
		}
	}
}

func wsSession(t *testing.T, opts ...Option) *Session {
	t.Helper()
	s, err := NewSession(append([]Option{WithProfile("chrome_160"), WithTrustEnv(false)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func wsError(t *testing.T, err error, kind string) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Kind != kind {
		t.Fatalf("want an *Error of kind %s, got %v", kind, err)
	}
	return e
}

func TestWebSocketHandshake(t *testing.T) {
	base, peers := wsServer(t, nil, echo)
	s := wsSession(t)
	u, _ := url.Parse(base)
	if err := s.SetCookie(Cookie{Name: "sid", Value: "1", Domain: u.Hostname()}); err != nil {
		t.Fatal(err)
	}
	ws, err := s.DialWebSocket(context.Background(), base+"/chat?room=1",
		http.Header{"Authorization": {"Bearer x"}, "Proxy-Authorization": {"Basic c2VjcmV0"},
			"PROXY-AUTHORIZATION": {"Basic eA=="}}) // a key as given, not canonical
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(1000, "")
	p := <-peers
	h, _, _ := DefaultHeaders("chrome_160", "")
	want := []string{"GET /chat?room=1 HTTP/1.1", "Host: " + u.Host, "Connection: Upgrade", "Pragma: no-cache",
		"Cache-Control: no-cache", "User-Agent: " + h.Get("User-Agent"), "Upgrade: websocket",
		"Origin: http://" + u.Host, "Sec-WebSocket-Version: 13", "Accept-Encoding: " + h.Get("Accept-Encoding"),
		"Accept-Language: " + h.Get("Accept-Language"), "Cookie: sid=1",
		"Sec-WebSocket-Key: " + p.header("Sec-WebSocket-Key"),
		"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits", "Authorization: Bearer x"}
	if strings.Join(p.head, "\n") != strings.Join(want, "\n") {
		t.Fatalf("head:\n%s\nwant:\n%s", strings.Join(p.head, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(h.Get("User-Agent"), "Chrome/160") {
		t.Fatalf("UA %q", h.Get("User-Agent"))
	}
	if ws.Response().StatusCode != 101 || Info(ws.Response()) == nil || ws.Response().Request.Header.Get("Origin") == "" {
		t.Fatalf("%+v", ws.Response())
	}
	// the record is the head that went out, so without the proxy's credential
	if got := ws.Response().Request.Header.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("the request record has Proxy-Authorization %q, which did not go out", got)
	}

	// a Firefox handshake, with a subprotocol and no compression or origin
	ff := wsSession(t, WithProfile("firefox_147"))
	ws2, err := ff.DialWebSocket(context.Background(), strings.Replace(base, "ws:", "http:", 1),
		http.Header{"User-Agent": {"mine"}, "Accept-Language": nil},
		WebSocketSubprotocols("chat", "v2"), WebSocketCompression(false), WebSocketOrigin(""))
	if err != nil {
		t.Fatal(err)
	}
	defer ws2.Close(1000, "")
	p = <-peers
	var names []string
	for _, line := range p.head[1:] {
		names = append(names, strings.SplitN(line, ":", 2)[0])
	}
	if got := strings.Join(names, ","); got != "Host,User-Agent,Accept,Accept-Encoding,Sec-WebSocket-Version,"+
		"Sec-WebSocket-Protocol,Sec-WebSocket-Key,Connection,Sec-Fetch-Dest,Sec-Fetch-Mode,Sec-Fetch-Site,Pragma,"+
		"Cache-Control,Upgrade" || p.header("User-Agent") != "mine" || p.header("Sec-Fetch-Site") != "none" ||
		p.header("Sec-WebSocket-Protocol") != "chat, v2" {
		t.Fatalf("%s", strings.Join(p.head, "\n"))
	}
}

func TestWebSocketHandshakeRefused(t *testing.T) {
	for _, tc := range []struct{ response, message string }{
		{"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope", "the server answered the WebSocket handshake with 403"},
		{"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n",
			"Sec-WebSocket-Accept does not match the key"},
		{"accept:Sec-WebSocket-Protocol: other\r\n", "the server selected the subprotocol 'other', which was not offered"},
		{"accept:Sec-WebSocket-Extensions: x-webkit\r\n", "the server selected extensions that were not offered: 'x-webkit'"},
		{"accept:Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits=7\r\n",
			"invalid client_max_window_bits in 'permessage-deflate; client_max_window_bits=7'"},
	} {
		base, _ := wsServer(t, func(p *wsPeer) string {
			if extra, ok := strings.CutPrefix(tc.response, "accept:"); ok {
				return accept101(p, extra)
			}
			return tc.response
		}, echo)
		_, err := wsSession(t).DialWebSocket(context.Background(), base+"/", nil)
		e := wsError(t, err, "websocket_handshake")
		if !strings.Contains(e.Message, tc.message) || e.Response == nil {
			t.Fatalf("%v", err)
		}
		if strings.HasPrefix(tc.response, "HTTP/1.1 403") {
			body, _ := io.ReadAll(e.Response.Body)
			if e.Response.StatusCode != 403 || string(body) != "nope" {
				t.Fatalf("%d %q", e.Response.StatusCode, body)
			}
		}
	}
	_, err := wsSession(t).DialWebSocket(context.Background(), "ftp://example.com/", nil)
	wsError(t, err, "invalid_request")
}

func TestWebSocketMessages(t *testing.T) {
	pinged := make(chan []byte, 1)
	base, _ := wsServer(t, nil, func(p *wsPeer) {
		// a fragmented text message with a ping between its frames
		_ = p.writeFrame(false, false, opText, []byte("hel"))
		_ = p.writeFrame(true, false, opPing, []byte("srv"))
		_ = p.writeFrame(true, false, opContinuation, []byte("lo"))
		if _, _, op, payload, err := p.readFrame(); err == nil && op == opPong {
			pinged <- payload
		}
		echo(p)
	})
	ws, err := wsSession(t).DialWebSocket(context.Background(), base+"/", nil, WebSocketCompression(false))
	if err != nil {
		t.Fatal(err)
	}
	typ, data, err := ws.Read(context.Background())
	if err != nil || typ != TextMessage || string(data) != "hello" {
		t.Fatalf("%v %q %v", typ, data, err)
	}
	if got := <-pinged; string(got) != "srv" {
		t.Fatalf("pong %q", got)
	}
	big := bytes.Repeat([]byte("0123456789"), 120_000) // 1.2 MB: two native writes
	for _, m := range []struct {
		typ  MessageType
		data []byte
	}{{TextMessage, []byte("héllo")}, {BinaryMessage, []byte{0, 1, 2}}, {BinaryMessage, big}, {TextMessage, nil}} {
		if err := ws.Write(context.Background(), m.typ, m.data); err != nil {
			t.Fatal(err)
		}
		typ, data, err := ws.Read(context.Background())
		if err != nil || typ != m.typ || !bytes.Equal(data, m.data) {
			t.Fatalf("%v %d %v", typ, len(data), err)
		}
	}
	if err := ws.Ping(context.Background(), []byte("p")); err != nil {
		t.Fatal(err)
	}
	// the pong is not a message: the read times out, and the WebSocket stays open
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	_, _, err = ws.Read(ctx)
	cancel()
	if e := wsError(t, err, "read_timeout"); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := ws.Write(context.Background(), TextMessage, []byte("again")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := ws.Read(context.Background()); err != nil || string(data) != "again" {
		t.Fatalf("%q %v", data, err)
	}
	if err := ws.Close(4000, "bye"); err != nil {
		t.Fatal(err)
	}
	if code, reason := ws.CloseStatus(); code != 4000 || reason != "bye" {
		t.Fatalf("%d %q", code, reason)
	}
	_, _, err = ws.Read(context.Background())
	if e := wsError(t, err, "websocket_closed"); e.CloseCode != 4000 {
		t.Fatal(err)
	}
	if err := ws.Write(context.Background(), TextMessage, []byte("x")); err == nil {
		t.Fatal("write after close")
	}
	if ws.Close(1000, "") != nil || ws.Ping(context.Background(), make([]byte, 126)) == nil ||
		ws.Write(context.Background(), TextMessage, []byte{0xff}) == nil {
		t.Fatal("argument checks")
	}
}

func TestWebSocketServerClose(t *testing.T) {
	got := make(chan []byte, 1)
	base, _ := wsServer(t, nil, func(p *wsPeer) {
		_ = p.writeFrame(true, false, opText, []byte("last"))
		_ = p.writeFrame(true, false, opClose, append([]byte{0x0F, 0xA1}, "gone"...)) // 4001
		if _, _, op, payload, err := p.readFrame(); err == nil && op == opClose {
			got <- payload
		}
	})
	ws, err := wsSession(t).DialWebSocket(context.Background(), base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, data, err := ws.Read(context.Background()); err != nil || string(data) != "last" {
		t.Fatalf("%q %v", data, err)
	}
	_, _, err = ws.Read(context.Background())
	if e := wsError(t, err, "websocket_closed"); e.CloseCode != 4001 || e.CloseReason != "gone" {
		t.Fatal(err)
	}
	if echoed := <-got; !bytes.Equal(echoed, []byte{0x0F, 0xA1}) {
		t.Fatalf("echo %x", echoed)
	}

	// the connection ends without a close frame: 1006
	base, _ = wsServer(t, nil, func(p *wsPeer) {})
	ws, err = wsSession(t).DialWebSocket(context.Background(), base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = ws.Read(context.Background())
	if e := wsError(t, err, "websocket_closed"); e.CloseCode != 1006 {
		t.Fatal(err)
	}

	// the session closes it
	base, _ = wsServer(t, nil, echo)
	s := wsSession(t)
	ws, err = s.DialWebSocket(context.Background(), base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := ws.Read(context.Background()); done <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = s.Close()
	select {
	case err := <-done:
		if e := wsError(t, err, "websocket_closed"); e.CloseCode != 1006 {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not end with the session")
	}
}

func TestWebSocketProtocolErrors(t *testing.T) {
	for _, tc := range []struct {
		send    func(p *wsPeer)
		code    int
		message string
	}{
		{func(p *wsPeer) { _ = p.writeFrame(true, false, opBinary, make([]byte, 20)) }, 1009,
			"a message larger than max_message_size (10 bytes)"},
		{func(p *wsPeer) { _ = p.writeFrame(true, false, opText, []byte{0xff}) }, 1007, "a text message that is not UTF-8"},
		{func(p *wsPeer) { _ = p.writeFrame(true, true, opText, []byte("x")) }, 1002,
			"reserved bits that no extension negotiated"},
		{func(p *wsPeer) { _ = p.writeFrame(true, false, opContinuation, []byte("x")) }, 1002,
			"a continuation frame without a message"},
		{func(p *wsPeer) { _ = p.writeFrame(true, false, opClose, []byte{0x03, 0xED}) }, 1002, "invalid close code 1005"},
	} {
		closed := make(chan []byte, 1)
		base, _ := wsServer(t, nil, func(p *wsPeer) {
			tc.send(p)
			if _, _, op, payload, err := p.readFrame(); err == nil && op == opClose {
				closed <- payload
			}
		})
		ws, err := wsSession(t).DialWebSocket(context.Background(), base+"/", nil, WebSocketMaxMessageSize(10))
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = ws.Read(context.Background())
		if e := wsError(t, err, "websocket_protocol"); !strings.Contains(e.Message, tc.message) {
			t.Fatal(err)
		}
		select {
		case payload := <-closed:
			if int(binary.BigEndian.Uint16(payload)) != tc.code {
				t.Fatalf("%s: close %x", tc.message, payload)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no close frame", tc.message)
		}
		if code, _ := ws.CloseStatus(); code != tc.code {
			t.Fatalf("%s: status %d", tc.message, code)
		}
	}
}

// deflatePeer is the server's side of permessage-deflate with context takeover.
type deflatePeer struct {
	w    *flate.Writer
	wbuf bytes.Buffer
	in   *wsDeflate // the client's direction, read as the client reads the server's
}

func TestWebSocketDeflate(t *testing.T) {
	for _, params := range []string{"", "; client_max_window_bits=10", "; server_no_context_takeover; client_no_context_takeover"} {
		base, _ := wsServer(t, func(p *wsPeer) string {
			if !strings.Contains(p.header("Sec-WebSocket-Extensions"), "permessage-deflate") {
				return "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
			}
			return accept101(p, "Sec-WebSocket-Extensions: permessage-deflate"+params+"\r\n")
		}, func(p *wsPeer) {
			d := &deflatePeer{}
			d.w, _ = flate.NewWriter(&d.wbuf, flate.BestCompression)
			d.in = &wsDeflate{serverReset: strings.Contains(params, "client_no_context_takeover")}
			for {
				_, rsv1, op, payload, err := p.readFrame()
				if err != nil || op == opClose {
					_ = p.writeFrame(true, false, opClose, payload)
					return
				}
				if !rsv1 {
					_ = p.writeFrame(true, false, opClose, []byte{0x03, 0xEA})
					return
				}
				data, err := d.in.decompress(payload, 0)
				if err != nil {
					_ = p.writeFrame(true, false, opClose, []byte{0x03, 0xEF})
					return
				}
				if strings.Contains(params, "server_no_context_takeover") {
					d.w.Reset(&d.wbuf)
				}
				d.wbuf.Reset()
				_, _ = d.w.Write(data)
				_ = d.w.Flush()
				_ = p.writeFrame(true, true, op, bytes.TrimSuffix(d.wbuf.Bytes(), []byte(wsDeflateTail)))
			}
		})
		ws, err := wsSession(t).DialWebSocket(context.Background(), base+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(ws.Extensions(), "permessage-deflate") {
			t.Fatalf("%q", ws.Extensions())
		}
		for i, msg := range []string{"hello hello hello", "hello hello hello", strings.Repeat("tamamo ", 20000), ""} {
			if err := ws.Write(context.Background(), TextMessage, []byte(msg)); err != nil {
				t.Fatal(err)
			}
			_, data, err := ws.Read(context.Background())
			if err != nil || string(data) != msg {
				t.Fatalf("%q message %d: %d bytes, %v", params, i, len(data), err)
			}
		}
		if err := ws.Close(1000, ""); err != nil {
			t.Fatal(err)
		}
		if code, _ := ws.CloseStatus(); code != 1000 {
			t.Fatalf("%q: close %d", params, code)
		}
	}
	// a compressed message that inflates past the limit
	base, _ := wsServer(t, func(p *wsPeer) string {
		return accept101(p, "Sec-WebSocket-Extensions: permessage-deflate\r\n")
	}, func(p *wsPeer) {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, flate.BestCompression)
		_, _ = w.Write(make([]byte, 1<<20))
		_ = w.Flush()
		_ = p.writeFrame(true, true, opBinary, bytes.TrimSuffix(b.Bytes(), []byte(wsDeflateTail)))
		_, _, _, _, _ = p.readFrame()
	})
	ws, err := wsSession(t).DialWebSocket(context.Background(), base+"/", nil, WebSocketMaxMessageSize(1000))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = ws.Read(context.Background())
	if e := wsError(t, err, "websocket_protocol"); !strings.Contains(e.Message, "max_message_size (1000 bytes)") {
		t.Fatal(err)
	}
}

// TestWebSocketHeadersFromPython compares the handshake heads with the Python
// package's (_handshakeHeaders), from the file tests/test_go_package.py writes
// (TAMAMO_WS_HEADERS).
func TestWebSocketHeadersFromPython(t *testing.T) {
	path := os.Getenv("TAMAMO_WS_HEADERS")
	if path == "" {
		t.Skip("TAMAMO_WS_HEADERS is not set (tests/test_go_package.py sets it)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name         string              `json:"name"`
		Profile      string              `json:"profile"`
		OS           string              `json:"os"`
		Style        string              `json:"style"`
		Session      map[string]*string  `json:"session"`
		Headers      map[string]*string  `json:"headers"`
		URL          string              `json:"url"`
		Subprotocols []string            `json:"subprotocols"`
		Origin       *string             `json:"origin"`
		OriginSet    bool                `json:"originSet"`
		Compression  bool                `json:"compression"`
		Want         [][2]string         `json:"want"`
		Error        string              `json:"error"`
		_            map[string][]string `json:"-"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	toHeader := func(m map[string]*string) http.Header {
		h := http.Header{}
		for k, v := range m {
			if v == nil {
				h[k] = nil
			} else {
				h[k] = []string{*v}
			}
		}
		return h
	}
	differ := 0
	for _, c := range cases {
		opts := []Option{WithProfile(c.Profile), WithTrustEnv(false), WithHeaders(toHeader(c.Session))}
		if c.OS != "" {
			opts = append(opts, WithOS(c.OS))
		}
		if c.Style != "" {
			opts = append(opts, WithHeaderStyle(c.Style))
		}
		s, err := NewSession(opts...)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		cfg := wsConfig{subprotocols: c.Subprotocols, noCompression: !c.Compression}
		if c.OriginSet {
			o := ""
			if c.Origin != nil {
				o = *c.Origin
			}
			cfg.origin = &o
		}
		u, _ := url.Parse(c.URL)
		got, err := s.handshakeHeaders(u, toHeader(c.Headers), nil, "KEY", cfg)
		_ = s.Close()
		if c.Error != "" {
			if err == nil || !strings.Contains(err.Error(), c.Error) {
				t.Errorf("%s: want error %q, got %v", c.Name, c.Error, err)
				differ++
			}
			continue
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(c.Want)
		if err != nil || string(gotJSON) != string(wantJSON) {
			t.Errorf("%s:\n got %s %v\nwant %s", c.Name, gotJSON, err, wantJSON)
			differ++
		}
	}
	t.Logf("%d cases, %d differ", len(cases), differ)
}

// TestWebSocketPingDuringStalledWrite: a ping that arrives while a Write is stuck (the
// server reads nothing, no write time limit) does not block Read: the pong waits a
// bounded time for the connection and is dropped, and Read returns the next message.
func TestWebSocketPingDuringStalledWrite(t *testing.T) {
	begun := make(chan struct{})
	release := make(chan struct{})
	base, _ := wsServer(t, nil, func(p *wsPeer) {
		buf := make([]byte, 1024)
		if _, err := io.ReadFull(p.br, buf); err != nil {
			return
		}
		// the Write's frame is going out: it holds the connection, and it cannot end,
		// as nothing more is read
		close(begun)
		_ = p.writeFrame(true, false, opPing, []byte("hi"))
		_ = p.writeFrame(true, false, opText, []byte("after"))
		<-release
	})
	defer close(release)
	s := wsSession(t, WithTimeout(Timeouts{}))
	ws, err := s.DialWebSocket(context.Background(), base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	wrote := make(chan error, 1)
	go func() { wrote <- ws.Write(context.Background(), BinaryMessage, make([]byte, 256<<20)) }()
	// the frame is built (256 MiB copied and masked: seconds under -race and more on a
	// busy CPU) before its first byte goes out: the time limit starts after that
	select {
	case <-begun:
	case err := <-wrote:
		t.Fatalf("the Write ended before its frame went out: %v", err)
	case <-time.After(2 * time.Minute):
		t.Fatal("the Write's frame did not go out within 2 minutes")
	}
	within(t, 15*time.Second, "Read after a ping during a stalled Write", func() {
		typ, data, err := ws.Read(context.Background())
		if err != nil || typ != TextMessage || string(data) != "after" {
			t.Errorf("%v %q %v", typ, data, err)
		}
	})
	select {
	case err := <-wrote:
		t.Fatalf("the Write did not stall: %v", err)
	default: // Read returned while the Write held the connection
	}
	_ = s.Close() // ends the Write
	<-wrote
}
