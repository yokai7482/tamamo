package native

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
	utls "github.com/yokai7482/tamamo/native/third_party/utls"
	"golang.org/x/net/http/httpguts"
)

// WebSocket (RFC 6455) over its own connection, as browsers open it: the opening
// handshake goes out on a new connection of the session (its proxy, fingerprint, TLS
// session cache and pins), with ALPN http/1.1 only (Chromium, okhttp), or (Firefox)
// with the profile's ALPN first and, when the server selects h2, again on a connection
// with http/1.1 only and without compress_certificate. The request head is written as
// Python orders it; after 101 the connection carries the frames, which Python builds
// and parses (tamamo/websocket.py): here it is a byte pipe. With wsH2 the handshake
// may go over HTTP/2 instead (RFC 8441, websocket_h2.go), and the stream is the pipe.

type wsOptions struct {
	// Headers: the request head in order; a Host or Cookie entry with an empty value
	// is filled here (the URL's ASCII host; the jar's cookies, left out when none)
	Headers [][2]string `json:"wsHeaders"`
	// ALPN: "h1" (http/1.1 only) or "firefox"
	ALPN string `json:"wsAlpn"`
	// H2: "chrome" or "firefox", a WebSocket over HTTP/2 as that browser opens it
	// (websocket_h2.go); empty: HTTP/1.1 only
	H2 string `json:"wsH2"`
}

type wsConn struct {
	conn   net.Conn
	br     *bufio.Reader
	ctl    *reqControl
	rmu    sync.Mutex
	wmu    sync.Mutex
	closed atomic.Bool
	stop   func() bool // ends the watch of ctl's context
}

var wsConns = struct {
	sync.Mutex
	m map[string]*wsConn
}{m: map[string]*wsConn{}}

var wsSeq atomic.Uint64

// wsDialer: DialWebSocket of the session client (tls-client), which finds its round
// tripper under the transports tamamo wraps around it (Unwrap)
type wsDialer interface {
	DialWebSocket(ctx context.Context, addr string, secure, h1Only, noCertCompression bool) (net.Conn, string, error)
}

func (h *hopTransport) Unwrap() http.RoundTripper { return h.inner }
func (b *okhttpBridge) Unwrap() http.RoundTripper { return b.inner }

// strictTransport: the HTTP/1.1 transport of keep_alpn=True (okhttp.go), which has no
// tls-client round tripper; its dial keeps the hello's ALPN list
func strictTransport(client tls_client.HttpClient) *http.Transport {
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Ptr || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil
	}
	c := v.Elem().FieldByName("Client")
	if !c.IsValid() {
		return nil
	}
	rt, _ := c.FieldByName("Transport").Interface().(http.RoundTripper)
	for rt != nil {
		switch t := rt.(type) {
		case *http.Transport:
			return t
		case interface{ Unwrap() http.RoundTripper }:
			rt = t.Unwrap()
		default:
			return nil
		}
	}
	return nil
}

func wsDial(ctx context.Context, client tls_client.HttpClient, addr string, secure bool, mode string) (net.Conn, string, error) {
	if t := strictTransport(client); t != nil {
		var conn net.Conn
		var err error
		switch {
		case secure && t.DialTLSContext != nil:
			conn, err = t.DialTLSContext(ctx, "tcp", addr)
		case t.DialContext != nil:
			conn, err = t.DialContext(ctx, "tcp", addr)
		default:
			return nil, "", errors.New("websocket: the session's transport cannot dial")
		}
		if err != nil {
			return nil, "", err
		}
		proto := ""
		if cs, ok := conn.(interface{ ConnectionState() utls.ConnectionState }); ok {
			proto = cs.ConnectionState().NegotiatedProtocol
		}
		return conn, proto, nil
	}
	d, ok := client.(wsDialer)
	if !ok {
		return nil, "", errors.New("websocket: the session client cannot dial a WebSocket")
	}
	if mode != "firefox" || !secure {
		return d.DialWebSocket(ctx, addr, secure, true, false)
	}
	conn, proto, err := d.DialWebSocket(ctx, addr, true, false, false)
	if err != nil || proto != "h2" {
		return conn, proto, err
	}
	// HTTP/2 without extended CONNECT (RFC 8441): Firefox opens a connection for
	// HTTP/1.1 only, whose hello also leaves compress_certificate out
	_ = conn.Close()
	return d.DialWebSocket(ctx, addr, true, true, true)
}

// aLongTimeAgo: a deadline that ends a blocked read or write at once
var aLongTimeAgo = time.Unix(1, 0)

// wsCheckedHeaders: the caller's handshake header fields, each a valid name and value
// and a Host that is a host, in the asciiName form, as asciiRequest takes it ("" for
// Host and Cookie: the session's); without the caller's Proxy-Authorization, which a
// tunnel to the proxy would carry to the server (withoutProxyAuthorization: a
// WebSocket never goes through a forwarding proxy).
func wsCheckedHeaders(headers [][2]string) ([][2]string, error) {
	out := make([][2]string, 0, len(headers))
	for _, h := range headers {
		name, value := h[0], h[1]
		switch {
		case strings.ContainsAny(name+value, "\r\n"):
			return nil, errors.New("websocket: a header with a line break: " + strconv.Quote(name))
		case !httpguts.ValidHeaderFieldName(name):
			return nil, errors.New("websocket: an invalid header name: " + strconv.Quote(name))
		case !httpguts.ValidHeaderFieldValue(value):
			return nil, errors.New("websocket: an invalid value of the header " + name)
		case strings.EqualFold(name, "proxy-authorization"):
			continue
		case strings.EqualFold(name, "host") && value != "":
			host, err := asciiHostport(value)
			if err != nil || !httpguts.ValidHostHeader(host) || hostError(host, false) != nil {
				return nil, errors.New("websocket: the Host header is not a host")
			}
			h[1] = host
		}
		out = append(out, h)
	}
	return out, nil
}

func runWsConnect(rawInput []byte) map[string]any {
	var in src.RequestInput
	if err := json.Unmarshal(rawInput, &in); err != nil {
		return failure("invalid_request", "invalid input: "+err.Error(), nil)
	}
	var ws wsOptions
	if err := json.Unmarshal(rawInput, &ws); err != nil {
		return failure("invalid_request", "invalid input: "+err.Error(), nil)
	}
	opts := decodeRequestOptions(rawInput)
	ctl := newReqControl(opts.RequestId, opts, false)
	if !registerRequest(ctl) {
		ctl.cancel(errCancelled)
		out := errorPayload(errCancelled, ctl)
		ctl.finish()
		return out
	}
	opened := false
	defer func() {
		if !opened {
			unregisterRequest(ctl)
			ctl.finish()
		}
	}()

	parsed, err := url.Parse(http.RequestReference(in.RequestUrl))
	if err != nil {
		return failure("invalid_request", "invalid URL: "+err.Error(), ctl)
	}
	target, err := asciiURL(parsed)
	if err != nil {
		return failure("invalid_request", err.Error(), ctl)
	}
	// ws:// and wss://, or the http:// and https:// they stand for (proxy rules, cookies)
	scheme := strings.ToLower(target.Scheme)
	secure := scheme == "wss" || scheme == "https"
	if (!secure && scheme != "ws" && scheme != "http") || target.Hostname() == "" {
		return failure("invalid_request", "a WebSocket URL is ws:// or wss:// with a host: "+in.RequestUrl, ctl)
	}
	if ws.Headers, err = wsCheckedHeaders(ws.Headers); err != nil {
		return failure("invalid_request", err.Error(), ctl)
	}
	port := target.Port()
	if port == "" {
		port = map[bool]string{true: "443", false: "80"}[secure]
	}
	addr := net.JoinHostPort(target.Hostname(), port)

	client, session, withSession, clientErr := createPatchedClient(in, rawInput)
	for tries := 0; clientErr == nil && !holdSession(client, ctl); tries++ {
		if tries == 3 {
			return failure("request", "session was closed concurrently", ctl)
		}
		client, session, withSession, clientErr = createPatchedClient(in, rawInput)
	}
	if clientErr != nil {
		return failure("configuration", "client creation failed: "+clientErr.Error(), ctl)
	}

	ctl.jar = newRequestJar()
	ctl.jar.seed(opts.Jar)
	if len(in.RequestCookies) > 0 {
		pairs := map[string]string{}
		for _, c := range in.RequestCookies {
			if c.Name != "" {
				pairs[c.Name] = c.Value
			}
		}
		ctl.jar.override(target, pairs)
	}

	ctl.mu.Lock()
	ctl.hopStart = time.Now()
	ctl.mu.Unlock()
	ctl.arm("connect", ctl.connect)
	var route wsRoute
	if secure && !in.ForceHttp1 && (ws.H2 == "chrome" || ws.H2 == "firefox") {
		if route, err = wsRouteH2(ctl.ctx, client, addr, ws.H2); err != nil {
			return errorPayload(err, ctl)
		}
	}
	var conn net.Conn
	var proto string
	if route.cc != nil {
		payload, again := wsOpenH2(ctl, route.cc, target, ws, session, withSession, &opened)
		if !again {
			return payload
		}
		// the stream did not go out: a connection of its own, as without HTTP/2
		ctl.arm("connect", ctl.connect)
		route = wsRoute{h1Only: ws.H2 == "firefox"}
	}
	switch {
	case route.conn != nil:
		conn = route.conn
		if cs, ok := conn.(interface{ ConnectionState() utls.ConnectionState }); ok {
			proto = cs.ConnectionState().NegotiatedProtocol
		}
	case route.h1Only:
		d, ok := client.(wsDialer)
		if !ok {
			return errorPayload(errors.New("websocket: the session client cannot dial a WebSocket"), ctl)
		}
		conn, proto, err = d.DialWebSocket(ctl.ctx, addr, true, true, true)
	default:
		conn, proto, err = wsDial(ctl.ctx, client, addr, secure, ws.ALPN)
	}
	if err != nil {
		return errorPayload(err, ctl)
	}
	if proto != "" && proto != "http/1.1" {
		_ = conn.Close()
		return errorPayload(&protocolMismatch{want: "HTTP/1.1", got: proto, addr: addr}, ctl)
	}
	// a cancel or a stage timeout ends the handshake's blocked read or write
	watch := context.AfterFunc(ctl.ctx, func() { _ = conn.SetDeadline(aLongTimeAgo) })
	fail := func(err error) map[string]any {
		watch()
		_ = conn.Close()
		if ctl.ctx.Err() != nil {
			err = context.Cause(ctl.ctx)
		}
		return errorPayload(err, ctl)
	}
	ctl.mu.Lock()
	ctl.gotConn = time.Now()
	ctl.remote, ctl.local = conn.RemoteAddr().String(), conn.LocalAddr().String()
	ctl.mu.Unlock()

	ctl.arm("write", ctl.write)
	var head strings.Builder
	head.WriteString("GET " + target.RequestURI() + " HTTP/1.1\r\n")
	for _, h := range ws.Headers {
		name, value := h[0], h[1]
		switch {
		case strings.EqualFold(name, "host") && value == "":
			value = target.Host
		case strings.EqualFold(name, "cookie") && value == "":
			var parts []string
			for _, c := range ctl.jar.Cookies(target) {
				parts = append(parts, c.Name+"="+c.Value)
			}
			if len(parts) == 0 {
				continue
			}
			value = strings.Join(parts, "; ")
		}
		if strings.ContainsAny(name+value, "\r\n") {
			return fail(errors.New("websocket: a header with a line break: " + name))
		}
		head.WriteString(name + ": " + value + "\r\n")
	}
	head.WriteString("\r\n")
	if _, err := io.WriteString(conn, head.String()); err != nil {
		return fail(err)
	}
	ctl.mu.Lock()
	ctl.wrote = time.Now()
	ctl.mu.Unlock()

	ctl.arm("headers", ctl.read)
	br := bufio.NewReaderSize(conn, 64<<10)
	if _, err := br.Peek(1); err != nil {
		return fail(err)
	}
	ctl.mu.Lock()
	ctl.firstByte = time.Now()
	ctl.mu.Unlock()
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet, URL: target})
	if err != nil {
		return fail(err)
	}
	// a refusal keeps the timers: its body is read under them
	ctl.headersDone(resp.StatusCode == http.StatusSwitchingProtocols)
	ctl.jar.SetCookies(target, resp.Cookies())

	payload := map[string]any{"status": resp.StatusCode, "headers": resp.Header, "usedProtocol": resp.Proto,
		"target": target.String(), "requestId": ctl.id}
	if withSession {
		payload["sessionId"] = session
	}
	payload["cookies"] = ctl.jar.valuesFor(target)
	payload["jarDelta"] = ctl.jar.delta()
	info := map[string]any{"http_version": resp.Proto}
	if proto != "" {
		info["alpn"] = proto
	}
	remote, local := ctl.addresses()
	info["remote_address"], info["local_address"] = remote, local

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// a refusal: its body (bounded) for the error
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		watch()
		_ = conn.Close()
		payload["body"] = base64.StdEncoding.EncodeToString(body)
		info["timings"] = ctl.timings()
		payload["connectionInfo"] = info
		return payload
	}
	if !watch() { // cancelled right now
		return fail(context.Cause(ctl.ctx))
	}
	_ = conn.SetDeadline(time.Time{})
	timings := ctl.timings()
	timings["body"] = nil
	info["timings"] = timings
	payload["connectionInfo"] = info

	payload["wsId"] = registerWs(conn, br, ctl)
	opened = true
	return payload
}

// registerWs registers an open WebSocket's connection (br reads it), and returns its id
func registerWs(conn net.Conn, br *bufio.Reader, ctl *reqControl) string {
	w := &wsConn{conn: conn, br: br, ctl: ctl}
	// tamamo_cancel, the end of the WebSocket (ctl.finish): the connection closes (an
	// HTTP/2 stream is reset; after Close, which ends it, this does nothing)
	w.stop = context.AfterFunc(ctl.ctx, func() {
		w.closed.Store(true)
		if s, ok := conn.(*h2Stream); ok {
			s.abort()
			return
		}
		_ = conn.Close()
	})
	id := "ws" + itoa(wsSeq.Add(1))
	wsConns.Lock()
	wsConns.m[id] = w
	wsConns.Unlock()
	return id
}

func lookupWs(id string) *wsConn {
	wsConns.Lock()
	defer wsConns.Unlock()
	return wsConns.m[id]
}

func deadline(timeoutMs int) time.Time {
	if timeoutMs < 0 {
		return time.Time{} // no limit
	}
	return time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
}

func wsRead(id string, buf []byte, timeoutMs int) map[string]any {
	w := lookupWs(id)
	if w == nil || w.closed.Load() {
		return map[string]any{"closed": true}
	}
	w.rmu.Lock()
	defer w.rmu.Unlock()
	_ = w.conn.SetReadDeadline(deadline(timeoutMs))
	n, err := w.br.Read(buf)
	if n > 0 {
		return map[string]any{"n": n}
	}
	return wsError(w, err)
}

func wsError(w *wsConn, err error) map[string]any {
	switch {
	case w.closed.Load():
		return map[string]any{"closed": true}
	case err == nil:
		return map[string]any{"n": 0}
	case errors.Is(err, os.ErrDeadlineExceeded):
		return map[string]any{"timeout": true}
	case errors.Is(err, io.EOF):
		return map[string]any{"eof": true}
	}
	return map[string]any{"error": err.Error()}
}

func closeWs(id string) {
	wsConns.Lock()
	w := wsConns.m[id]
	delete(wsConns.m, id)
	wsConns.Unlock()
	if w == nil {
		return
	}
	w.closed.Store(true)
	release := func() {
		unregisterRequest(w.ctl)
		w.ctl.finish()
	}
	// a stream over HTTP/2 that ends after Close (Chrome's END_STREAM waits for the
	// server's) holds the session till then
	if s, ok := w.conn.(interface{ closeThen(func()) }); ok {
		s.closeThen(release)
		return
	}
	_ = w.conn.Close()
	release()
}
