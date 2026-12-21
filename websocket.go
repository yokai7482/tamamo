package tamamo

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/yokai7482/tamamo/native"
)

// MessageType is the type of a WebSocket message.
type MessageType int

const (
	TextMessage   MessageType = 1 // UTF-8 text
	BinaryMessage MessageType = 2
)

// DefaultMaxMessageSize is the largest message a WebSocket reads unless
// WebSocketMaxMessageSize says otherwise: 64 MiB, after inflating.
const DefaultMaxMessageSize = 64 << 20

const (
	wsGUID                                                    = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	opContinuation, opText, opBinary, opClose, opPing, opPong = 0, 1, 2, 8, 9, 10
	wsWriteChunk                                              = 1 << 20 // bytes per native write
	wsCloseWait                                               = time.Second
	wsControlWait                                             = 2 * time.Second // a pong's wait for the connection
	wsCloseTimeout                                            = 5 * time.Second
	wsReadSize                                                = 64 << 10
	wsDeflateTail, wsDeflateEnd                               = "\x00\x00\xff\xff", "\x00\x00\xff\xff\x01\x00\x00\xff\xff"
	wsWindow                                                  = 32 << 10
	headerFromSession, headerNative, headerOrigin, headerKey  = "*", "", "$origin", "$key"
	headerExtensions, headerProtocols, headerSite             = "$ext", "$protocols", "$site"
)

// WebSocketOption is an option of Session.DialWebSocket.
type WebSocketOption func(*wsConfig)

type wsConfig struct {
	subprotocols   []string
	origin         *string
	noCompression  bool
	maxMessageSize int64
}

// WebSocketSubprotocols offers subprotocols (Sec-WebSocket-Protocol); the one the
// server selects is WebSocket.Subprotocol.
func WebSocketSubprotocols(protocols ...string) WebSocketOption {
	return func(c *wsConfig) { c.subprotocols = append([]string(nil), protocols...) }
}

// WebSocketOrigin sets the Origin header, the origin of the page that opens the
// WebSocket. By default it is the URL's own origin (none for the okhttp header
// styles); "" leaves Origin out.
func WebSocketOrigin(origin string) WebSocketOption { return func(c *wsConfig) { c.origin = &origin } }

// WebSocketCompression offers permessage-deflate (on by default, as browsers offer it).
func WebSocketCompression(on bool) WebSocketOption {
	return func(c *wsConfig) { c.noCompression = !on }
}

// WebSocketMaxMessageSize bounds the size of a message read, after inflating; 0 or less
// is no limit. A larger message fails the connection with close code 1009.
func WebSocketMaxMessageSize(n int64) WebSocketOption {
	return func(c *wsConfig) { c.maxMessageSize = max(n, 0) }
}

// the request head of each family (tamamo/websocket.py _TEMPLATES): headerFromSession
// takes the session's or the caller's value (left out when there is none),
// headerNative (Host, Cookie) is filled by the engine, "$..." are computed.
var wsTemplates = map[string][][2]string{
	"chrome": {{"Host", headerNative}, {"Connection", "Upgrade"}, {"Pragma", "no-cache"},
		{"Cache-Control", "no-cache"}, {"User-Agent", headerFromSession}, {"Upgrade", "websocket"},
		{"Origin", headerOrigin}, {"Sec-WebSocket-Version", "13"}, {"Accept-Encoding", headerFromSession},
		{"Accept-Language", headerFromSession}, {"Cookie", headerNative}, {"Sec-WebSocket-Key", headerKey},
		{"Sec-WebSocket-Extensions", headerExtensions}, {"Sec-WebSocket-Protocol", headerProtocols}},
	"firefox": {{"Host", headerNative}, {"User-Agent", headerFromSession}, {"Accept", "*/*"},
		{"Accept-Language", headerFromSession}, {"Accept-Encoding", headerFromSession},
		{"Sec-WebSocket-Version", "13"}, {"Origin", headerOrigin}, {"Sec-WebSocket-Protocol", headerProtocols},
		{"Sec-WebSocket-Extensions", headerExtensions}, {"Sec-WebSocket-Key", headerKey},
		{"Connection", "Upgrade"}, {"Cookie", headerNative}, {"Sec-Fetch-Dest", "empty"},
		{"Sec-Fetch-Mode", "websocket"}, {"Sec-Fetch-Site", headerSite}, {"Pragma", "no-cache"},
		{"Cache-Control", "no-cache"}, {"Upgrade", "websocket"}},
	"safari": {{"Host", headerNative}, {"Sec-WebSocket-Version", "13"}, {"Upgrade", "websocket"},
		{"Sec-WebSocket-Key", headerKey}, {"Accept-Encoding", headerFromSession}, {"Origin", headerOrigin},
		{"Pragma", "no-cache"}, {"Cache-Control", "no-cache"}, {"Sec-WebSocket-Extensions", headerExtensions},
		{"Sec-WebSocket-Protocol", headerProtocols}, {"Connection", "Upgrade"}, {"Cookie", headerNative},
		{"Accept-Language", headerFromSession}, {"User-Agent", headerFromSession}},
	"okhttp": {{"Upgrade", "websocket"}, {"Connection", "Upgrade"}, {"Sec-WebSocket-Key", headerKey},
		{"Sec-WebSocket-Version", "13"}, {"Sec-WebSocket-Extensions", headerExtensions}, {"Host", headerNative},
		{"Accept-Encoding", "gzip"}, {"Cookie", headerNative}, {"User-Agent", "okhttp/4.12.0"}},
}

// the offer of permessage-deflate
var wsOffers = map[string]string{"chrome": "permessage-deflate; client_max_window_bits",
	"firefox": "permessage-deflate", "safari": "permessage-deflate", "okhttp": "permessage-deflate"}

// wsFamily is the browser whose handshake the session sends.
func (s *Session) wsFamily() string {
	switch {
	case layerStyle(s.style):
		return "okhttp"
	case s.custom != nil:
		return "chrome"
	case strings.HasPrefix(s.profile, "safari_") ||
		s.os == "ios" && (strings.HasPrefix(s.profile, "chrome_") || strings.HasPrefix(s.profile, "firefox_")):
		return "safari" // Chrome and Firefox on iOS are WebKit
	case strings.HasPrefix(s.profile, "firefox_"):
		return "firefox"
	}
	return "chrome"
}

// wsOrigin is the origin of an http(s) or ws(s) URL.
func wsOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "wss":
		scheme = "https"
	case "ws":
		scheme = "http"
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := ""
	if n, err := strconv.Atoi(u.Port()); err == nil && n != 0 {
		if def := map[string]int{"https": 443, "http": 80}[scheme]; n != def {
			port = ":" + strconv.Itoa(n)
		}
	}
	return scheme + "://" + host + port
}

// wsSite is the Sec-Fetch-Site of the handshake: the page at origin opens u. Same
// site compares the last two labels of the hosts (no public suffix list).
func wsSite(origin string, u *url.URL) string {
	if origin == "" {
		return "none"
	}
	target := wsOrigin(u)
	if origin == target {
		return "same-origin"
	}
	a, errA := url.Parse(origin)
	b, errB := url.Parse(target)
	if errA != nil || errB != nil || !strings.EqualFold(a.Scheme, b.Scheme) {
		return "cross-site"
	}
	hostA := strings.TrimRight(strings.ToLower(a.Hostname()), ".")
	hostB := strings.TrimRight(strings.ToLower(b.Hostname()), ".")
	if hostA == hostB {
		return "same-site"
	}
	if strings.Contains(hostA, ":") || isDigits(strings.ReplaceAll(hostA, ".", "")) || !strings.Contains(hostA, ".") {
		return "cross-site"
	}
	lastTwo := func(h string) string {
		labels := strings.Split(h, ".")
		if len(labels) > 2 {
			labels = labels[len(labels)-2:]
		}
		return strings.Join(labels, ".")
	}
	if lastTwo(hostA) == lastTwo(hostB) {
		return "same-site"
	}
	return "cross-site"
}

// handshakeHeaders is _handshakeHeaders: the request head of the opening handshake in
// the order of the session's browser, with the caller's headers in their slots and
// the others after them (first for okhttp). The profile's other request headers
// (sec-ch-ua, Accept, ...) are left out, as a browser leaves them out here.
func (s *Session) handshakeHeaders(u *url.URL, header http.Header, extraOrder []string, key string,
	cfg wsConfig) ([][2]string, error) {
	family := s.wsFamily()
	merged := s.headers.clone()
	for _, f := range requestFields(header, extraOrder) {
		merged.set(f)
	}
	removed := map[string]bool{}
	for _, f := range merged {
		if f.remove {
			removed[strings.ToLower(f.name)] = true
		}
	}
	// the profile's default headers (as the session started with them) are not the caller's
	defaults := map[string]string{}
	for _, f := range defaultHeaderList(s.profile, s.os, s.style) {
		defaults[strings.ToLower(f.name)] = f.value
	}
	mine := func(f headerField) bool {
		if f.remove || f.profile {
			return false
		}
		def, ok := defaults[strings.ToLower(f.name)]
		return !ok || def != f.value
	}
	own := map[string]string{}
	for _, f := range merged {
		if mine(f) {
			own[strings.ToLower(f.name)] = f.value
		}
	}
	origin := ""
	switch {
	case cfg.origin != nil:
		origin = *cfg.origin
	case family != "okhttp":
		origin = wsOrigin(u)
	}
	values := map[string]string{headerOrigin: origin, headerKey: key, headerSite: wsSite(origin, u)}
	if !cfg.noCompression {
		values[headerExtensions] = wsOffers[family]
	}
	if len(cfg.subprotocols) > 0 {
		values[headerProtocols] = strings.Join(cfg.subprotocols, ", ")
	}
	var out [][2]string
	templated := map[string]bool{}
	for _, t := range wsTemplates[family] {
		name, value := t[0], t[1]
		lower := strings.ToLower(name)
		templated[lower] = true
		if removed[lower] {
			continue
		}
		mineValue, isMine := own[lower]
		switch {
		case lower == "host" || lower == "cookie":
			out = append(out, [2]string{name, mineValue}) // "" unless set by the caller: filled natively
		case isMine && lower != "sec-websocket-key" && lower != "sec-websocket-version" && lower != "upgrade" &&
			lower != "connection":
			out = append(out, [2]string{name, mineValue})
		case value == headerFromSession:
			if f, ok := merged.get(name); ok && !f.remove {
				out = append(out, [2]string{name, f.value})
			}
		case strings.HasPrefix(value, "$"):
			if v := values[value]; v != "" {
				out = append(out, [2]string{name, v})
			}
		default:
			out = append(out, [2]string{name, value})
		}
	}
	var extra [][2]string
	for _, f := range merged {
		if mine(f) && !templated[strings.ToLower(f.name)] {
			extra = append(extra, [2]string{f.name, f.value})
		}
	}
	if family == "okhttp" && origin != "" {
		extra = append([][2]string{{"Origin", origin}}, extra...)
	}
	for _, h := range append(append([][2]string(nil), out...), extra...) {
		if strings.ContainsAny(h[0]+h[1], "\r\n\x00") {
			return nil, requestError("invalid_request", "GET", safeURL(u), "invalid header %s: control characters",
				pyRepr(h[0]))
		}
	}
	if family == "okhttp" {
		return append(extra, out...), nil
	}
	return append(out, extra...), nil
}

// WebSocket is an open WebSocket (RFC 6455) of a session. Read returns the next
// message; pings are answered and a close from the server is echoed and ends the
// connection (an *Error of kind "websocket_closed"). One goroutine may read while
// others write. Close it when done: it holds a connection of the session.
type WebSocket struct {
	id          string
	session     *Session
	url         string // without user information
	resp        *http.Response
	subprotocol string
	extensions  string
	deflate     *wsDeflate
	max         int64
	writeMs     int

	rsem chan struct{} // one reader at a time (Read, Close)
	wsem chan struct{} // whole frames, in the compressor's order
	buf  []byte
	rbuf []byte

	parts         [][]byte
	partsOpcode   int
	partsDeflated bool
	partsSize     int64
	closeSent     bool // under wsem

	mu           sync.Mutex
	closeCode    int
	closeReason  string
	done         chan struct{}
	doneOnce     sync.Once
	nativeClosed atomic.Bool
}

// handshakeBody is the body of a handshake response: Info finds its ResponseInfo.
type handshakeBody struct {
	io.Reader
	info *ResponseInfo
}

func (handshakeBody) Close() error { return nil }

// wsHandshakeKey marks the request of a WebSocket handshake for buildRequest.
type wsHandshakeKey struct{}

type wsResult struct {
	callResult
	WsID string `json:"wsId"`
	Body string `json:"body"`
	// RequestHeaders: over HTTP/2, the handshake's fields as they went out
	RequestHeaders [][2]string `json:"requestHeaders"`
}

// requestTimeouts are the time limits of a request: the session's, or the context's
// (ContextWithTimeouts), with Total bounded by the context's deadline.
func (s *Session) requestTimeouts(ctx context.Context) (timeouts, configured Timeouts) {
	timeouts = s.timeouts
	if t, ok := ctx.Value(timeoutsKey{}).(Timeouts); ok {
		timeouts = t
	}
	configured = timeouts
	if deadline, ok := ctx.Deadline(); ok {
		left := time.Until(deadline)
		if left < time.Millisecond {
			left = time.Millisecond
		}
		if timeouts.Total <= 0 || left < timeouts.Total {
			timeouts.Total = left
		}
	}
	return timeouts, configured
}

// DialWebSocket opens a WebSocket to a ws:// or wss:// URL (http:// and https:// are
// taken as ws:// and wss://), as the session's browser opens one: the handshake goes
// out on a new connection with the session's TLS fingerprint, proxy and cookies, with
// HTTP/1.1, and its request head has the browser's headers in the browser's order
// (Host, Connection, Pragma, Cache-Control, User-Agent, Upgrade, Origin, ... for
// Chrome). Chrome and Firefox open a wss:// WebSocket over HTTP/2 instead (RFC 8441)
// when the server allows it on its HTTP/2 connection: Chrome on one the session
// already has, Firefox also on the one it opens; the handshake is then an extended
// CONNECT with the same fields (without Host, Connection, Upgrade and
// Sec-WebSocket-Key, Cookie last), answered with 200. header adds headers or replaces the browser's (an empty value list
// removes one; Sec-WebSocket-Key, Sec-WebSocket-Version, Upgrade and Connection stay
// the browser's); a Cookie header replaces the jar's cookies.
//
// ctx bounds the handshake only (as do WithTimeout and ContextWithTimeouts); the
// write time limit of the session or of ContextWithTimeouts (Write, else Total)
// also bounds every write of the connection. A server that does not answer with a
// valid 101 (over HTTP/2, a valid 200) fails with an *Error of kind
// "websocket_handshake" whose Response is its answer.
func (s *Session) DialWebSocket(ctx context.Context, rawURL string, header http.Header,
	opts ...WebSocketOption) (*WebSocket, error) {
	cfg := wsConfig{maxMessageSize: DefaultMaxMessageSize}
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, requestError("invalid_request", "GET", "", "invalid URL %s: %v", pyRepr(rawURL), err)
	}
	safe := safeURL(u)
	httpURL := *u
	switch strings.ToLower(u.Scheme) {
	case "ws":
		httpURL.Scheme = "http"
	case "wss":
		httpURL.Scheme = "https"
	case "http", "https":
	default:
		return nil, requestError("invalid_request", "GET", safe, "a WebSocket URL is ws:// or wss://: %s", pyRepr(rawURL))
	}
	if s.closed.Load() {
		return nil, requestError("session_closed", "GET", safe, "the session is closed")
	}
	if err := ctx.Err(); err != nil {
		e := requestError("cancelled", "GET", safe, "request cancelled before it was sent: %v", err)
		e.ctxErr = err
		return nil, e
	}
	timeouts, configured := s.requestTimeouts(ctx)
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	key := base64.StdEncoding.EncodeToString(keyBytes[:])
	wsHeaders, err := s.handshakeHeaders(&httpURL, header, extraHeaderOrder(ctx), key, cfg)
	if err != nil {
		return nil, err
	}
	req := (&http.Request{Method: http.MethodGet, URL: &httpURL, Header: http.Header{}, Host: httpURL.Host}).
		WithContext(context.WithValue(ctx, wsHandshakeKey{}, true))
	requestID := strings.ReplaceAll(uuid.NewString(), "-", "")
	plan, err := s.buildRequest(req, nil, timeouts, requestBody{}, requestID)
	if err != nil {
		return nil, err
	}
	p := plan.payload
	p["followRedirects"] = false
	delete(p, "stream")
	delete(p, "maxBodyBytes")
	if _, viaHTTPProxy := p["proxyAuth"]; viaHTTPProxy {
		delete(p, "proxyUserAgent")
		for _, h := range wsHeaders {
			if strings.EqualFold(h[0], "user-agent") {
				p["proxyUserAgent"] = h[1]
				break
			}
		}
	}
	p["wsHeaders"] = wsHeaders
	p["wsAlpn"] = "h1"
	family := s.wsFamily()
	if family == "firefox" {
		p["wsAlpn"] = "firefox"
	}
	if family == "chrome" || family == "firefox" {
		p["wsH2"] = family // wss:// without ForceHTTP1 (native/websocket.go)
	}
	p["jar"] = s.jar.snapshot()
	input, err := json.Marshal(p)
	if err != nil {
		return nil, requestError("invalid_request", "GET", safe, "encoding the request: %v", err)
	}
	stop := context.AfterFunc(ctx, func() { native.Cancel(requestID) })
	res := native.WsConnect(input)
	notCancelled := stop()
	if _, failed := res["errorKind"]; failed {
		return nil, s.errorFrom(res, "GET", safe, ctx)
	}
	var r wsResult
	if err := remarshal(res, &r); err != nil {
		if id, ok := res["wsId"].(string); ok {
			native.WsClose(id)
		}
		return nil, requestError("protocol", "GET", safe, "reading the engine's result: %v", err)
	}
	if !notCancelled {
		if r.WsID != "" {
			native.WsClose(r.WsID)
		}
		e := requestError("cancelled", "GET", safe, "request cancelled")
		e.RequestID, e.ctxErr = requestID, context.Cause(ctx)
		return nil, e
	}
	s.jar.apply(r.JarDelta)
	info := newResponseInfo(&r.callResult, plan)
	// RFC 8441: an extended CONNECT, answered with 200 and without Upgrade, Connection
	// and Sec-WebSocket-Accept
	h2 := r.UsedProtocol == "HTTP/2.0"
	// the record is the head that went out: on HTTP/1.1 the engine leaves the caller's
	// Proxy-Authorization out (a proxy's credential, not the server's)
	sent := wsHeaders
	if h2 {
		req.Method, sent = http.MethodConnect, r.RequestHeaders
	}
	for _, h := range sent {
		if h[1] != "" && (h2 || !strings.EqualFold(h[0], "Proxy-Authorization")) {
			req.Header.Add(h[0], h[1])
		}
	}
	resp := buildResponse(req, &r.callResult, info, s.serverName)
	body, _ := base64.StdEncoding.DecodeString(r.Body)
	resp.Body = handshakeBody{Reader: bytes.NewReader(body), info: info}
	opened := http.StatusSwitchingProtocols
	if h2 {
		opened = http.StatusOK
	}
	if r.Status != opened {
		resp.ContentLength = int64(len(body))
	}

	refuse := func(format string, args ...any) error {
		if r.WsID != "" {
			native.WsClose(r.WsID)
		}
		e := &Error{Kind: "websocket_handshake", Stage: "websocket", Method: "GET", URL: safe, RequestID: requestID,
			Message: fmt.Sprintf(format, args...), Response: resp}
		e.Final = true
		return e
	}
	if r.Status != opened || r.WsID == "" {
		return nil, refuse("the server answered the WebSocket handshake with %d", r.Status)
	}
	field := func(name string) (string, bool) {
		for k, v := range resp.Header {
			if strings.EqualFold(k, name) && len(v) > 0 {
				return strings.Join(v, ", "), true
			}
		}
		return "", false
	}
	reprField := func(name string) string {
		if v, ok := field(name); ok {
			return pyRepr(v)
		}
		return "None"
	}
	if !h2 {
		if v, _ := field("upgrade"); !strings.EqualFold(v, "websocket") {
			return nil, refuse("Upgrade: %s instead of websocket", reprField("upgrade"))
		}
		connection, _ := field("connection")
		upgrade := false
		for _, t := range strings.Split(connection, ",") {
			upgrade = upgrade || strings.EqualFold(strings.TrimSpace(t), "upgrade")
		}
		if !upgrade {
			return nil, refuse("Connection: %s without upgrade", reprField("connection"))
		}
		sum := sha1.Sum([]byte(key + wsGUID))
		if v, _ := field("sec-websocket-accept"); v != base64.StdEncoding.EncodeToString(sum[:]) {
			return nil, refuse("Sec-WebSocket-Accept does not match the key")
		}
	}
	protocol, _ := field("sec-websocket-protocol")
	if protocol != "" && !contains(cfg.subprotocols, protocol) {
		return nil, refuse("the server selected the subprotocol %s, which was not offered", pyRepr(protocol))
	}
	offered := ""
	for _, h := range wsHeaders {
		if strings.EqualFold(h[0], "sec-websocket-extensions") {
			offered = h[1]
		}
	}
	extensions, _ := field("sec-websocket-extensions")
	deflate, err := negotiateDeflate(extensions, offered)
	if err != nil {
		return nil, refuse("%s", err.Error())
	}
	limit := configured.Write
	if limit <= 0 {
		limit = configured.Total
	}
	writeMs := -1
	if limit > 0 {
		writeMs = max(1, int(limit/time.Millisecond))
	}
	ws := &WebSocket{id: r.WsID, session: s, url: safe, resp: resp, subprotocol: protocol, extensions: extensions,
		deflate: deflate, max: cfg.maxMessageSize, writeMs: writeMs, rsem: make(chan struct{}, 1),
		wsem: make(chan struct{}, 1), buf: make([]byte, wsReadSize), done: make(chan struct{})}
	s.sockets.Store(ws, struct{}{})
	if s.closed.Load() { // closed meanwhile: its sockets are closed
		ws.closeNative()
	}
	return ws, nil
}

// Response returns the handshake's 101 response, or its 200 over HTTP/2 (headers,
// Info).
func (ws *WebSocket) Response() *http.Response { return ws.resp }

// Subprotocol returns the subprotocol the server selected, or "".
func (ws *WebSocket) Subprotocol() string { return ws.subprotocol }

// Extensions returns the negotiated Sec-WebSocket-Extensions, or "".
func (ws *WebSocket) Extensions() string { return ws.extensions }

// CloseStatus returns the code and reason of the close (1006 when the connection
// ended without a close frame), or 0 and "" while the WebSocket is open.
func (ws *WebSocket) CloseStatus() (code int, reason string) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	select {
	case <-ws.done:
		return ws.closeCode, ws.closeReason
	default:
		return 0, ""
	}
}

func (ws *WebSocket) closed() bool {
	select {
	case <-ws.done:
		return true
	default:
		return false
	}
}

func (ws *WebSocket) closeNative() {
	if !ws.nativeClosed.Swap(true) {
		native.WsClose(ws.id)
		ws.session.sockets.Delete(ws)
	}
}

func (ws *WebSocket) setStatus(code int, reason string) {
	ws.mu.Lock()
	if ws.closeCode == 0 {
		ws.closeCode, ws.closeReason = code, reason
	}
	ws.mu.Unlock()
}

func (ws *WebSocket) finish(code int, reason string) {
	ws.setStatus(code, reason)
	ws.doneOnce.Do(func() { close(ws.done) })
	ws.closeNative()
}

func (ws *WebSocket) closedError() *Error {
	ws.mu.Lock()
	code, reason := ws.closeCode, ws.closeReason
	ws.mu.Unlock()
	if code == 0 {
		code = 1006
	}
	text := fmt.Sprintf("WebSocket closed with code %d", code)
	if reason != "" {
		text += " (" + reason + ")"
	}
	return &Error{Kind: "websocket_closed", Stage: "websocket", URL: ws.url, Message: text, CloseCode: code,
		CloseReason: reason}
}

// fail is a protocol error of the server: close with code (as a browser fails the
// connection) and the error to return.
func (ws *WebSocket) fail(code int, format string, args ...any) error {
	message := fmt.Sprintf(format, args...)
	_, _ = ws.sendClose(code, "", wsCloseWait) // a write that holds the connection: it ends
	ws.finish(code, message)
	return &Error{Kind: "websocket_protocol", Stage: "websocket", URL: ws.url,
		Message: message + " [" + ws.url + "]"}
}

func acquire(sem chan struct{}, ctx context.Context, wait time.Duration) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
	}
	var timeout <-chan time.Time
	if wait >= 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		timeout = t.C
	}
	var cancel <-chan struct{}
	if ctx != nil {
		cancel = ctx.Done()
	}
	select {
	case sem <- struct{}{}:
		return true
	case <-timeout:
	case <-cancel:
	}
	return false
}

func release(sem chan struct{}) { <-sem }

// write sends data whole; the caller holds wsem. deadline (non-zero): sooner than
// the write time limit when the caller waits less.
func (ws *WebSocket) write(data []byte, deadline time.Time) error {
	if ws.nativeClosed.Load() {
		return ws.closedError()
	}
	for at := 0; at < len(data); {
		end := min(at+wsWriteChunk, len(data))
		limit := ws.writeMs
		if !deadline.IsZero() {
			left := max(1, int(time.Until(deadline)/time.Millisecond))
			if limit < 0 || left < limit {
				limit = left
			}
		}
		res := native.WsWrite(ws.id, data[at:end], limit)
		at += intOf(res["n"])
		_, failed := res["error"]
		if failed || res["eof"] == true || res["closed"] == true {
			ws.finish(1006, "")
			return ws.closedError()
		}
		if res["timeout"] == true {
			ws.finish(1006, "") // a frame went out in part: the connection cannot go on
			return &Error{Kind: "write_timeout", Stage: "websocket", URL: ws.url,
				Message: "WebSocket write timed out [" + ws.url + "]"}
		}
	}
	return nil
}

func wsMask(data []byte, key [4]byte) {
	for i := range data {
		data[i] ^= key[i&3]
	}
}

// wsFrame is a masked client frame.
func wsFrame(opcode int, payload []byte, rsv1 bool) []byte {
	n := len(payload)
	head := []byte{0x80 | byte(opcode)}
	if rsv1 {
		head[0] |= 0x40
	}
	switch {
	case n < 126:
		head = append(head, 0x80|byte(n))
	case n < 1<<16:
		head = append(head, 0x80|126, byte(n>>8), byte(n))
	default:
		head = append(head, 0x80|127)
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	var key [4]byte
	_, _ = rand.Read(key[:])
	out := make([]byte, 0, len(head)+4+n)
	out = append(append(append(out, head...), key[:]...), payload...)
	wsMask(out[len(head)+4:], key)
	return out
}

// sendClose writes the close frame, waiting at most wait for a write in progress;
// false: that write still holds the connection (the caller ends it). code < 0 sends
// a close frame without a code.
func (ws *WebSocket) sendClose(code int, reason string, wait time.Duration) (bool, error) {
	deadline := time.Now().Add(max(0, wait))
	if !acquire(ws.wsem, nil, max(0, wait)) {
		return false, nil
	}
	defer release(ws.wsem)
	if ws.closeSent || ws.nativeClosed.Load() {
		return true, nil
	}
	ws.closeSent = true
	var payload []byte
	if code >= 0 {
		payload = append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...)
	}
	return true, ws.write(wsFrame(opClose, payload, false), deadline) // within the close's wait
}

func (ws *WebSocket) contextError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Kind: "read_timeout", Stage: "websocket", URL: ws.url, ctxErr: err,
			Message: "no WebSocket message within the timeout [" + ws.url + "]"}
	}
	return &Error{Kind: "cancelled", Stage: "websocket", URL: ws.url, ctxErr: err,
		Message: "WebSocket read cancelled [" + ws.url + "]"}
}

// fill reads what the connection has into rbuf. The native read waits at most a
// second at a time (a tenth with a context that can end), so that the context and a
// close from another goroutine get through.
func (ws *WebSocket) fill(ctx context.Context) error {
	for {
		if ws.nativeClosed.Load() {
			ws.finish(1006, "") // closed here, or with its session
			return ws.closedError()
		}
		wait := 1000
		if ctx.Done() != nil {
			wait = 100
		}
		if deadline, ok := ctx.Deadline(); ok {
			wait = max(1, min(wait, int(time.Until(deadline)/time.Millisecond)))
		}
		res := native.WsRead(ws.id, ws.buf, wait)
		if n := intOf(res["n"]); n > 0 {
			ws.rbuf = append(ws.rbuf, ws.buf[:n]...)
			return nil
		}
		if res["timeout"] == true {
			if err := ctx.Err(); err != nil {
				return ws.contextError(err)
			}
			continue
		}
		if res["closed"] == true {
			ws.finish(1006, "")
			return ws.closedError()
		}
		// the server ended the connection without a close frame (eof) or it broke
		text, _ := res["error"].(string)
		ws.finish(1006, text)
		return ws.closedError()
	}
}

func (ws *WebSocket) nextFrame(ctx context.Context) (fin bool, rsv, opcode int, payload []byte, err error) {
	for {
		buf := ws.rbuf
		if len(buf) >= 2 {
			b0, b1 := buf[0], buf[1]
			if b1&0x80 != 0 {
				return false, 0, 0, nil, ws.fail(1002, "the server sent a masked frame")
			}
			n, at, known := uint64(b1&0x7F), 2, true
			switch n {
			case 126:
				if known = len(buf) >= 4; known {
					n, at = uint64(binary.BigEndian.Uint16(buf[2:4])), 4
				}
			case 127:
				if known = len(buf) >= 10; known {
					n, at = binary.BigEndian.Uint64(buf[2:10]), 10
				}
			}
			if known {
				if ws.max > 0 && n > uint64(ws.max)+1024 {
					return false, 0, 0, nil, ws.fail(1009, "a frame of %d bytes is larger than max_message_size", n)
				}
				if uint64(len(buf)-at) >= n {
					end := at + int(n)
					payload = append([]byte(nil), buf[at:end]...)
					ws.rbuf = append(ws.rbuf[:0], buf[end:]...)
					return b0&0x80 != 0, int(b0>>4) & 7, int(b0 & 0x0F), payload, nil
				}
			}
		}
		if err := ws.fill(ctx); err != nil {
			return false, 0, 0, nil, err
		}
	}
}

// control handles a control frame that Read got. The pong to a ping waits at most
// wsControlWait (and no longer than ctx) for a Write that holds the connection, and its
// own write is bounded the same way: a stalled Write does not block Read. A pong that
// cannot go out in time is dropped, as a browser may (a later ping gets one).
func (ws *WebSocket) control(ctx context.Context, opcode int, payload []byte) error {
	switch opcode {
	case opPing:
		deadline := time.Now().Add(wsControlWait)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if acquire(ws.wsem, ctx, time.Until(deadline)) {
			_ = ws.write(wsFrame(opPong, payload, false), deadline) // a closed connection shows on the next read
			release(ws.wsem)
		}
	case opClose:
		code, reason := 1005, ""
		if len(payload) == 1 {
			return ws.fail(1002, "a close frame of one byte")
		}
		if len(payload) >= 2 {
			code = int(binary.BigEndian.Uint16(payload))
			if !(code >= 1000 && code <= 1014 && code != 1004 && code != 1005 && code != 1006) &&
				!(code >= 3000 && code <= 4999) {
				return ws.fail(1002, "invalid close code %d", code)
			}
			if !utf8.Valid(payload[2:]) {
				return ws.fail(1007, "a close reason that is not UTF-8")
			}
			reason = string(payload[2:])
		}
		ws.setStatus(code, reason) // the server's code stands even when the echo cannot be written
		echo := code
		if code == 1005 {
			echo = -1
		}
		_, _ = ws.sendClose(echo, "", wsCloseWait) // the echo a browser sends
		ws.finish(code, reason)
		return ws.closedError()
	}
	return nil
}

func (ws *WebSocket) message(ctx context.Context) (MessageType, []byte, error) {
	for {
		fin, rsv, opcode, payload, err := ws.nextFrame(ctx)
		if err != nil {
			return 0, nil, err
		}
		if opcode >= 8 {
			if !fin || len(payload) > 125 || rsv != 0 {
				return 0, nil, ws.fail(1002, "an invalid control frame")
			}
			if opcode != opClose && opcode != opPing && opcode != opPong {
				return 0, nil, ws.fail(1002, "unknown opcode %d", opcode)
			}
			if err := ws.control(ctx, opcode, payload); err != nil {
				return 0, nil, err
			}
			continue
		}
		if opcode != opText && opcode != opBinary && opcode != opContinuation {
			return 0, nil, ws.fail(1002, "unknown opcode %d", opcode)
		}
		if rsv&0b011 != 0 || rsv&0b100 != 0 && (ws.deflate == nil || opcode == opContinuation) {
			return 0, nil, ws.fail(1002, "reserved bits that no extension negotiated")
		}
		if opcode == opContinuation {
			if ws.partsOpcode == 0 {
				return 0, nil, ws.fail(1002, "a continuation frame without a message")
			}
		} else {
			if ws.partsOpcode != 0 {
				return 0, nil, ws.fail(1002, "a new message inside a fragmented one")
			}
			ws.partsOpcode, ws.partsDeflated = opcode, rsv&0b100 != 0
		}
		ws.parts = append(ws.parts, payload)
		ws.partsSize += int64(len(payload))
		if ws.max > 0 {
			limit := ws.max
			if ws.partsDeflated { // deflate grows data by at most 5 bytes per 64 KiB stored block
				limit = ws.max + ws.max/64 + 1024
			}
			if ws.partsSize > limit {
				return 0, nil, ws.fail(1009, "a message larger than max_message_size (%d bytes)", ws.max)
			}
		}
		if !fin {
			continue
		}
		data := bytes.Join(ws.parts, nil)
		opcode, deflated := ws.partsOpcode, ws.partsDeflated
		ws.parts, ws.partsOpcode, ws.partsDeflated, ws.partsSize = nil, 0, false, 0
		if deflated {
			data, err = ws.deflate.decompress(data, ws.max)
			if errors.Is(err, errTooLarge) {
				return 0, nil, ws.fail(1009, "a message larger than max_message_size (%d bytes)", ws.max)
			}
			if err != nil {
				return 0, nil, ws.fail(1007, "a message that does not inflate: %v", err)
			}
		}
		if opcode == opText {
			if !utf8.Valid(data) {
				return 0, nil, ws.fail(1007, "a text message that is not UTF-8")
			}
			return TextMessage, data, nil
		}
		return BinaryMessage, data, nil
	}
}

// Read returns the next message and its type. An error of kind "read_timeout" (the
// context's deadline) or "cancelled" leaves the WebSocket open; one of kind
// "websocket_closed" says that it is closed (CloseCode 1000, 1001 and 1005 are a
// normal end), "websocket_protocol" that the server broke the protocol or sent a
// message larger than the limit (the WebSocket is then closed).
func (ws *WebSocket) Read(ctx context.Context) (MessageType, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !acquire(ws.rsem, ctx, -1) {
		return 0, nil, ws.contextError(ctx.Err())
	}
	defer release(ws.rsem)
	if ws.closed() {
		return 0, nil, ws.closedError()
	}
	return ws.message(ctx)
}

// Write sends a text or binary message, compressed when permessage-deflate was
// negotiated (as browsers send every message). The context's deadline bounds the
// write, as does the session's write time limit; a write that times out closes the
// WebSocket (a frame went out in part).
func (ws *WebSocket) Write(ctx context.Context, messageType MessageType, data []byte) error {
	var opcode int
	switch messageType {
	case TextMessage:
		if !utf8.Valid(data) {
			return errors.New("tamamo: a text message is UTF-8")
		}
		opcode = opText
	case BinaryMessage:
		opcode = opBinary
	default:
		return fmt.Errorf("tamamo: unknown WebSocket message type %d", messageType)
	}
	return ws.send(ctx, opcode, data)
}

// Ping sends a ping with up to 125 bytes of data. The server's pong is not
// returned by Read.
func (ws *WebSocket) Ping(ctx context.Context, data []byte) error {
	if len(data) > 125 {
		return errors.New("tamamo: a ping carries at most 125 bytes")
	}
	return ws.send(ctx, opPing, data)
}

func (ws *WebSocket) send(ctx context.Context, opcode int, data []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if !acquire(ws.wsem, ctx, -1) {
		return &Error{Kind: "cancelled", Stage: "websocket", URL: ws.url, ctxErr: ctx.Err(),
			Message: "WebSocket write cancelled [" + ws.url + "]"}
	}
	defer release(ws.wsem)
	if ws.closeSent || ws.closed() {
		return ws.closedError()
	}
	deadline, _ := ctx.Deadline()
	if opcode != opPing && ws.deflate != nil { // nothing after the close frame; compressed in the order sent
		return ws.write(wsFrame(opcode, ws.deflate.compress(data), true), deadline)
	}
	return ws.write(wsFrame(opcode, data, false), deadline)
}

// Close closes the WebSocket: it sends a close frame with code (1000, or 3000-4999,
// as WebSocket.close() in a browser) and reason (at most 123 bytes), waits up to 5
// seconds for the server's (messages that arrive meanwhile are dropped), then ends
// the connection. Closing a closed WebSocket does nothing.
func (ws *WebSocket) Close(code int, reason string) error {
	if ws.closed() {
		return nil
	}
	if code != 1000 && !(code >= 3000 && code <= 4999) {
		return errors.New("tamamo: close code is 1000 or 3000-4999 (as WebSocket.close() in a browser)")
	}
	if len(reason) > 123 {
		return errors.New("tamamo: close reason is at most 123 bytes of UTF-8")
	}
	deadline := time.Now().Add(wsCloseTimeout)
	if sent, _ := ws.sendClose(code, reason, wsCloseTimeout); !sent {
		ws.finish(1006, "") // a write holds it
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	select {
	case ws.rsem <- struct{}{}:
		for !ws.closed() {
			if _, _, err := ws.message(ctx); err != nil {
				break
			}
		}
		release(ws.rsem)
	case <-ws.done: // another goroutine reads: it sees the server's close
	case <-ctx.Done():
	}
	ws.finish(code, reason)
	return nil
}

// permessage-deflate

var errTooLarge = errors.New("message too large")

// wsDeflate is permessage-deflate as negotiated (RFC 7692 7.1): context takeover
// unless a *_no_context_takeover parameter says otherwise. compress/flate has no
// window smaller than 32 KiB: when the server limits the client's window
// (client_max_window_bits < 15) messages go out as stored deflate blocks, which
// refer to no earlier data.
type wsDeflate struct {
	clientReset, serverReset bool
	clientBits               int
	w                        *flate.Writer
	wbuf                     bytes.Buffer
	r                        io.ReadCloser
	dict                     []byte
}

func (d *wsDeflate) compress(data []byte) []byte {
	if d.w == nil || d.clientReset {
		level := flate.DefaultCompression
		if d.clientBits < 15 {
			level = flate.NoCompression
		}
		d.w, _ = flate.NewWriter(&d.wbuf, level)
	}
	d.wbuf.Reset()
	_, _ = d.w.Write(data)
	_ = d.w.Flush()
	return bytes.TrimSuffix(bytes.Clone(d.wbuf.Bytes()), []byte(wsDeflateTail))
}

func (d *wsDeflate) decompress(data []byte, limit int64) ([]byte, error) {
	if d.serverReset {
		d.dict = nil
	}
	src := io.MultiReader(bytes.NewReader(data), strings.NewReader(wsDeflateEnd))
	if d.r == nil {
		d.r = flate.NewReaderDict(src, d.dict)
	} else if err := d.r.(flate.Resetter).Reset(src, d.dict); err != nil {
		return nil, err
	}
	var from io.Reader = d.r
	if limit > 0 {
		from = io.LimitReader(d.r, limit+1)
	}
	out, err := io.ReadAll(from)
	if err != nil {
		return nil, err
	}
	if limit > 0 && int64(len(out)) > limit {
		return nil, errTooLarge
	}
	if !d.serverReset {
		window := append(d.dict, out...)
		if len(window) > wsWindow {
			window = window[len(window)-wsWindow:]
		}
		d.dict = append([]byte(nil), window...)
	}
	return out, nil
}

type wsExtension struct {
	name   string
	params map[string]*string
}

func parseExtensions(value string) ([]wsExtension, error) {
	var out []wsExtension
	for _, item := range strings.Split(value, ",") {
		var parts []string
		for _, p := range strings.Split(item, ";") {
			if p = strings.TrimFunc(p, pySpace); p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) == 0 {
			continue
		}
		params := map[string]*string{}
		for _, param := range parts[1:] {
			name, val, eq := strings.Cut(param, "=")
			name = strings.ToLower(strings.TrimFunc(name, pySpace))
			if _, dup := params[name]; dup {
				return nil, fmt.Errorf("a parameter given twice in %s", pyRepr(value)) // RFC 7692 7
			}
			if eq {
				v := strings.Trim(strings.TrimFunc(val, pySpace), `"`)
				params[name] = &v
			} else {
				params[name] = nil
			}
		}
		out = append(out, wsExtension{strings.ToLower(parts[0]), params})
	}
	return out, nil
}

// negotiateDeflate is _negotiated: the deflate of the server's
// Sec-WebSocket-Extensions, or nil; an error for an answer a browser fails the
// connection on.
func negotiateDeflate(value, offered string) (*wsDeflate, error) {
	if value == "" {
		return nil, nil
	}
	extensions, err := parseExtensions(value)
	if err != nil {
		return nil, err
	}
	if len(extensions) != 1 || extensions[0].name != "permessage-deflate" || offered == "" {
		return nil, fmt.Errorf("the server selected extensions that were not offered: %s", pyRepr(value))
	}
	params := extensions[0].params
	for name, val := range params {
		switch name {
		case "server_no_context_takeover", "client_no_context_takeover":
			if val != nil {
				return nil, fmt.Errorf("invalid %s in %s", name, pyRepr(value))
			}
		case "server_max_window_bits", "client_max_window_bits":
			if name == "client_max_window_bits" && !strings.Contains(offered, "client_max_window_bits") {
				return nil, fmt.Errorf("client_max_window_bits was not offered: %s", pyRepr(value))
			}
			if val == nil || !isASCII(*val) || !isDigits(*val) {
				return nil, fmt.Errorf("invalid %s in %s", name, pyRepr(value))
			}
			if n, _ := strconv.Atoi(*val); n < 8 || n > 15 {
				return nil, fmt.Errorf("invalid %s in %s", name, pyRepr(value))
			}
		default:
			return nil, fmt.Errorf("unknown permessage-deflate parameter %s", pyRepr(name))
		}
	}
	d := &wsDeflate{clientBits: 15}
	_, d.clientReset = params["client_no_context_takeover"]
	_, d.serverReset = params["server_no_context_takeover"]
	if bits := params["client_max_window_bits"]; bits != nil {
		n, _ := strconv.Atoi(*bits)
		d.clientBits = max(9, n)
	}
	return d, nil
}
