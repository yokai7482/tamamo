package native

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
)

// WebSocket over HTTP/2 (RFC 8441), as Chrome and Firefox open it: the opening
// handshake is an extended CONNECT (:protocol websocket) on an HTTP/2 connection of the
// session whose server allowed it in its first SETTINGS frame
// (SETTINGS_ENABLE_CONNECT_PROTOCOL), and the stream then carries the frames.
//
// Chrome (wsH2 "chrome") takes such a connection when the session has one that can
// take the stream and whose SETTINGS came; otherwise it opens a connection with
// HTTP/1.1 only, as without HTTP/2. Firefox ("firefox") opens a connection with the
// profile's ALPN when the session has none to the host, waits for the server's
// SETTINGS, and opens a connection with HTTP/1.1 only and without
// compress_certificate when they do not allow extended CONNECT (the HTTP/2 connection
// stays in the session's pool); a first connection that came out HTTP/1.1 carries the
// handshake itself.
//
// Captured (Chrome 160, Firefox 162): the request's header fields are its HTTP/1.1
// head's without Host (:authority), Connection, Upgrade and Sec-WebSocket-Key, in
// lowercase, with Cookie last; the pseudo-header fields follow the profile's order,
// :protocol last; Chrome weighs the stream 147 (exclusive), Firefox 22. Chrome closes
// the stream with END_STREAM once the closing handshake is done, Firefox resets it
// (RST_STREAM CANCEL). A stream that the server ended first is closed the same way:
// Chrome's END_STREAM, Firefox's RST_STREAM.

// wsH2Client: WebSocketTransport of the session client (tls-client)
type wsH2Client interface {
	WebSocketTransport(ctx context.Context, addr string, dial bool) (*http2.Transport, net.Conn, error)
	WebSocketTransportFailed(addr string, t *http2.Transport, err error)
}

// wsRoute: where the opening handshake goes; zero: a connection of its own, as
// without HTTP/2 (wsDial)
type wsRoute struct {
	cc     *http2.ClientConn // an HTTP/2 connection whose server allows extended CONNECT
	conn   net.Conn          // Firefox's first connection, which came out HTTP/1.1
	h1Only bool              // Firefox: an HTTP/2 server without extended CONNECT
}

// wsRouteH2: the route of a wss:// handshake in mode "chrome" or "firefox"
func wsRouteH2(ctx context.Context, client tls_client.HttpClient, addr, mode string) (wsRoute, error) {
	c, ok := client.(wsH2Client)
	if !ok || strictTransport(client) != nil {
		return wsRoute{}, nil
	}
	switch mode {
	case "chrome":
		t2, _, err := c.WebSocketTransport(ctx, addr, false)
		if err != nil || t2 == nil {
			return wsRoute{}, err
		}
		if cc := t2.IdleClientConn(addr); cc != nil {
			if allowed, known := cc.ExtendedConnect(); allowed && known {
				return wsRoute{cc: cc}, nil
			}
		}
		return wsRoute{}, nil
	case "firefox":
		t2, conn, err := c.WebSocketTransport(ctx, addr, true)
		switch {
		case err != nil:
			return wsRoute{}, err
		case conn != nil:
			return wsRoute{conn: conn}, nil
		case t2 == nil:
			return wsRoute{}, nil
		}
		cc := t2.IdleClientConn(addr)
		if cc == nil {
			// the pool dials (the connection the first dial left for it)
			req := (&http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: addr},
				Header: http.Header{}}).WithContext(ctx)
			if cc, err = t2.ClientConnFor(req, addr); err != nil {
				if ctx.Err() != nil {
					return wsRoute{}, err
				}
				// no HTTP/2 connection (the server negotiates HTTP/1.1 now, a dial
				// that failed): the WebSocket goes as without HTTP/2
				c.WebSocketTransportFailed(addr, t2, err)
				return wsRoute{h1Only: true}, nil
			}
		}
		allowed, err := cc.AwaitExtendedConnect(ctx)
		switch {
		case err != nil && ctx.Err() != nil:
			return wsRoute{}, err
		case allowed:
			return wsRoute{cc: cc}, nil
		}
		// SETTINGS without extended CONNECT, or none (the connection ended before)
		return wsRoute{h1Only: true}, nil
	}
	return wsRoute{}, nil
}

// wsH2Headers: the handshake's header fields over HTTP/2, from its HTTP/1.1 head
func wsH2Headers(h1 [][2]string) [][2]string {
	out := make([][2]string, 0, len(h1))
	var cookie [][2]string
	for _, h := range h1 {
		name := strings.ToLower(h[0])
		switch name {
		// and those the transport leaves out of HTTP/2 (connection-specific)
		case "host", "connection", "upgrade", "sec-websocket-key", "keep-alive", "proxy-connection",
			"transfer-encoding":
			continue
		case "cookie":
			cookie = append(cookie, [2]string{name, h[1]})
			continue
		}
		out = append(out, [2]string{name, h[1]})
	}
	return append(out, cookie...)
}

// wsH2Priority: the HEADERS frame's priority of the stream (wire weight - 1)
func wsH2Priority(mode string) http2.PriorityParam {
	if mode == "firefox" {
		return http2.PriorityParam{Weight: 21}
	}
	return http2.PriorityParam{Weight: 146, Exclusive: true}
}

// wsOpenH2 runs the opening handshake on cc; on 200 the stream is registered as the
// WebSocket's connection (*opened). again: the request did not go out (the
// connection went away first, or the server refused the stream), and the WebSocket
// goes on a connection of its own, as the browser opens it then.
func wsOpenH2(ctl *reqControl, cc *http2.ClientConn, target *url.URL, ws wsOptions, session string,
	withSession bool, opened *bool) (payload map[string]any, again bool) {
	// the stream outlives ctl's context, whose end (closeWs) would reset the stream
	// Chrome ends with END_STREAM; a cancel or a stage timeout ends the handshake
	reqCtx, reqCancel := context.WithCancelCause(context.WithoutCancel(ctl.ctx))
	watch := context.AfterFunc(ctl.ctx, func() { reqCancel(context.Cause(ctl.ctx)) })
	pr, pw := io.Pipe()
	fail := func(err error) map[string]any {
		watch()
		_ = pw.CloseWithError(net.ErrClosed)
		reqCancel(net.ErrClosed)
		if ctl.ctx.Err() != nil {
			err = context.Cause(ctl.ctx)
		}
		return errorPayload(err, ctl)
	}

	conn := cc.NetConn()
	ctl.mu.Lock()
	ctl.gotConn = time.Now()
	if conn != nil {
		ctl.remote, ctl.local = conn.RemoteAddr().String(), conn.LocalAddr().String()
	}
	ctl.mu.Unlock()
	ctl.arm("write", ctl.write)

	u := *target
	u.Scheme = "https"
	req := &http.Request{Method: http.MethodConnect, URL: &u, Host: u.Host, Header: http.Header{}, Body: pr}
	for _, h := range ws.Headers {
		if strings.EqualFold(h[0], "host") && h[1] != "" {
			req.Host = h[1] // the caller's Host, :authority over HTTP/2
		}
	}
	var order []string
	var sentHeaders [][2]string
	ua := false
	for _, h := range wsH2Headers(ws.Headers) {
		name, value := h[0], h[1]
		if name == "cookie" && value == "" {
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
			return fail(errors.New("websocket: a header with a line break: " + name)), false
		}
		ua = ua || name == "user-agent"
		key := http.CanonicalHeaderKey(name)
		if _, seen := req.Header[key]; !seen {
			order = append(order, name)
		}
		req.Header[key] = append(req.Header[key], value)
		// the jar's cookies are not recorded, as in the HTTP/1.1 head (the caller's
		// "" for them)
		sentHeaders = append(sentHeaders, [2]string{name, h[1]})
	}
	if !ua {
		req.Header["User-Agent"] = []string{} // none, not Go's
	}
	req.Header[http.HeaderOrderKey] = order
	req.Header[":protocol"] = []string{"websocket"}

	reqCtx = http2.WithHeaderPriority(reqCtx, wsH2Priority(ws.H2))
	sent := make(chan struct{}) // the request side ended: END_STREAM, a reset, the connection's error
	var sentOnce sync.Once
	reqCtx = httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		WroteHeaders: func() {
			ctl.mu.Lock()
			ctl.wrote = time.Now()
			ctl.mu.Unlock()
			ctl.arm("headers", ctl.read)
		},
		GotFirstResponseByte: func() {
			ctl.mu.Lock()
			ctl.firstByte = time.Now()
			ctl.mu.Unlock()
		},
		WroteRequest: func(httptrace.WroteRequestInfo) { sentOnce.Do(func() { close(sent) }) },
	})
	resp, err := cc.RoundTrip(req.WithContext(reqCtx))
	if err != nil {
		var notSent *http2.NotSentError
		if errors.As(err, &notSent) && ctl.ctx.Err() == nil {
			watch()
			_ = pw.CloseWithError(net.ErrClosed)
			reqCancel(net.ErrClosed)
			return nil, true
		}
		return fail(err), false
	}
	ok := resp.StatusCode == http.StatusOK
	// a refusal keeps the timers: its body is read under them
	ctl.headersDone(ok)
	ctl.jar.SetCookies(target, resp.Cookies())

	payload = map[string]any{"status": resp.StatusCode, "headers": resp.Header, "usedProtocol": "HTTP/2.0",
		"target": target.String(), "requestId": ctl.id, "requestHeaders": sentHeaders}
	if withSession {
		payload["sessionId"] = session
	}
	payload["cookies"] = ctl.jar.valuesFor(target)
	payload["jarDelta"] = ctl.jar.delta()
	info := map[string]any{"http_version": "HTTP/2.0", "alpn": "h2"}
	remote, local := ctl.addresses()
	info["remote_address"], info["local_address"] = remote, local

	if !ok {
		// a refusal: its body (bounded) for the error; the stream ends
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		watch()
		_ = pw.CloseWithError(net.ErrClosed)
		reqCancel(net.ErrClosed)
		payload["body"] = base64.StdEncoding.EncodeToString(body)
		info["timings"] = ctl.timings()
		payload["connectionInfo"] = info
		return payload, false
	}
	if !watch() { // cancelled right now
		_ = resp.Body.Close()
		return fail(context.Cause(ctl.ctx)), false
	}
	timings := ctl.timings()
	timings["body"] = nil
	info["timings"] = timings
	payload["connectionInfo"] = info

	stream := newH2Stream(resp.Body, pr, pw, reqCancel, ws.H2 == "firefox", conn, sent)
	payload["wsId"] = registerWs(stream, bufio.NewReaderSize(stream, 64<<10), ctl)
	*opened = true
	return payload, false
}

// wsH2CloseWait: how long Chrome's close waits for the server to end the stream after
// its END_STREAM, before the stream is reset
const wsH2CloseWait = 2 * time.Second

// h2Stream: a WebSocket's HTTP/2 stream as a net.Conn. Reads take the response body
// (a goroutine reads it ahead, one chunk at a time); writes go out as the request
// body, each as the DATA frames the transport sends for it.
type h2Stream struct {
	body   io.ReadCloser
	pr     *io.PipeReader
	pw     *io.PipeWriter
	cancel context.CancelCauseFunc
	reset  bool // Close resets the stream (Firefox); else ends its side (Chrome)
	conn   net.Conn

	chunks  chan []byte
	ended   chan struct{} // the response body ended: endErr
	sent    chan struct{} // the request body ended (its writer is done)
	endErr  error
	done    chan struct{} // Close or abort
	endOnce sync.Once
	over    chan struct{} // the end is through: the stream is closed or reset
	pending []byte        // reads are one at a time (wsConn.rmu)

	rdl, wdl wsDeadline
}

func newH2Stream(body io.ReadCloser, pr *io.PipeReader, pw *io.PipeWriter, cancel context.CancelCauseFunc,
	reset bool, conn net.Conn, sent chan struct{}) *h2Stream {
	s := &h2Stream{body: body, pr: pr, pw: pw, cancel: cancel, reset: reset, conn: conn, sent: sent,
		chunks: make(chan []byte), ended: make(chan struct{}), done: make(chan struct{}),
		over: make(chan struct{})}
	s.rdl.cancel, s.wdl.cancel = make(chan struct{}), make(chan struct{})
	go s.pump()
	return s
}

func (s *h2Stream) pump() {
	defer close(s.ended)
	buf := make([]byte, 32<<10)
	for {
		n, err := s.body.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			select {
			case s.chunks <- chunk:
			case <-s.done: // closed here: the rest is dropped, read to the stream's end
			}
		}
		if err != nil {
			s.endErr = err
			return
		}
	}
}

func (s *h2Stream) Read(b []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(b, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	select {
	case <-s.done:
		return 0, net.ErrClosed
	default:
	}
	select {
	case c := <-s.chunks:
		n := copy(b, c)
		s.pending = c[n:]
		return n, nil
	case <-s.ended:
		return 0, s.endErr
	case <-s.done:
		return 0, net.ErrClosed
	case <-s.rdl.wait():
		return 0, os.ErrDeadlineExceeded
	}
}

func (s *h2Stream) Write(b []byte) (int, error) {
	select {
	case <-s.done:
		return 0, net.ErrClosed
	case <-s.wdl.wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	type result struct {
		n   int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		n, err := s.pw.Write(b)
		ch <- result{n, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return r.n, s.writeErr()
		}
		return r.n, nil
	case <-s.wdl.wait():
		// a frame went out in part at most: the stream cannot go on (the transport
		// resets it)
		_ = s.pr.CloseWithError(os.ErrDeadlineExceeded)
		r := <-ch
		return r.n, os.ErrDeadlineExceeded
	case <-s.done:
		r := <-ch // the end closed the pipe
		return r.n, net.ErrClosed
	}
}

// writeErr: why the transport took no more of the request body
func (s *h2Stream) writeErr() error {
	select {
	case <-s.done:
		return net.ErrClosed
	case <-s.ended:
		if s.endErr != nil && s.endErr != io.EOF {
			return s.endErr
		}
	default:
	}
	return errors.New("websocket: the HTTP/2 stream ended")
}

// Close ends the stream as the browser does after the closing handshake
func (s *h2Stream) Close() error {
	s.end(!s.reset)
	return nil
}

// abort resets the stream (a cancel, the session's end)
func (s *h2Stream) abort() { s.end(false) }

// closeThen (closeWs) closes the stream and runs release once the end is through:
// Chrome's waits for the server's END_STREAM, and the request holds the session
// till then, so that the session's end closes the connection after it
func (s *h2Stream) closeThen(release func()) {
	_ = s.Close()
	select {
	case <-s.over:
		release()
	default:
		go func() {
			<-s.over
			release()
		}()
	}
}

func (s *h2Stream) end(graceful bool) {
	s.endOnce.Do(func() {
		close(s.done)
		if graceful {
			// an empty DATA frame with END_STREAM, also after the server's (the stream
			// half-closed); the body's Close waits for it to go out, and resets the
			// stream (CANCEL) when either side has not ended it
			_ = s.pw.Close()
			go func() {
				t := time.NewTimer(wsH2CloseWait)
				defer t.Stop()
				for ended, sent := s.ended, s.sent; ended != nil || sent != nil; {
					select {
					case <-ended:
						ended = nil
					case <-sent:
						sent = nil
					case <-t.C:
						ended, sent = nil, nil
					}
				}
				_ = s.body.Close()
				s.cancel(net.ErrClosed)
				close(s.over)
			}()
			return
		}
		_ = s.body.Close() // RST_STREAM (CANCEL)
		_ = s.pw.CloseWithError(net.ErrClosed)
		s.cancel(net.ErrClosed)
		close(s.over)
	})
}

func (s *h2Stream) LocalAddr() net.Addr {
	if s.conn != nil {
		return s.conn.LocalAddr()
	}
	return nil
}

func (s *h2Stream) RemoteAddr() net.Addr {
	if s.conn != nil {
		return s.conn.RemoteAddr()
	}
	return nil
}

func (s *h2Stream) SetDeadline(t time.Time) error {
	s.rdl.set(t)
	s.wdl.set(t)
	return nil
}

func (s *h2Stream) SetReadDeadline(t time.Time) error {
	s.rdl.set(t)
	return nil
}

func (s *h2Stream) SetWriteDeadline(t time.Time) error {
	s.wdl.set(t)
	return nil
}

// wsDeadline: a deadline whose channel (cancel, made with it) closes when it passes,
// as net.Pipe's
type wsDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func (d *wsDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel // the timer fired: wait for it to close cancel
	}
	d.timer = nil
	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		cancel := d.cancel
		d.timer = time.AfterFunc(dur, func() { close(cancel) })
		return
	}
	if !closed {
		close(d.cancel)
	}
}

func (d *wsDeadline) wait() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
