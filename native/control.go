package main

// Request lifecycle control: every native call carries a requestId that
// Python can cancel through tamamo_cancel, split timeouts (connect / write /
// read / total) enforced through one cancellable context, structured error
// kinds instead of bare strings, and per-phase timings for connection_info.
//
// Stages of one hop (one RoundTrip; redirects start a new hop):
//
//	hop start ──connect──> GotConn ──write──> WroteRequest ──read──> first byte
//	                                                   body reads ──read (idle)──>
//
// The connect stage starts when the hop starts (before tls-client dials a new
// host from inside RoundTrip), so it covers DNS, proxy CONNECT, TCP and TLS.

/*
#include <stdlib.h>
*/
import "C"

import (
	"bytes"
	"context"
	crandtls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/httptrace"
	quic "github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"

	"golang.org/x/net/http/httpguts"
)

// requestOptions: per-request fields read from the raw payload (not part of
// upstream's RequestInput).
type requestOptions struct {
	RequestId    string `json:"requestId"`
	TotalMs      int64  `json:"totalTimeoutMilliseconds"`
	ConnectMs    int64  `json:"connectTimeoutMilliseconds"`
	ReadMs       int64  `json:"readTimeoutMilliseconds"`
	WriteMs      int64  `json:"writeTimeoutMilliseconds"`
	Stream       bool   `json:"stream"`
	MaxBodyBytes int64  `json:"maxBodyBytes"`
	// Jar: snapshot of the Python CookieJar (the source of truth), see cookiejar.go
	Jar []seedCookie `json:"jar"`
	// RequireProtocol: ALPN every TLS connection must have negotiated ("h2" for
	// http_version="2"); anything else is closed before the request is written
	RequireProtocol string `json:"requireProtocol"`
	// H2Headers: fields sent only over HTTP/2, after the request's own unless it has
	// them (Chrome's "priority"); third_party/patches/fhttp.patch WithExtraHeaders
	H2Headers [][2]string `json:"h2Headers"`
	// OmitHeaders: header names the request removed (headers={"X": None}); sent on no
	// hop, including the ones a transport adds when absent (HTTP/3 "priority")
	OmitHeaders []string `json:"omitHeaders"`
	// Describe: send the request to a local server instead (describe.go)
	Describe bool `json:"describe"`
	// GetHeaderOrder: the header order of a hop that a redirect turned into GET or
	// HEAD (Safari orders a navigation unlike its fetch() POST); lower case
	GetHeaderOrder []string `json:"getHeaderOrder"`
	// H1HeaderOrder: the header order over HTTP/1.1 where it differs from the one over
	// HTTP/2 and HTTP/3 (Safari 17 orders by the set of headers, Host and Connection
	// included); GetH1HeaderOrder that of a hop a redirect made GET or HEAD; lower case
	H1HeaderOrder    []string `json:"h1HeaderOrder"`
	GetH1HeaderOrder []string `json:"getH1HeaderOrder"`
	// CookieOrders: the same orders for a hop that carries a Cookie (Safari 16 and 17
	// order by the set of headers, so a cookie from the jar, or one a redirect set,
	// moves the others); picked per hop, after the jar's cookies are added
	CookieOrders *hopOrders `json:"cookieOrders"`
	// H3Priority: the "priority" an HTTP/3 request without one sends instead of the
	// fingerprint's (Safari 16 and 17: by destination, over HTTP/3 only)
	H3Priority string `json:"h3Priority"`
	// OwnHeaderOrder: the header order comes from the caller (header_order=), so the
	// HTTP/3 fingerprint keeps a "priority" it names in place
	OwnHeaderOrder bool `json:"ownHeaderOrder"`
	// RedirectRoutes: the routes of the redirect hops (route.go); nil when every hop
	// takes the route of the first
	RedirectRoutes *redirectRoutes `json:"redirectRoutes"`
}

// hopOrders: requestOptions.CookieOrders; lower case
type hopOrders struct {
	HeaderOrder      []string `json:"headerOrder"`
	H1HeaderOrder    []string `json:"h1HeaderOrder"`
	GetHeaderOrder   []string `json:"getHeaderOrder"`
	GetH1HeaderOrder []string `json:"getH1HeaderOrder"`
}

func decodeRequestOptions(raw []byte) requestOptions {
	var o requestOptions
	_ = json.Unmarshal(raw, &o)
	// HTTP/2 fields go out as raw HPACK (the transport validates only req.Header)
	valid := o.H2Headers[:0]
	for _, kv := range o.H2Headers {
		if httpguts.ValidHeaderFieldName(kv[0]) && kv[0] == strings.ToLower(kv[0]) && httpguts.ValidHeaderFieldValue(kv[1]) {
			valid = append(valid, kv)
		}
	}
	o.H2Headers = valid
	if !httpguts.ValidHeaderFieldValue(o.H3Priority) {
		o.H3Priority = ""
	}
	orders := [][]string{o.GetHeaderOrder, o.H1HeaderOrder, o.GetH1HeaderOrder}
	if o.CookieOrders != nil {
		co := o.CookieOrders
		orders = append(orders, co.HeaderOrder, co.H1HeaderOrder, co.GetHeaderOrder, co.GetH1HeaderOrder)
	}
	for _, order := range orders {
		for i, name := range order {
			order[i] = strings.ToLower(name)
		}
	}
	return o
}

func msDuration(ms int64) time.Duration {
	if ms <= 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

var errCancelled = errors.New("request cancelled")

type stageTimeout struct {
	stage string // connect | write | read | total
	limit time.Duration
}

func (e *stageTimeout) Error() string {
	if e.stage == "body" {
		return fmt.Sprintf("read timeout (%s) exceeded while reading the body", e.limit)
	}
	return fmt.Sprintf("%s timeout (%s) exceeded", e.stage, e.limit)
}

func (e *stageTimeout) kind() string {
	switch e.stage {
	case "total":
		return "timeout"
	case "body":
		return "read_timeout"
	}
	return e.stage + "_timeout"
}
func (e *stageTimeout) Timeout() bool { return true }

type bodyTooLarge struct{ limit int64 }

func (e *bodyTooLarge) Error() string {
	return fmt.Sprintf("response body exceeds max_content_size (%d bytes)", e.limit)
}

// protocolMismatch: the TLS connection negotiated another protocol than the
// session requires (http_version="2" against an HTTP/1.1-only server).
type protocolMismatch struct{ want, got, addr string }

func (e *protocolMismatch) Error() string {
	got := "no ALPN (HTTP/1.1)"
	if e.got != "" {
		got = fmt.Sprintf("ALPN %q", e.got)
	}
	return fmt.Sprintf("http_version=2: server %s negotiated %s instead of %q; the connection was closed "+
		"before the request was sent (http_version='auto' follows the server's choice)", e.addr, got, e.want)
}

// proxyDialError marks failures of the proxy leg (dial to proxy, TLS to an
// https proxy, CONNECT / SOCKS negotiation).
type proxyDialError struct{ err error }

func (e *proxyDialError) Error() string { return "proxy: " + e.err.Error() }
func (e *proxyDialError) Unwrap() error { return e.err }

// proxyStreamError marks a TLS failure of the connection to an https:// proxy
// after it was made, while an http:// request that the proxy forwards went out or
// its answer came in: the request may have reached the proxy. A connection that
// broke (connection_closed), or the proxy's late alert that refuses proxy_cert
// (TLS 1.3), which is final.
type proxyStreamError struct{ err error }

func (e *proxyStreamError) Error() string { return "proxy: " + e.err.Error() }
func (e *proxyStreamError) Unwrap() error { return e.err }

// ---------------------------------------------------------------------------
// per-request controller
// ---------------------------------------------------------------------------

type reqControl struct {
	id     string
	ctx    context.Context
	cancel context.CancelCauseFunc
	// release ends the request's use of its session (see holdSession), and of the
	// sessions its redirects went through (route.go), once
	release func()
	// router: the sessions of the redirect hops (route.go); nil = the first's
	router *hopRouter

	// stage limits; HTTP/3 reports the same trace events as HTTP/1.1 and HTTP/2
	// (quic-go's http3: GotConn after the QUIC handshake - or, for a connection
	// that resumes with 0-RTT, once it can send early data - WroteRequest,
	// GotFirstResponseByte), so they apply to every protocol
	connect, write, read, total time.Duration
	// jar: per-request cookie jar consulted by hopTransport on every hop
	jar *requestJar
	// requireProto: see requestOptions.RequireProtocol
	requireProto string
	// follow: the client follows redirects; every redirect response a hop gets
	// is recorded in history (Response.history), the final one filtered out later
	follow bool
	omit   []string // requestOptions.OmitHeaders
	// getOrder: requestOptions.GetHeaderOrder, for the hops a redirect made GET or HEAD
	getOrder []string
	// getH1Order: requestOptions.GetH1HeaderOrder, for the same hops over HTTP/1.1
	getH1Order []string
	// cookieOrders: requestOptions.CookieOrders, for the hops that carry a Cookie
	cookieOrders *hopOrders
	// bodyMethod: the request's method is not GET or HEAD, so a GET or HEAD hop is
	// one a redirect made (301, 302, 303; 300 in okhttp and urlconnection style)
	bodyMethod bool
	history    []hopRecord

	mu         sync.Mutex
	timer      *time.Timer
	gen        uint64
	stage      string
	hop        uint64 // the current hop's number: its trace drops an earlier hop's events
	totalTimer *time.Timer
	finished   bool
	got1xx     bool // the hop got a 1xx response (100 Continue, 103 Early Hints)
	returned   bool // the hop's transport returned its response headers

	start, hopStart, gotConn, wrote, firstByte, hopEnd, bodyDone time.Time
	proxyStart, proxyDone                                        time.Time
	remote, local                                                string
}

func newReqControl(id string, opts requestOptions, follow bool) *reqControl {
	ctx, cancel := context.WithCancelCause(context.Background())
	c := &reqControl{id: id, ctx: ctx, cancel: cancel, requireProto: opts.RequireProtocol, follow: follow, omit: opts.OmitHeaders,
		getOrder: opts.GetHeaderOrder, getH1Order: opts.GetH1HeaderOrder, cookieOrders: opts.CookieOrders,
		connect: msDuration(opts.ConnectMs), write: msDuration(opts.WriteMs),
		read: msDuration(opts.ReadMs), total: msDuration(opts.TotalMs),
		stage: "connect", start: time.Now()}
	if c.total > 0 {
		limit := c.total
		c.totalTimer = time.AfterFunc(limit, func() { c.cancel(&stageTimeout{stage: "total", limit: limit}) })
	}
	return c
}

// arm switches the current stage and (re)starts its timer; d<=0 only records
// the stage.
func (c *reqControl) arm(stage string, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armLocked(stage, d)
}

func (c *reqControl) armLocked(stage string, d time.Duration) {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.gen++
	c.stage = stage
	if d <= 0 || c.finished {
		return
	}
	gen, limit, name := c.gen, d, stage
	if name == "headers" {
		name = "read" // the rest of the headers: under the read limit
	}
	c.timer = time.AfterFunc(d, func() {
		c.mu.Lock()
		live := gen == c.gen && !c.finished
		c.mu.Unlock()
		if live {
			c.cancel(&stageTimeout{stage: name, limit: limit})
		}
	})
}

func (c *reqControl) currentStage() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stage
}

// headersDone: response headers are in. In stream mode the total deadline only
// covers the exchange up to here; the body is then bounded by the idle read
// timeout (falling back to the total value) so long downloads keep working.
func (c *reqControl) headersDone(stream bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hopEnd = time.Now()
	if c.wrote.IsZero() && !c.gotConn.IsZero() {
		// the response came while the request went out (an early answer to an
		// upload; WroteRequest comes after it or with HTTP/2's stopped body): the
		// write counts up to the response (after a 1xx, up to its end), so the
		// timings add up
		c.wrote = c.firstByte
		if c.wrote.IsZero() || c.got1xx {
			c.wrote = c.hopEnd
		}
	}
	c.armLocked("body", 0)
	if stream && c.totalTimer != nil {
		c.totalTimer.Stop()
		if c.read <= 0 {
			c.read = c.total
		}
	}
}

func (c *reqControl) finish() {
	c.mu.Lock()
	c.finished = true
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.totalTimer != nil {
		c.totalTimer.Stop()
	}
	if c.bodyDone.IsZero() {
		c.bodyDone = time.Now()
	}
	release := c.release
	c.release = nil
	c.mu.Unlock()
	c.cancel(nil) // release the context; a nil cause after completion is a no-op for callers
	if release != nil {
		release()
	}
}

// addRelease adds fn to the release of the request, or runs it when the request
// has finished. Releases run newest first, as defers: the request's hold of its
// session, added first, ends after the bodies of its hops are closed (a connection
// with a stream still open would stay out of the session's close). A panic in fn (also in a session's close that the end of a use runs)
// is reported, and the rest of the release runs: the request has its outcome.
func (c *reqControl) addRelease(release func()) {
	fn := func() { safeDo("request finish", release) }
	c.mu.Lock()
	if c.finished {
		c.mu.Unlock()
		fn()
		return
	}
	if prev := c.release; prev != nil {
		c.release = func() { fn(); prev() }
	} else {
		c.release = fn
	}
	c.mu.Unlock()
}

// trace: the stage events of one hop (hopBegin's number)
func (c *reqControl) trace(hop uint64) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c.oldHop(hop) {
				return
			}
			// plain http:// connections carry no ALPN and stay HTTP/1.1 (no h2c)
			proto := ""
			if info.Conn != nil {
				if cs, ok := info.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
					proto = cs.ConnectionState().NegotiatedProtocol
				}
			}
			if c.requireProto != "" && proto != c.requireProto {
				if _, isTLS := info.Conn.(interface{ ConnectionState() tls.ConnectionState }); isTLS {
					addr := ""
					if a := info.Conn.RemoteAddr(); a != nil {
						addr = a.String()
					}
					c.cancel(&protocolMismatch{want: c.requireProto, got: proto, addr: addr})
					_ = info.Conn.Close() // GotConn precedes the write: nothing reaches the server
					return
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.hop != hop {
				return
			}
			c.gotConn = time.Now()
			// a retry of the request (on another connection) starts its exchange over
			c.wrote, c.firstByte, c.got1xx = time.Time{}, time.Time{}, false
			if info.Reused {
				// a dial this hop started may have lost the race to a freed idle
				// connection: its proxy time does not belong to the connection used
				c.proxyStart, c.proxyDone = time.Time{}, time.Time{}
			}
			if info.Conn != nil {
				if a := info.Conn.RemoteAddr(); a != nil {
					c.remote = a.String()
				}
				if a := info.Conn.LocalAddr(); a != nil {
					c.local = a.String()
				}
			}
			c.armLocked("write", c.write)
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.hop != hop {
				return
			}
			// "headers": the response's first byte came before the end of the
			// write (a 1xx). Once the response is in (an early answer to an
			// upload, whose write goes on), its stage stays, and headersDone counts
			// the write up to the response
			if (c.stage == "write" || c.stage == "headers") && !c.returned && info.Err == nil {
				c.wrote = time.Now()
				c.armLocked("read", c.read)
			} // a write that failed: its error belongs to the write stage
		},
		Got1xxResponse: func(int, textproto.MIMEHeader) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.hop != hop {
				return nil
			}
			c.got1xx = true
			switch {
			case c.stage == "headers" && c.wrote.IsZero():
				// the request is still going out (its body after a 100 Continue, or
				// as a 103 came): back to the write stage, with what is left of
				// the write timeout, which covers the head and the body
				left := c.write
				if left > 0 && !c.gotConn.IsZero() {
					left = max(c.write-time.Since(c.gotConn), time.Nanosecond)
				}
				c.armLocked("write", left)
			case (c.stage == "headers" || c.stage == "read") && !c.wrote.IsZero():
				// the 1xx ends one wait: the final headers are the next, under the
				// read limit ("read": a 1xx after the one that let the body go)
				c.armLocked("headers", c.read)
			}
			return nil
		},
		GotFirstResponseByte: func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.hop != hop {
				return
			}
			c.firstByte = time.Now()
			if c.stage == "read" {
				// the wait for the headers goes on: the read limit counts from
				// the end of the write
				c.stage = "headers"
			} else {
				// the response began during the write (an early answer, or a
				// 1xx): the rest of its headers under the read limit
				c.armLocked("headers", c.read)
			}
		},
	}
}

func (c *reqControl) oldHop(hop uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hop != hop
}

// hopBegin starts a hop and returns its number, for its trace
func (c *reqControl) hopBegin() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hop++
	c.hopStart = time.Now()
	c.gotConn, c.wrote, c.firstByte = time.Time{}, time.Time{}, time.Time{}
	c.got1xx, c.returned = false, false
	c.proxyStart, c.proxyDone = time.Time{}, time.Time{}
	c.remote, c.local = "", ""
	c.armLocked("connect", c.connect)
	return c.hop
}

// proxyDial brackets the proxy leg of a dial (TCP to the proxy + CONNECT/SOCKS).
func (c *reqControl) proxyDial(start bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if start {
		c.proxyStart, c.proxyDone = time.Now(), time.Time{}
	} else if !c.proxyStart.IsZero() {
		c.proxyDone = time.Now()
	}
}

func (c *reqControl) hopReturned() {
	c.mu.Lock()
	defer c.mu.Unlock()
	// the headers are in: the wait for them is over (a redirect's body is read
	// under the capture's own limits, also when the write ends during it), also
	// on a transport without trace events
	c.returned = true
	if c.stage != "body" {
		c.armLocked("headers", 0)
	}
}

func seconds(a, b time.Time) any {
	if a.IsZero() || b.IsZero() || b.Before(a) {
		return nil
	}
	return b.Sub(a).Seconds()
}

// timings: phases of the final hop; they add up to "total" (redirects holds
// everything before the final hop started).
func (c *reqControl) timings() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	end := c.bodyDone
	if end.IsZero() {
		end = time.Now()
	}
	out := map[string]any{"total": end.Sub(c.start).Seconds(), "redirects": seconds(c.start, c.hopStart)}
	headersAt := c.firstByte
	if headersAt.IsZero() {
		headersAt = c.hopEnd
	}
	if !c.gotConn.IsZero() {
		out["connect"] = seconds(c.hopStart, c.gotConn)
		if !c.wrote.IsZero() {
			out["write"] = seconds(c.gotConn, c.wrote)
			out["wait"] = seconds(c.wrote, c.hopEnd)
		} else {
			out["write"], out["wait"] = nil, seconds(c.gotConn, c.hopEnd)
		}
	} else {
		out["connect"], out["write"] = nil, nil
		out["wait"] = seconds(c.hopStart, c.hopEnd)
	}
	// proxy: part of connect spent reaching the target through the proxy (nil when the
	// hop reused a connection or went direct)
	out["proxy"] = seconds(c.proxyStart, c.proxyDone)
	out["first_byte"] = seconds(c.start, headersAt)
	out["body"] = seconds(c.hopEnd, end)
	return out
}

func (c *reqControl) addresses() (string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.remote, c.local
}

// ---------------------------------------------------------------------------
// registry + cancellation export
// ---------------------------------------------------------------------------

type inflightEntry struct {
	ctl         *reqControl
	cancelledAt time.Time // tombstone: cancel arrived before the call registered
}

var inflight = struct {
	sync.Mutex
	m map[string]*inflightEntry
}{m: map[string]*inflightEntry{}}

// register returns false when the request was cancelled before it started.
func registerRequest(c *reqControl) bool {
	if c.id == "" {
		return true
	}
	inflight.Lock()
	defer inflight.Unlock()
	if e, ok := inflight.m[c.id]; ok && e.ctl == nil {
		delete(inflight.m, c.id)
		return false
	}
	inflight.m[c.id] = &inflightEntry{ctl: c}
	return true
}

func unregisterRequest(c *reqControl) {
	if c.id == "" {
		return
	}
	inflight.Lock()
	if e, ok := inflight.m[c.id]; ok && e.ctl == c {
		delete(inflight.m, c.id)
	}
	inflight.Unlock()
}

func cancelRequest(id string) bool {
	if id == "" {
		return false
	}
	inflight.Lock()
	e, ok := inflight.m[id]
	if !ok {
		now := time.Now()
		if len(inflight.m) > 256 { // drop stale tombstones (calls that never started)
			for k, v := range inflight.m {
				if v.ctl == nil && now.Sub(v.cancelledAt) > 5*time.Minute {
					delete(inflight.m, k)
				}
			}
		}
		inflight.m[id] = &inflightEntry{cancelledAt: now}
		inflight.Unlock()
		return false
	}
	inflight.Unlock()
	if e.ctl != nil {
		e.ctl.cancel(errCancelled)
	}
	return true
}

// tamamo_debug_stats: live native bookkeeping for leak tests.
//
//export tamamo_debug_stats
func tamamo_debug_stats() *C.char {
	inflight.Lock()
	active, tombstones := 0, 0
	for _, e := range inflight.m {
		if e.ctl != nil {
			active++
		} else {
			tombstones++
		}
	}
	inflight.Unlock()
	streams.Lock()
	open := len(streams.m)
	streams.Unlock()
	patchedSessions.Lock()
	sessions := make([]string, 0, len(patchedSessions.m))
	for id := range patchedSessions.m {
		sessions = append(sessions, id)
	}
	patchedSessions.Unlock()
	return jsonOut(map[string]any{"inflight": active, "tombstones": tombstones, "streams": open,
		"goroutines": runtime.NumGoroutine(), "sessions": sessions})
}

//export tamamo_cancel
func tamamo_cancel(requestId *C.char) C.int {
	id, cancelled := C.GoString(requestId), false
	safeDo("cancel", func() { cancelled = cancelRequest(id) })
	if cancelled {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// transport hooks
// ---------------------------------------------------------------------------

type controlKey struct{}

func controlFrom(ctx context.Context) *reqControl {
	c, _ := ctx.Value(controlKey{}).(*reqControl)
	return c
}

// hopTransport is the outermost RoundTripper of every session: http.Client
// calls it once per hop (redirects included), before tls-client dials.
type hopTransport struct {
	inner http.RoundTripper
	use   inUse
	// layer: the session's HTTP layer, whose redirect policy may refuse a redirect
	// fhttp would follow (the response then stays the final one, body included)
	layer httpLayer
	// plain: http:// hops (plain.go); nil sends them to inner
	plain *plainRoutes
}

// inUse counts a session's requests, each from RoundTrip until its response body
// is closed, so closing the session can wait for them: closing its transports at
// once would break the other requests still running on it.
type inUse struct {
	mu      sync.Mutex
	active  int
	onIdle  func()
	closing bool
}

// acquire begins a use for a whole call unless the session is already closing.
func (u *inUse) acquire() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closing {
		return false
	}
	u.active++
	return true
}

func (u *inUse) begin() {
	u.mu.Lock()
	u.active++
	u.mu.Unlock()
}

func (u *inUse) end() {
	u.mu.Lock()
	u.active--
	var fn func()
	if u.active == 0 {
		fn, u.onIdle = u.onIdle, nil
	}
	u.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// whenIdle runs fn now when no request is running, otherwise after the last one.
// The session counts as closing from now on.
func (u *inUse) whenIdle(fn func()) {
	u.mu.Lock()
	u.closing = true
	if u.active > 0 {
		if prev := u.onIdle; prev != nil {
			u.onIdle = func() { prev(); fn() }
		} else {
			u.onIdle = fn
		}
		u.mu.Unlock()
		return
	}
	u.mu.Unlock()
	fn()
}

// endOnClose: a body whose first Close runs end, also when the close panics; a
// later Close returns the first one's error.
type endOnClose struct {
	io.ReadCloser
	once sync.Once
	end  func()
	err  error
}

func (b *endOnClose) Close() error {
	b.once.Do(func() {
		defer b.end()
		b.err = b.ReadCloser.Close()
	})
	return b.err
}

// Unwrap: the body under b (underWrappers: limitTransport looks for a decompressor
// under it, recordHop for http.NoBody).
func (b *endOnClose) Unwrap() io.ReadCloser { return b.ReadCloser }

// underWrappers returns rc without the wrappers of tamamo's bookkeeping (endOnClose
// here and in tls-client), which hide the decompressor or http.NoBody under them.
func underWrappers(rc io.ReadCloser) io.ReadCloser {
	for {
		u, ok := rc.(interface{ Unwrap() io.ReadCloser })
		if !ok {
			return rc
		}
		rc = u.Unwrap()
	}
}

// closeAtFinish returns body, closed when the request finishes if nothing closed it
// before: a panic between a round trip and the close of its body (in a decoder,
// a redirect check, the jar) leaves no use of the session open for good, which
// its close would wait for.
func (c *reqControl) closeAtFinish(body io.ReadCloser) io.ReadCloser {
	b := &endOnClose{ReadCloser: body, end: func() {}}
	c.addRelease(func() { _ = b.Close() })
	return b
}

// CloseIdleConnections lets http.Client.CloseIdleConnections (session close) reach the
// tls-client transports: without it a closed session would keep its HTTP/2 connections
// and their read loops until the server hung up.
func (h *hopTransport) CloseIdleConnections() {
	if c, ok := h.inner.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
	if h.plain != nil {
		h.plain.closeIdle()
	}
}

// Close fully closes the transports underneath (HTTP/3 UDP sockets included).
func (h *hopTransport) Close() {
	if c, ok := h.inner.(interface{ Close() }); ok {
		c.Close()
		if h.plain != nil {
			h.plain.closeIdle()
		}
	} else {
		h.CloseIdleConnections()
	}
}

func (h *hopTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Response != nil { // a redirect hop; Python checks the first URL
		if s := strings.ToLower(req.URL.Scheme); s != "http" && s != "https" {
			return nil, newRouteError(req.URL, "invalid_request", "unsupported URL scheme '"+s+"'; use http:// or https://")
		}
		if req.URL.Hostname() == "" { // "http://", "http://:8080/" (http.LocationReference: "http:a" is relative)
			return nil, newRouteError(req.URL, "invalid_request", "no host name in the URL")
		}
		// a zone names an interface of this machine; browsers (the WHATWG URL standard)
		// and okhttp take none in a URL, and the okhttp profiles return such a redirect.
		// tamamo takes one in the first URL (as requests does), and so in a redirect to
		// that address (a relative Location keeps it, and fhttp's keepZone gives it to
		// the address without one), not to another address or zone
		if strings.HasPrefix(req.URL.Host, "[") && strings.Contains(req.URL.Host, "%") &&
			(req.Response.Request == nil || !sameAddress(req.Response.Request.URL, req.URL)) {
			msg := "an IPv6 address with a zone cannot be in a redirect to another address"
			if req.Response.Request != nil && sameAddressInAnyZone(req.Response.Request.URL, req.URL) {
				msg = "a redirect cannot give an IPv6 address another zone"
			}
			return nil, newRouteError(req.URL, "invalid_request", msg)
		}
	}
	// a name that is not ASCII: the form of the first URL (call.go)
	ascii, err := asciiRequest(req)
	if err != nil {
		return nil, newRouteError(req.URL, "invalid_request", err.Error())
	}
	req = ascii
	if resp, routed, err := h.routeHop(req); routed {
		return resp, err
	}
	h.use.begin()
	returned := false
	defer func() {
		if !returned {
			// a panic (safeCall recovers it): the session's close waits for no request
			h.use.end()
		}
	}()
	resp, err := h.roundTrip(req)
	returned = true
	if resp != nil && resp.Request == nil {
		resp.Request = req // the hop before a redirect (sameAddress)
	}
	if err != nil || resp == nil || resp.Body == nil {
		h.use.end()
		return resp, err
	}
	resp.Body = &endOnClose{ReadCloser: resp.Body, end: h.use.end}
	if c := controlFrom(req.Context()); c != nil {
		resp.Body = c.closeAtFinish(resp.Body)
	}
	return resp, nil
}

func (h *hopTransport) roundTrip(req *http.Request) (*http.Response, error) {
	c := controlFrom(req.Context())
	cloned := false
	if c != nil {
		// this hop's stage events, not a late one of the hop before
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), c.trace(c.hopBegin())))
		// cookie handling happens here, not in http.Client.Jar (which is nil): same
		// AddCookie / SetCookies steps the client performs, but on the per-request jar
		if c.jar != nil {
			if cookies := c.jar.Cookies(req.URL); len(cookies) > 0 {
				req, cloned = req.Clone(req.Context()), true
				for _, ck := range cookies {
					req.AddCookie(ck)
				}
			}
		}
	}
	if c != nil {
		// the request was a POST (or another method) and a 301, 302 or 303 (a 300 in
		// okhttp and urlconnection style) made this hop a GET: the order of the
		// client's GET, not of its request with a body
		toGet := c.bodyMethod && (req.Method == http.MethodGet || req.Method == http.MethodHead)
		order, h1Order := []string(nil), []string(nil)
		if toGet {
			order, h1Order = c.getOrder, c.getH1Order
		}
		if co := c.cookieOrders; co != nil && len(req.Header.Values("Cookie")) > 0 {
			if toGet {
				order, h1Order = co.GetHeaderOrder, co.GetH1HeaderOrder
			} else {
				order, h1Order = co.HeaderOrder, co.H1HeaderOrder
			}
		}
		if order != nil {
			if !cloned {
				req, cloned = req.Clone(req.Context()), true
			}
			req.Header[http.HeaderOrderKey] = order
		}
		// the HTTP/1.1 order of this hop; nil on a GET hop: none, not the request's
		if h1Order != nil || toGet {
			req = req.WithContext(http.WithH1HeaderOrder(req.Context(), h1Order))
		}
	}
	// a key without values: no field on HTTP/1.1 and HTTP/2, and the HTTP/2 extra
	// headers (fhttp.patch) and HTTP/3 transport do not add their own either
	if c != nil && len(c.omit) > 0 {
		if !cloned {
			req, cloned = req.Clone(req.Context()), true
		}
		if req.Header == nil {
			req.Header = http.Header{}
		}
		for _, name := range c.omit {
			for key := range req.Header {
				if strings.EqualFold(key, name) {
					delete(req.Header, key)
				}
			}
			req.Header[http.CanonicalHeaderKey(name)] = []string{}
		}
	}
	// fhttp adds "Go-http-client/1.1" (HTTP/1.1) and "Go-http-client/2.0" (HTTP/2)
	// unless some spelling of User-Agent is present. A key without values means
	// "omit" to HTTP/1.1, HTTP/2 (third_party/patches/fhttp.patch) and HTTP/3.
	if req.Header["User-Agent"] == nil && req.Header["user-agent"] == nil {
		if !cloned {
			req = req.Clone(req.Context())
		}
		if req.Header == nil {
			req.Header = http.Header{}
		}
		req.Header["User-Agent"] = []string{}
	}
	plain := h.plain != nil && strings.EqualFold(req.URL.Scheme, "http")
	h2c := c != nil && c.requireProto == "h2"
	// the caller's Proxy-Authorization: on the first hop to an HTTP proxy that
	// forwards it (forwardProxyTransport decides further), never anywhere else
	if req.Response != nil || !plain || h2c || h.plain.proxy == nil {
		req = withoutProxyAuthorization(req)
	}
	rt := h.inner
	if plain {
		var err error
		if rt, err = h.plain.transport(h2c); err != nil {
			return nil, err
		}
	}
	resp, err := rt.RoundTrip(req)
	if c != nil && err == nil && resp != nil && resp.Body != nil {
		resp.Body = c.closeAtFinish(resp.Body) // a panic below (the jar, recordHop)
	}
	if c != nil && err == nil {
		c.hopReturned()
		if c.jar != nil {
			if rc := resp.Cookies(); len(rc) > 0 {
				c.jar.SetCookies(req.URL, rc)
			}
		}
		if c.follow && followsRedirect(req, resp, h.layer.followsMultipleChoices()) && !h.layer.refusesRedirect(req, resp) {
			c.recordHop(req, resp)
		}
	}
	return resp, err
}

// omits: the request removed this header (headers={name: None}).
func (c *reqControl) omits(name string) bool {
	for _, n := range c.omit {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// hopRecord: one redirect response of the request (Response.history).
type hopRecord struct {
	resp    *http.Response
	method  string
	url     string
	status  int
	proto   string
	header  http.Header
	cookies map[string]string
	body    []byte // decoded; nil when larger than historyBodyLimit
	elapsed float64
}

// historyBodyLimit: redirect bodies up to this size (raw and decoded) are kept.
// The capture is best effort and never holds the redirect up for long: a pause
// longer than historyStallLimit (or the read timeout, if shorter) or a capture
// longer than historyCaptureLimit drops the body (content b"") and the redirect is
// followed. (Go's client itself only drains up to 2 KiB before following; requests
// reads the whole body under the read timeout.) Content-Length is usually gone by
// now (fhttp drops it when it added Accept-Encoding), so it only skips the read when
// it is still present.
const (
	historyBodyLimit    = 64 << 10
	historyStallLimit   = 500 * time.Millisecond
	historyCaptureLimit = 2 * time.Second
)

// followsRedirect: the responses http.Client follows (net/http redirectBehavior), a 300
// too with multipleChoices (okhttp and urlconnection style, FollowMultipleChoices):
// 301/302/303, and 307/308 when the body can be sent again. Only these are recorded
// in Response.history; any other 3xx is the final response and keeps its body.
func followsRedirect(req *http.Request, resp *http.Response, multipleChoices bool) bool {
	if resp.Header.Get("Location") == "" {
		return false
	}
	switch resp.StatusCode {
	case http.StatusMultipleChoices:
		return multipleChoices
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
		return true
	case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		// decided on the first request; a follow-up hop exists only if it could be
		// replayed (the hop itself carries no GetBody)
		noBody := req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0
		return req.GetBody != nil || noBody || req.Response != nil
	}
	return false
}

func (c *reqControl) recordHop(req *http.Request, resp *http.Response) {
	rec := hopRecord{resp: resp, method: req.Method, url: req.URL.String(), status: resp.StatusCode,
		proto: resp.Proto, header: resp.Header.Clone(), cookies: map[string]string{}}
	for _, ck := range resp.Cookies() {
		rec.cookies[ck.Name] = ck.Value
	}
	c.mu.Lock()
	if !c.hopStart.IsZero() {
		rec.elapsed = time.Since(c.hopStart).Seconds() // this hop, up to its headers (as requests)
	}
	c.mu.Unlock()
	if resp.Body != nil && underWrappers(resp.Body) != http.NoBody {
		var raw []byte
		complete := false
		// complete: read to EOF, the connection goes back to the pool; otherwise it
		// is closed (the client would only drain 2 KiB of it anyway)
		if resp.ContentLength <= historyBodyLimit {
			raw, complete = c.captureRedirectBody(resp.Body)
		} else { // declared larger: not read at all
			_ = resp.Body.Close()
		}
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		if complete {
			rec.body = raw
			if enc := resp.Header.Get("Content-Encoding"); enc != "" && !resp.Uncompressed {
				dec := http.DecompressBodyByType(io.NopCloser(bytes.NewReader(raw)), enc)
				decoded, derr := io.ReadAll(io.LimitReader(dec, historyBodyLimit+1))
				_ = dec.Close()
				switch {
				case derr != nil: // undecodable: keep the bytes as received
				case len(decoded) > historyBodyLimit:
					rec.body = nil
				default:
					rec.body = decoded
				}
			}
		}
	} else {
		rec.body = []byte{}
	}
	c.mu.Lock()
	c.history = append(c.history, rec)
	c.mu.Unlock()
}

// captureRedirectBody reads body up to historyBodyLimit within the stall and capture
// limits, then closes it; complete=false means larger, paused, too slow or failed.
// A limit closes the transport body, also under a decompressor (closing a zstd
// decoder during its Read blocks), and only once (HTTP/2 would reset the stream again
// on the final Close).
func (c *reqControl) captureRedirectBody(body io.ReadCloser) (raw []byte, complete bool) {
	transport, body := limitTransport(body)
	defer func() { _ = body.Close() }() // a decompressor closes transport through it
	pause := historyStallLimit
	if c.read > 0 && c.read < pause {
		pause = c.read
	}
	abort := func() { _ = transport.Close() } // ends a pending Read
	stall := time.AfterFunc(pause, abort)
	defer stall.Stop()
	slow := time.AfterFunc(historyCaptureLimit, abort)
	defer slow.Stop()
	buf := make([]byte, 0, 4<<10)
	chunk := make([]byte, 16<<10)
	for {
		n, err := body.Read(chunk)
		buf = append(buf, chunk[:n]...)
		switch {
		case len(buf) > historyBodyLimit:
			return nil, false
		case err == io.EOF:
			return buf, true
		case err != nil:
			return nil, false
		}
		if !stall.Stop() { // fired while this read returned data
			return nil, false
		}
		stall.Reset(pause)
	}
}

// limitTransport returns body with a onceCloser around its transport body: under the
// decompressor, also when tamamo's wrappers are around that (underWrappers), else
// around body.
func limitTransport(body io.ReadCloser) (*onceCloser, io.ReadCloser) {
	var transport *onceCloser
	if http.ReplaceCompressedBody(underWrappers(body), func(b io.ReadCloser) io.ReadCloser {
		transport = &onceCloser{ReadCloser: b}
		return transport
	}) {
		return transport, body
	}
	transport = &onceCloser{ReadCloser: body}
	return transport, transport
}

// onceCloser: Close runs the underlying Close once (the others wait for it).
type onceCloser struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (o *onceCloser) Close() error {
	o.once.Do(func() { o.err = o.ReadCloser.Close() })
	return o.err
}

// historyPayload: the recorded redirects before final (oldest first).
func (c *reqControl) historyPayload(final *http.Response) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []map[string]any{}
	for _, rec := range c.history {
		if rec.resp == final {
			continue
		}
		item := map[string]any{"status": rec.status, "url": rec.url, "method": rec.method,
			"usedProtocol": rec.proto, "headers": rec.header, "cookies": rec.cookies, "elapsed": rec.elapsed}
		if rec.body != nil {
			item["body"] = base64.StdEncoding.EncodeToString(rec.body)
		} else {
			item["body"] = nil
		}
		out = append(out, item)
	}
	return out
}

// installRequestControl: deadlines come from the request context rather than
// http.Client.Timeout (fixed at session creation, so it would silently ignore a
// per-request timeout), CheckRedirect reads allow_redirects from the control of each
// request (checkRedirect), FollowMultipleChoices follows the layer, and the hop hook
// goes in front of the transport.
func installRequestControl(client tls_client.HttpClient, plain *plainConfig, layer httpLayer) error {
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Ptr || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return errors.New("unexpected tls-client client type")
	}
	c := v.Elem().FieldByName("Client")
	if !c.IsValid() || c.Type() != reflect.TypeOf((*http.Client)(nil)).Elem() {
		return errors.New("tls-client: embedded http.Client not found")
	}
	timeout := c.FieldByName("Timeout")
	if !timeout.IsValid() || !timeout.CanSet() {
		return errors.New("tls-client: http.Client.Timeout is not settable")
	}
	timeout.SetInt(0)
	jar := c.FieldByName("Jar")
	if !jar.IsValid() || !jar.CanSet() {
		return errors.New("tls-client: http.Client.Jar is not settable")
	}
	jar.Set(reflect.Zero(jar.Type())) // cookies: per-request jar in hopTransport
	check := c.FieldByName("CheckRedirect")
	multiple := c.FieldByName("FollowMultipleChoices")
	if !check.CanSet() || !multiple.CanSet() {
		return errors.New("tls-client: http.Client redirect fields are not settable")
	}
	check.Set(reflect.ValueOf(checkRedirect(layer.redirectPolicy())))
	multiple.SetBool(layer.followsMultipleChoices())
	return swapTransport(client, func(rt http.RoundTripper) http.RoundTripper {
		h := &hopTransport{inner: rt, layer: layer}
		if plain != nil {
			h.plain = newPlainRoutes(client, *plain, layer, rt)
		}
		return h
	})
}

// checkRedirect: CheckRedirect of every session client. The requests of a session
// share its client, so allow_redirects is not set on the client: each redirect reads
// it from the control of its own request. policy is the layer's redirect policy, nil
// for fhttp's default (defaultCheckRedirect: 20 redirects; TestCheckRedirectIsFhttpsDefault).
func checkRedirect(policy func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if c := controlFrom(req.Context()); c != nil && !c.follow {
			return http.ErrUseLastResponse
		}
		if policy != nil {
			return policy(req, via)
		}
		if len(via) > 20 {
			return errors.New("stopped after 20 redirects")
		}
		return nil
	}
}

// closeClient closes a session's connections: CloseIdleConnections, then the full
// close of the transports underneath (HTTP/3 transports keep their UDP sockets and
// goroutines through CloseIdleConnections).
// Requests still running on the session (a session is also removed after one of
// its requests failed) finish first: the full close waits for them.
// after runs once the client is closed. Each step reports its panic and the rest
// run: a step skipped would leave HTTP/3 sockets or the session's entries for good.
func closeClient(client tls_client.HttpClient, after func()) {
	safeDo("session close", client.CloseIdleConnections)
	tr := clientTransport(client)
	closer, ok := tr.(interface{ Close() })
	if !ok {
		safeDo("session close", after)
		return
	}
	closeAll := func() {
		safeDo("session close", closer.Close)
		safeDo("session close", after)
	}
	if hop, isHop := tr.(*hopTransport); isHop {
		hop.use.whenIdle(func() {
			safeDo("session close", client.CloseIdleConnections)
			closeAll()
		})
		return
	}
	closeAll()
}

// clientTransport returns the Transport of the http.Client inside a tls-client
// HttpClient (nil when there is none).
func clientTransport(client tls_client.HttpClient) http.RoundTripper {
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Ptr || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil
	}
	c := v.Elem().FieldByName("Client")
	if !c.IsValid() || c.Type() != reflect.TypeOf((*http.Client)(nil)).Elem() {
		return nil
	}
	tr, _ := c.FieldByName("Transport").Interface().(http.RoundTripper)
	return tr
}

// holdSession counts the request as using its session from now until ctl.finish
// (its body read or its stream closed): the session's transports stay open for
// all of its hops, also between redirects, when no response is open. False when
// the session was removed (and is closing) after the client was looked up.
func holdSession(client tls_client.HttpClient, ctl *reqControl) bool {
	hop, ok := clientTransport(client).(*hopTransport)
	if !ok {
		return true
	}
	if !hop.use.acquire() {
		return false
	}
	ctl.addRelease(hop.use.end) // the first release, so the last to run
	return true
}

// dialWithContext returns as soon as ctx is done even when the inner dialer
// ignores it (a late connection is closed).
func dialWithContext(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if ctx.Done() == nil {
		return dial(ctx)
	}
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := dial(ctx)
		ch <- result{conn, err}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// ---------------------------------------------------------------------------
// body reader: idle read timeout + size limit + error tagging
// ---------------------------------------------------------------------------

type controlledBody struct {
	io.ReadCloser
	ctl   *reqControl
	limit int64
	n     int64
}

func (b *controlledBody) Read(p []byte) (int, error) {
	b.ctl.mu.Lock()
	b.ctl.armLocked("body", b.ctl.read)
	b.ctl.mu.Unlock()
	n, err := b.ReadCloser.Read(p)
	b.ctl.mu.Lock()
	b.ctl.armLocked("body", 0)
	if errors.Is(err, io.EOF) && b.ctl.bodyDone.IsZero() {
		b.ctl.bodyDone = time.Now()
	}
	b.ctl.mu.Unlock()
	b.n += int64(n)
	if b.limit > 0 && b.n > b.limit {
		err = &bodyTooLarge{limit: b.limit}
		b.ctl.cancel(err)
		return n, err
	}
	if err != nil && !errors.Is(err, io.EOF) {
		if cause := context.Cause(b.ctl.ctx); cause != nil {
			return n, cause
		}
	}
	return n, err
}

// ---------------------------------------------------------------------------
// error classification
// ---------------------------------------------------------------------------

func errorPayload(err error, ctl *reqControl) map[string]any {
	kind, stage := classifyError(err, ctl)
	msg := err.Error()
	var routeErr *routeError
	if errors.As(err, &routeErr) {
		msg = routeErr.msg // without the `Get "URL": ` of http.Client, which names the hop again
	}
	if ctl != nil {
		if cause := context.Cause(ctl.ctx); cause != nil && kind != "request" {
			var st *stageTimeout
			var pm *protocolMismatch
			if errors.As(cause, &st) || errors.Is(cause, errCancelled) || errors.As(cause, &pm) {
				msg = cause.Error()
			}
		}
	}
	if kind == "protocol" && http11Required(err) {
		msg += " (the server serves this request over HTTP/1.1 only: http_version='1.1')"
	}
	out := map[string]any{"status": 0, "body": msg, "errorKind": kind, "errorStage": stage}
	if kind == "proxy" && finalProxyError(err) {
		out["errorFinal"] = true // not retryable, unlike the other proxy failures
	}
	if ctl != nil {
		out["requestId"] = ctl.id
		out["elapsed"] = time.Since(ctl.start).Seconds()
		// redirects already followed: the request reached a server even when this hop
		// failed before sending anything (retries= must not replay a POST then)
		ctl.mu.Lock()
		out["redirects"] = len(ctl.history)
		ctl.mu.Unlock()
	}
	return out
}

func classifyError(err error, ctl *reqControl) (kind, stage string) {
	stage = "request"
	if ctl != nil {
		stage = ctl.currentStage()
		if stage == "headers" {
			stage = "read"
		}
		cause := context.Cause(ctl.ctx)
		var st *stageTimeout
		var big *bodyTooLarge
		var pm *protocolMismatch
		switch {
		case errors.As(cause, &pm):
			return "protocol", "connect"
		case errors.As(cause, &st):
			if st.stage == "total" {
				return "timeout", stage
			}
			return st.kind(), st.stage
		case errors.Is(cause, errCancelled):
			return "cancelled", stage
		case errors.Is(cause, errStreamClosed):
			return "stream_closed", stage
		case errors.As(cause, &big):
			return "body_too_large", "body"
		}
	}
	var big *bodyTooLarge
	if errors.As(err, &big) {
		return "body_too_large", "body"
	}
	// dialing: the hop had not connected, so a failure that only a dial has can be
	// told by its text. Later the text can come from the response (a malformed
	// status line or header names anything), and the request may have gone out.
	dialing := ctl == nil || stage == "connect"
	var notSent *http2.NotSentError
	if errors.As(err, &notSent) {
		// the server ended the new HTTP/2 connection before the request went out
		stage = "connect"
	}
	var headerErr *http2.RequestHeaderError
	if errors.As(err, &headerErr) {
		return "invalid_request", "request"
	}
	var routeErr *routeError
	if errors.As(err, &routeErr) {
		return routeErr.kind, "request"
	}
	var locationErr *http.LocationError // a Location that is not a URL: as one that names no host
	if errors.As(err, &locationErr) {
		return "invalid_request", "request"
	}
	// fhttp's default redirect policy: "stopped after 20 redirects"
	if msg := err.Error(); strings.Contains(msg, "stopped after ") && strings.HasSuffix(msg, " redirects") {
		return "too_many_redirects", "request"
	}
	var refused *alpnRefusedError
	var h2cRefused *tls_client.H2CRefusedError
	if errors.As(err, &refused) || errors.As(err, &h2cRefused) {
		return "protocol", "connect"
	}
	if stage != "body" && http11Required(err) {
		// the same request over HTTP/2 or HTTP/3 meets it again. A GOAWAY or QUIC close
		// does not say which request the server refuses, so every request of the
		// connection that waits for its response gets it, as in Chrome
		// (ERR_HTTP_1_1_REQUIRED, which it sends again over HTTP/1.1); one that the
		// server did not process is sent once more first (fhttp setGoAway), and
		// fails at the connect stage (NotSentError). Not once its response has begun:
		// that one was served
		return "protocol", stage
	}
	var pe *proxyDialError
	if errors.As(err, &pe) {
		if isTimeout(pe.err) {
			return "connect_timeout", "connect"
		}
		return "proxy", "connect"
	}
	var ps *proxyStreamError
	if errors.As(err, &ps) {
		if finalProxyError(ps.err) {
			return "proxy", stage
		}
		if stage == "connect" {
			return "connect", stage
		}
		return "connection_closed", stage
	}
	if isTimeout(err) {
		if stage == "connect" {
			return "connect_timeout", stage
		}
		if stage == "write" {
			return "write_timeout", stage
		}
		return "read_timeout", stage
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns", "connect"
	}
	// the words of the failure itself, not those of the URL or of what the server
	// sent (errorText): a path such as /proxy/upload names no failure
	text := strings.ToLower(errorText(err))
	if isTLSError(err, dialing) || dialing && strings.Contains(text, "server gave http response to https client") {
		switch {
		case dialing:
			return "tls", "connect"
		case tlsBreak(err) && stage == "connect":
			return "connect", stage // a new HTTP/2 connection, before the request went out
		case tlsBreak(err):
			return "connection_closed", stage
		}
		return "tls", stage // a refusal after the handshake (TLS 1.3 refuses a client certificate so)
	}
	// a proxy that tls-client's own dialer reached (keepUpstreamProxy: SOCKS5 while
	// HTTP/3 races) fails with text alone
	if dialing && (strings.Contains(text, "proxy") || strings.Contains(text, "socks")) {
		return "proxy", "connect"
	}
	// a refused dial by its number: also when a transport dials again on its own (a
	// request that a closed connection did not send). Its text needs no check: while
	// the hop connects, any failure that is no other kind is "connect" (below).
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(wsaECONNREFUSED)) ||
		errors.Is(err, syscall.Errno(wsaENETUNREACH)) || errors.Is(err, syscall.Errno(wsaEHOSTUNREACH)) {
		return "connect", "connect"
	}
	// "connection abort": Linux's ECONNABORTED, "connection was aborted": Windows'
	// WSAECONNABORTED (a write after the peer's reset)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.Errno(wsaECONNRESET)) ||
		errors.Is(err, syscall.Errno(wsaECONNABORTED)) || errors.Is(err, syscall.Errno(wsaENETRESET)) ||
		(runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(errorNetnameDeleted))) ||
		errors.Is(err, syscall.EPIPE) || (runtime.GOOS == "darwin" && errors.Is(err, syscall.Errno(darwinEPROTOTYPE))) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, http2.ErrPingFailed) || strings.Contains(text, "connection reset") ||
		strings.Contains(text, "broken pipe") || strings.Contains(text, "server closed") ||
		strings.Contains(text, "forcibly closed") || strings.Contains(text, "connection abort") ||
		strings.Contains(text, "connection was aborted") || strings.Contains(text, "goaway") ||
		strings.Contains(text, "unexpected eof") || strings.HasSuffix(text, ": eof") || text == "eof" {
		if stage == "connect" {
			return "connect", stage
		}
		return "connection_closed", stage
	}
	if stage == "connect" {
		return "connect", stage
	}
	return "request", stage
}

// Windows Sockets error numbers (winerror.h), matched by number: they are not
// syscall.ECONNRESET and the like on Windows, and their text follows the language
// of the system. Other systems' errno numbers stay below 10000.
const (
	wsaENETUNREACH  = 10051
	wsaENETRESET    = 10052
	wsaECONNABORTED = 10053
	wsaECONNRESET   = 10054
	wsaETIMEDOUT    = 10060 // not a Timeout() on Windows, unlike ETIMEDOUT elsewhere
	wsaECONNREFUSED = 10061
	wsaEHOSTUNREACH = 10065
	// ERROR_NETNAME_DELETED: a connection reset, as Windows reports it for an
	// overlapped read or write (I/O completion); 64 is another error on other systems
	errorNetnameDeleted = 64
	// EPROTOTYPE: macOS's error for a write that races the peer's reset; 41 is
	// another error on other systems
	darwinEPROTOTYPE = 41
)

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.Errno(wsaETIMEDOUT)) {
		return true
	}
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

// isTLSError: a failure of TLS by its type (an alert, sent or received, is a
// net.OpError of "remote error" or "local error"; over QUIC, a CRYPTO_ERROR
// close), or while the hop connects (dialing) also by its text, as some TLS
// stacks give text alone. Later the text can be the response's.
func isTLSError(err error, dialing bool) bool {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	var verify *tls.CertificateVerificationError
	// crypto/tls's: the connection to an https:// proxy that carries a CONNECT tunnel
	var stdRecord crandtls.RecordHeaderError
	var stdVerify *crandtls.CertificateVerificationError
	var leg *errLegTLS
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalid) ||
		errors.As(err, &alert) || errors.As(err, &record) || errors.As(err, &verify) ||
		errors.As(err, &stdRecord) || errors.As(err, &stdVerify) || errors.As(err, &leg) {
		return true
	}
	// a QUIC connection closed with a TLS alert (0x100 + the alert): it names no
	// type of crypto/tls, and its text can be the peer's reason phrase
	var transport *quic.TransportError
	if errors.As(err, &transport) && transport.ErrorCode.IsCryptoError() {
		return true
	}
	if inChain(err, func(e error) bool {
		op, ok := e.(*net.OpError)
		return ok && (op.Op == "remote error" || op.Op == "local error")
	}) {
		return true
	}
	if !dialing {
		return false
	}
	text := errorText(err)
	return strings.Contains(text, "tls:") || strings.Contains(text, "x509:") || strings.Contains(text, "certificate")
}

// tlsBreak: a TLS failure after the handshake that another attempt may not meet:
// a record damaged on the way (bad_record_mac, either side's; bytes that we read
// and that are no TLS record) or the peer's internal_error (mostly a loaded
// server), also as the close of a QUIC connection. The connection broke, as by a
// reset, and the request may have gone out. Any other failure repeats: a refusal
// (TLS 1.3 refuses a client certificate after the handshake), a certificate that
// fails the check (a handshake that a 0-RTT request went ahead of), a renegotiation
// that we decline (TLS 1.2: unexpected_message or no_renegotiation) or that the
// peer gets wrong, a message that the peer cannot decode. A record of ours whose
// header is damaged on the way gets the peer's unexpected_message, record_overflow
// or protocol_version instead of bad_record_mac: failures that repeat give those
// alerts too, so they count as such.
func tlsBreak(err error) bool {
	if isCertificateError(err) {
		return false
	}
	if alert, remote, ok := tlsAlert(err); ok {
		return alert == 20 || remote && alert == 80 // bad_record_mac, internal_error
	}
	var record tls.RecordHeaderError
	var stdRecord crandtls.RecordHeaderError // the connection to an https:// proxy (CONNECT)
	return errors.As(err, &record) || errors.As(err, &stdRecord)
}

// http11Required: the server refused the request over HTTP/2 or HTTP/3 and asks
// for HTTP/1.1 (HTTP_1_1_REQUIRED, H3_VERSION_FALLBACK): IIS and Apache do so for
// a TLS 1.2 renegotiation, which HTTP/2 forbids (RFC 9113 9.2.1), as to ask for a
// client certificate only for some paths, and IIS for Windows authentication.
func http11Required(err error) bool {
	var stream http2.StreamError
	var away http2.GoAwayError
	var h3 *http3.Error
	return errors.As(err, &stream) && stream.Code == http2.ErrCodeHTTP11Required ||
		errors.As(err, &away) && away.ErrCode == http2.ErrCodeHTTP11Required ||
		errors.As(err, &h3) && h3.Remote && h3.ErrorCode == http3.ErrCodeVersionFallback
}

// tlsAlert: the TLS alert that ended the connection, sent (remote = false) or
// received: crypto/tls and utls give it as a "local error" or "remote error" with
// their unexported "type alert uint8", QUIC closes with CRYPTO_ERROR 0x100 + it.
func tlsAlert(err error) (alert uint64, remote, ok bool) {
	inChain(err, func(e error) bool {
		op, isOp := e.(*net.OpError)
		if !isOp || op.Op != "remote error" && op.Op != "local error" {
			return false
		}
		v := reflect.ValueOf(op.Err)
		if !v.IsValid() || v.Kind() != reflect.Uint8 {
			return false
		}
		alert, remote, ok = v.Uint(), op.Op == "remote error", true
		return true
	})
	if ok {
		return alert, remote, true
	}
	var transport *quic.TransportError
	if errors.As(err, &transport) && transport.ErrorCode.IsCryptoError() {
		return uint64(transport.ErrorCode - 0x100), transport.Remote, true
	}
	return 0, false, false
}

// inChain: whether match holds for err or for an error that it wraps, also
// through errors that wrap several (Unwrap() []error, as quic-go's TransportError
// and fmt.Errorf with more than one %w do), where errors.Unwrap stops.
func inChain(err error, match func(error) bool) bool {
	for err != nil {
		if match(err) {
			return true
		}
		switch e := err.(type) {
		case interface{ Unwrap() error }:
			err = e.Unwrap()
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				if inChain(inner, match) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

// errorText: the words of err that name its failure. Without the `Get "URL": `
// that http.Client puts before it, without the reason phrase of an HTTP/3 or QUIC
// close that the peer sent, and without what the message quotes: the status line
// or header line of a malformed response, a GOAWAY's debug data, a URL. The
// server or the caller chose those words.
func errorText(err error) string {
	for {
		ue, ok := err.(*url.Error)
		if !ok || ue.Err == nil {
			break
		}
		err = ue.Err
	}
	text := err.Error()
	var h3 *http3.Error
	if errors.As(err, &h3) && h3.Remote && h3.ErrorMessage != "" {
		text = withoutReason(text, h3.Error(), h3.ErrorMessage)
	}
	var app *quic.ApplicationError
	if errors.As(err, &app) && app.Remote && app.ErrorMessage != "" {
		text = withoutReason(text, app.Error(), app.ErrorMessage)
	}
	var transport *quic.TransportError
	if errors.As(err, &transport) && transport.Remote && transport.ErrorMessage != "" {
		text = withoutReason(text, transport.Error(), transport.ErrorMessage)
	}
	return quotedText.ReplaceAllString(text, `""`)
}

// withoutReason: text with the error message full, which ends in ": " + reason,
// ending before it.
func withoutReason(text, full, reason string) string {
	return strings.Replace(text, full, strings.TrimSuffix(full, ": "+reason), 1)
}

// quotedText: a string as Go's %q writes it.
var quotedText = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
