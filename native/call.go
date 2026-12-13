package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	http "github.com/bogdanfinn/fhttp"
	http2 "github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/httptrace"
	"github.com/bogdanfinn/quic-go-utls/http3"
	tls_client "github.com/bogdanfinn/tls-client"
	src "github.com/bogdanfinn/tls-client/cffi_src"
)

func jsonOut(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		return C.CString(`{"status":0,"body":"response encoding failed","errorKind":"request"}`)
	}
	return C.CString(string(b))
}

func failure(kind, msg string, ctl *reqControl) map[string]any {
	out := map[string]any{"status": 0, "body": msg, "errorKind": kind, "errorStage": "request"}
	if ctl != nil {
		out["requestId"] = ctl.id
	}
	return out
}

// safeCall runs the work of an exported entry point: a panic on the calling
// goroutine (a Go bug, e.g. in vendored code) becomes an internal-error failure
// instead of taking down the host (Python) process. Panics on goroutines the
// transport starts itself cannot be recovered here.
func safeCall(work func() map[string]any) (out map[string]any) {
	defer func() {
		if r := recover(); r != nil {
			out = failure("request", fmt.Sprintf("internal error: %v", r), nil)
		}
	}()
	return work()
}

// tamamo_ca_add reads the CAs of verify='ca.pem' or proxy_verify='ca.pem' when the
// session is created: {"id"} names them in the payloads ("caId", "proxyCaId"),
// {"error"} says why the file cannot be used.
//
//export tamamo_ca_add
func tamamo_ca_add(pem *C.char, length C.int) *C.char {
	data := C.GoBytes(unsafe.Pointer(pem), length)
	out := safeCall(func() map[string]any {
		id, err := addCAs(data)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{"id": id}
	})
	return jsonOut(out)
}

// tamamo_cert_add reads the client certificate of cert= or proxy_cert= when the
// session is created: the certificate chain and its private key (key is the same
// file again for a single PEM file). {"id"} names them in the payloads ("certId",
// "proxyCertId"), {"error", "file"} says why the certificate file ("cert") or the
// key file ("key") cannot be used.
//
//export tamamo_cert_add
func tamamo_cert_add(cert *C.char, certLength C.int, key *C.char, keyLength C.int) *C.char {
	certPEM := C.GoBytes(unsafe.Pointer(cert), certLength)
	keyPEM := C.GoBytes(unsafe.Pointer(key), keyLength)
	out := safeCall(func() map[string]any {
		id, err := addClientCert(certPEM, keyPEM)
		var fileErr *certFileError
		if errors.As(err, &fileErr) {
			return map[string]any{"error": fileErr.msg, "file": fileErr.file}
		} else if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{"id": id}
	})
	return jsonOut(out)
}

// tamamo_host: noProxyHost for tamamo/_proxies.py no_proxy_host, so that the first hop
// (matched in Python) and the redirect hops (matched here) compare one form of a name.
// The input is a JSON string, read as the request payloads are; {"host"} is the result.
//
//export tamamo_host
func tamamo_host(input *C.char) *C.char {
	raw := []byte(C.GoString(input))
	return jsonOut(safeCall(func() map[string]any {
		var host string
		if err := json.Unmarshal(raw, &host); err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{"host": noProxyHost(host)}
	}))
}

// safeDo: safeCall for entry points without a result; the panic goes to stderr.
func safeDo(name string, work func()) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "tamamo: %s: internal error: %v\n", name, r)
		}
	}()
	work()
}

//export tamamo_call
func tamamo_call(input *C.char) *C.char {
	rawInput := []byte(C.GoString(input))
	return jsonOut(safeCall(func() map[string]any { return runCall(rawInput) }))
}

func runCall(rawInput []byte) map[string]any {
	var in src.RequestInput
	if err := json.Unmarshal(rawInput, &in); err != nil {
		return failure("invalid_request", "invalid input: "+err.Error(), nil)
	}
	opts := decodeRequestOptions(rawInput)
	if opts.Describe {
		port, stop, err := startDescribeServer()
		if err != nil {
			return failure("request", "local server for describe: "+err.Error(), nil)
		}
		defer stop()
		in.RequestUrl = "https://localhost:" + port + "/"
		in.ProxyUrl, in.InsecureSkipVerify, opts.Stream = nil, true, false
	}
	ctl := newReqControl(opts.RequestId, opts, in.FollowRedirects)
	ctl.bodyMethod = !strings.EqualFold(in.RequestMethod, http.MethodGet) && !strings.EqualFold(in.RequestMethod, http.MethodHead)
	if !registerRequest(ctl) { // cancelled before the call started
		ctl.cancel(errCancelled)
		out := errorPayload(errCancelled, ctl)
		ctl.finish()
		return out
	}
	streamed := false
	defer func() {
		if !streamed {
			unregisterRequest(ctl)
			ctl.finish()
		}
	}()

	sessionProxy := ""
	if in.ProxyUrl != nil {
		sessionProxy = *in.ProxyUrl
	}
	client, session, withSession, clientErr := createPatchedClient(in, rawInput)
	// a session removed (by a failed request) right after the lookup is closing:
	// its replacement is built on the next lookup
	for tries := 0; clientErr == nil && !holdSession(client, ctl); tries++ {
		if tries == 3 {
			return failure("request", "session was closed concurrently", ctl)
		}
		client, session, withSession, clientErr = createPatchedClient(in, rawInput)
	}
	if clientErr != nil {
		return failure("configuration", "client creation failed: "+clientErr.Error(), ctl)
	}
	if opts.RedirectRoutes != nil && in.FollowRedirects && !opts.Describe {
		ctl.router = newHopRouter(opts.RedirectRoutes, in, rawInput, sessionProxy, ctl)
	}
	// a space in the query, "a%2Fb c" in the path: sent escaped, as by browsers and requests
	in.RequestUrl = http.RequestReference(in.RequestUrl)
	req, clientErr := src.BuildRequest(in)
	if clientErr != nil {
		return failure("invalid_request", clientErr.Error(), ctl)
	}
	req, nameErr := asciiRequest(req) // redirect hops: hopTransport.RoundTrip
	if nameErr != nil {
		return failure("invalid_request", nameErr.Error(), ctl)
	}
	headerStyle := decodeSessionExtras(rawInput).HeaderStyle
	httpUrlHosts := headerStyle == "okhttp"
	if httpUrlHosts {
		req = httpUrlRequest(req) // its redirects: the client, by the context
	}
	// cookies: a fresh RFC 6265 jar per call, seeded from the Python jar; explicit
	// per-request cookies (requestCookies) override same-name jar cookies for this URL
	ctl.jar = newRequestJar()
	ctl.jar.httpUrl = httpUrlHosts
	ctl.jar.seed(opts.Jar)
	if len(in.RequestCookies) > 0 && req.URL != nil {
		pairs := map[string]string{}
		for _, c := range in.RequestCookies {
			if c.Name != "" {
				pairs[c.Name] = c.Value
			}
		}
		ctl.jar.override(req.URL, pairs)
	}
	trace := &connTrace{}
	// the stage events: per hop (hopTransport.roundTrip)
	ctx := httptrace.WithClientTrace(ctl.ctx, trace.clientTrace())
	if len(opts.H2Headers) > 0 {
		ctx = http2.WithExtraHeaders(ctx, opts.H2Headers)
	}
	if opts.OwnHeaderOrder {
		ctx = http3.WithOwnHeaderOrder(ctx)
	}
	if opts.H3Priority != "" {
		ctx = http3.WithPriority(ctx, opts.H3Priority)
	}
	if len(opts.H1HeaderOrder) > 0 {
		ctx = http.WithH1HeaderOrder(ctx, opts.H1HeaderOrder)
	}
	if httpUrlHosts {
		ctx = http.WithHttpUrlHosts(ctx)
	}
	if headerStyle == "okhttp" || headerStyle == "urlconnection" {
		ctx = http.WithLocationFragment(ctx)
	}
	req = req.WithContext(withControl(ctx, ctl))
	resp, err := wrapClient(client, sessionProxy).Do(req)
	// a redirect may end on the session of another route: its failure breaks that
	// session, and its connection carries the fingerprint
	hopSession, hopClient := ctl.router.lastHop(session, client)
	if err != nil {
		out := errorPayload(err, ctl)
		// a broken session is rebuilt on the next call; a cancelled or timed-out
		// request leaves the pool usable (the transport already dropped the conn),
		// and so does one HTTP/2 refused to send, or one that marked HTTP/3 broken
		// for the server (the session remembers that and uses TCP)
		var headerErr *http2.RequestHeaderError
		var h3Broken *tls_client.HTTP3BrokenError
		if withSession && !isControlCause(ctl) && !errors.As(err, &headerErr) && !errors.As(err, &h3Broken) && !isRouteError(err) {
			if !removePatchedSession(hopSession, hopClient) {
				src.RemoveSession(hopSession) // an upstream-built session
			}
		}
		return out
	}
	ctl.headersDone(opts.Stream)
	resp.Body = &controlledBody{ReadCloser: resp.Body, ctl: ctl}
	body := resp.Body
	if !resp.Uncompressed {
		body = http.DecompressBodyByType(resp.Body, resp.Header.Get("Content-Encoding"))
	}
	if opts.MaxBodyBytes > 0 {
		// counted after decompression: a small gzip body must not expand past the limit
		body = &decodedLimit{ReadCloser: body, ctl: ctl, limit: opts.MaxBodyBytes}
	}

	payload := map[string]any{"status": resp.StatusCode, "headers": resp.Header, "usedProtocol": resp.Proto,
		"target": "", "requestId": ctl.id}
	if withSession {
		payload["sessionId"] = session
	}
	if resp.Request != nil && resp.Request.URL != nil {
		payload["target"] = resp.Request.URL.String()
	}

	if opts.Stream {
		finishPayload(payload, in, rawInput, hopClient, resp, trace, ctl, true)
		id := openStream(ctl, body, resp.Body)
		payload["streamId"] = id
		streamed = true
		return payload
	}

	data, readErr := io.ReadAll(body)
	_ = body.Close()
	if readErr != nil {
		out := errorPayload(readErr, ctl)
		if withSession && !isControlCause(ctl) {
			if !removePatchedSession(hopSession, hopClient) {
				src.RemoveSession(hopSession) // an upstream-built session
			}
		}
		return out
	}
	ctl.mu.Lock()
	if ctl.bodyDone.IsZero() {
		ctl.bodyDone = time.Now()
	}
	ctl.mu.Unlock()
	payload["body"] = base64.StdEncoding.EncodeToString(data)
	finishPayload(payload, in, rawInput, hopClient, resp, trace, ctl, false)
	return payload
}

func withControl(ctx context.Context, ctl *reqControl) context.Context {
	return context.WithValue(ctx, controlKey{}, ctl)
}

// isControlCause: the request ended because of our own cancel/timeout.
func isControlCause(ctl *reqControl) bool {
	cause := context.Cause(ctl.ctx)
	if cause == nil {
		return false
	}
	var st *stageTimeout
	var big *bodyTooLarge
	return errors.Is(cause, errCancelled) || errors.As(cause, &st) || errors.As(cause, &big)
}

func finishPayload(payload map[string]any, in src.RequestInput, rawInput []byte, client tls_client.HttpClient,
	resp *http.Response, trace *connTrace, ctl *reqControl, headersOnly bool) {
	var finalURL *url.URL
	if resp.Request != nil {
		finalURL = resp.Request.URL
	}
	payload["cookies"] = ctl.jar.valuesFor(finalURL)
	payload["jarDelta"] = ctl.jar.delta()
	payload["history"] = ctl.historyPayload(resp)
	info := map[string]any{}
	trace.report(info, resp)
	delete(info, "request_headers")
	remote, local := ctl.addresses()
	if remote != "" {
		info["remote_address"] = remote
	}
	if local != "" {
		info["local_address"] = local
	}
	timings := ctl.timings()
	if headersOnly {
		timings["body"] = nil
	}
	info["timings"] = timings
	payload["connectionInfo"] = info
	if wantsFingerprint(rawInput) {
		var target *url.URL
		if resp.Request != nil {
			target = resp.Request.URL
		}
		fp := fingerprintForSession(in, rawInput, client, target)
		if fp == nil {
			fp = map[string]any{}
		}
		trace.report(fp, resp)
		payload["fingerprint"] = fp
	}
}

// ---------------------------------------------------------------------------
// native response streams: tamamo_call with "stream": true returns the
// head plus a streamId; Python pulls the body with tamamo_stream_read into
// its own buffer (no base64, bounded memory) and must call
// tamamo_stream_close (also on early exit / GC).
// ---------------------------------------------------------------------------

var errStreamClosed = errors.New("stream closed")

type nativeStream struct {
	mu     sync.Mutex
	ctl    *reqControl
	body   io.ReadCloser // decoded body
	raw    io.ReadCloser
	eof    atomic.Bool
	closed bool
}

var streams = struct {
	sync.Mutex
	m map[string]*nativeStream
}{m: map[string]*nativeStream{}}

var streamSeq atomic.Uint64

func openStream(ctl *reqControl, body, raw io.ReadCloser) string {
	id := ctl.id
	if id == "" {
		id = "stream-" + time.Now().Format("150405.000000000") + "-" + itoa(streamSeq.Add(1))
	}
	streams.Lock()
	streams.m[id] = &nativeStream{ctl: ctl, body: body, raw: raw}
	streams.Unlock()
	return id
}

func itoa(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func lookupStream(id string) *nativeStream {
	streams.Lock()
	defer streams.Unlock()
	return streams.m[id]
}

//export tamamo_stream_read
func tamamo_stream_read(streamId *C.char, buf unsafe.Pointer, size C.int) *C.char {
	id := C.GoString(streamId)
	return jsonOut(safeCall(func() map[string]any { return readStream(id, buf, int(size)) }))
}

func readStream(id string, buf unsafe.Pointer, size int) map[string]any {
	s := lookupStream(id)
	if s == nil {
		return failure("stream_closed", "stream is closed", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return failure("stream_closed", "stream is closed", s.ctl)
	}
	if s.eof.Load() || size <= 0 {
		return map[string]any{"status": 1, "n": 0, "eof": s.eof.Load()}
	}
	dst := unsafe.Slice((*byte)(buf), size)
	n, err := 0, error(nil)
	for spins := 0; n == 0 && err == nil && spins < 100; spins++ {
		n, err = s.body.Read(dst)
	}
	if errors.Is(err, io.EOF) {
		s.eof.Store(true)
		err = nil
	}
	if err != nil {
		out := errorPayload(err, s.ctl)
		out["n"] = n
		return out
	}
	return map[string]any{"status": 1, "n": n, "eof": s.eof.Load()}
}

func closeStream(id string) {
	streams.Lock()
	s := streams.m[id]
	delete(streams.m, id)
	streams.Unlock()
	if s == nil {
		return
	}
	if !s.eof.Load() {
		s.ctl.cancel(errStreamClosed) // unblocks a read in progress
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		_ = s.body.Close()
		_ = s.raw.Close()
	}
	s.mu.Unlock()
	unregisterRequest(s.ctl)
	s.ctl.finish()
}

//export tamamo_stream_close
func tamamo_stream_close(streamId *C.char) {
	id := C.GoString(streamId)
	safeDo("stream close", func() { closeStream(id) })
}

// decodedLimit enforces max_content_size on the decoded body.
type decodedLimit struct {
	io.ReadCloser
	ctl   *reqControl
	limit int64
	n     int64
}

func (d *decodedLimit) Read(p []byte) (int, error) {
	n, err := d.ReadCloser.Read(p)
	d.n += int64(n)
	if d.n > d.limit {
		tooLarge := &bodyTooLarge{limit: d.limit}
		d.ctl.cancel(tooLarge)
		return n, tooLarge
	}
	return n, err
}
