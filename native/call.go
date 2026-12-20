package native

import (
	"bytes"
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

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	http2 "github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	"github.com/yokai7482/tamamo/native/third_party/quic-go-utls/http3"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
)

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

// internalErrors receives safeDo's reports (tests capture them).
var internalErrors io.Writer = os.Stderr

// safeDo: safeCall for entry points without a result; the panic goes to stderr.
func safeDo(name string, work func()) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(internalErrors, "tamamo: %s: internal error: %v\n", name, r)
		}
	}()
	work()
}

// rawBodyKey holds the response body in a payload of tamamo_call_raw: framedOut
// writes it after the JSON instead of base64 in it.
const rawBodyKey = "\x00body"

func runCall(rawInput []byte) map[string]any { return runCallWith(rawInput, nil, false) }

// runCallWith: reqBody, the raw request body (tamamo_call_raw; nil: requestBody of the
// JSON); rawOut: the response body under rawBodyKey, not base64 under "body".
func runCallWith(rawInput, reqBody []byte, rawOut bool) map[string]any {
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
	// a session closed (Session.close, reset_connection) right after the lookup:
	// a new one is built on the next lookup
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
	if len(reqBody) > 0 {
		req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(reqBody)), int64(len(reqBody))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(reqBody)), nil }
	} else if opts.UploadId != "" {
		u := lookupUpload(opts.UploadId)
		if u == nil {
			return failure("invalid_request", "request body: unknown upload "+opts.UploadId, ctl)
		}
		// the end of the request (its timeout, a cancel, the last byte of a streamed
		// response) ends a write that waits and forgets the upload: the HTTP/1.1
		// transport waits for its write loop, which waits for the body
		id := opts.UploadId
		context.AfterFunc(ctl.ctx, func() { releaseUpload(id) })
		if opts.UploadLength == 0 {
			// a declared empty body: the source must be empty too
			var one [1]byte
			n, err := io.ReadFull(u.pr, one[:])
			if n > 0 {
				return failure("invalid_request", "request body: longer than its Content-Length 0", ctl)
			}
			var source *uploadSourceError
			if errors.As(err, &source) {
				return failure("invalid_request", source.Error(), ctl)
			}
			req.Body = http.NoBody // EOF, or the context ended: the round trip fails with it
		} else {
			// no GetBody: a redirect or a retry on a new connection cannot resend it
			req.Body, req.ContentLength = &uploadBody{pr: u.pr, declared: opts.UploadLength, ctl: ctl}, opts.UploadLength
		}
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
	// a redirect may end on the session of another route, whose connection carries
	// the fingerprint
	_, hopClient := ctl.router.lastHop(session, client)
	if err != nil {
		// the session stays as it is, as a browser's does: the transports drop a
		// failed connection themselves, and the session keeps its other connections,
		// its TLS tickets and the servers where HTTP/3 is broken (it was rebuilt
		// after any failure that was not a timeout or a cancel)
		return errorPayload(err, ctl)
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

	data, readErr := readAll(body)
	if readErr != nil {
		return errorPayload(readErr, ctl)
	}
	ctl.mu.Lock()
	if ctl.bodyDone.IsZero() {
		ctl.bodyDone = time.Now()
	}
	ctl.mu.Unlock()
	if rawOut {
		payload[rawBodyKey], payload["bodyLen"] = data, len(data)
	} else {
		payload["body"] = base64.StdEncoding.EncodeToString(data)
	}
	finishPayload(payload, in, rawInput, hopClient, resp, trace, ctl, false)
	return payload
}

// readAll reads body to its end and closes it, also after a panic in the read (a
// decoder of the server's bytes).
func readAll(body io.ReadCloser) ([]byte, error) {
	defer func() { _ = body.Close() }()
	return io.ReadAll(body)
}

func withControl(ctx context.Context, ctl *reqControl) context.Context {
	return context.WithValue(ctx, controlKey{}, ctl)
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

func readStream(id string, dst []byte) map[string]any {
	size := len(dst)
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
	// also after a panic in a close: the request ends, and its finish closes the
	// bodies of its hops (closeAtFinish)
	defer func() {
		unregisterRequest(s.ctl)
		s.ctl.finish()
	}()
	if !s.eof.Load() {
		s.ctl.cancel(errStreamClosed) // unblocks a read in progress
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		_ = s.body.Close()
		_ = s.raw.Close()
	}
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
