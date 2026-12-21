package tamamo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/yokai7482/tamamo/native"
)

// Session sends requests as one client profile: its TLS and HTTP/2/HTTP/3 fingerprint,
// its default headers and their order. It keeps connections and cookies between
// requests, follows redirects with the browser's rules and is safe for concurrent use.
// It mirrors the Python tamamo.Session.
type Session struct {
	id      string
	profile string // "" for a custom (JA3) session
	os      string
	style   string
	custom  map[string]any // the "customTlsClient" object, nil for a profile session
	// chromeDefaults: the custom session fills its gaps from the latest Chrome
	chromeDefaults bool
	customALPN     []string

	headers         headerList
	profilePriority bool
	headerOrder     []string

	followRedirects       bool
	keepCookies           bool
	verify                bool
	randomExtensionOrder  bool
	disableSessionTickets bool
	tlsResumption         *bool
	caID, certID          string
	proxyCaID             string
	proxyCertID           string
	proxyVerify           *bool
	proxyAuth             string
	proxy, udpProxy       string
	envProxies            map[string]envProxy // the environment's, by scheme ("http", "https", "all")
	noProxy               *noProxy
	derived               sync.Map // the engine sessions of other routes (sessionIDFor)
	serverName            string
	localAddress          string
	keepALPN              bool
	httpVersion           string
	forceHTTP1            bool
	disableHTTP3          bool
	resolve               map[string][]string
	dns                   string
	tcpSyn                string // the OS whose SYN the connections send ("": the kernel's)
	maxContentSize        int64
	timeouts              Timeouts

	retry   Retry
	jar     cookieJar
	echo    clientJar // an http.Client with Jar: s (cookies.go)
	sockets sync.Map  // the open WebSockets (*WebSocket)
	// the requests in flight (requestId) and the open response bodies (streamId) of
	// the session and its derived sessions, which Close ends
	requests sync.Map
	streams  sync.Map
	closed   atomic.Bool
	done     chan struct{} // closed by Close: ends a retry's pause
}

// NewSession creates a session. Without options it is the latest Chrome on its
// default OS. An invalid option returns an *Error of kind "session_configuration".
func NewSession(opts ...Option) (*Session, error) {
	s, err := newSession(opts)
	if err != nil {
		return nil, err
	}
	s.followRedirects, s.keepCookies = true, true
	return s, nil
}

// Transport is an http.RoundTripper that sends each request as a profile, one hop
// per call: it does not follow redirects and keeps no cookies, which is what an
// http.Client expects of its Transport.
type Transport struct{ s *Session }

// NewTransport returns a Transport. An http.Client over it follows redirects with
// net/http's rules, not the browser's (which method and headers a redirect keeps, the
// header order of the next hop): Session.Client follows them as the browser does and
// should be preferred.
func NewTransport(opts ...Option) (*Transport, error) {
	s, err := newSession(opts)
	if err != nil {
		return nil, err
	}
	return &Transport{s: s}, nil
}

// RoundTrip sends one request (see Session.Do).
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) { return t.s.Do(req) }

// Close closes the transport's connections.
func (t *Transport) Close() error { return t.s.Close() }

func newSession(opts []Option) (*Session, error) {
	cfg := defaultConfig()
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	if len(cfg.errors) > 0 {
		return nil, configError("%s", cfg.errors[0])
	}
	s := &Session{id: uuid.NewString(), done: make(chan struct{}), verify: cfg.verify, randomExtensionOrder: cfg.randomExtensionOrder,
		disableSessionTickets: cfg.disableSessionTickets, keepALPN: cfg.keepALPN, forceHTTP1: cfg.forceHTTP1,
		disableHTTP3: cfg.disableHTTP3, serverName: cfg.serverName, localAddress: cfg.localAddress,
		maxContentSize: cfg.maxContentSize, timeouts: cfg.timeouts}
	if cfg.custom != nil && cfg.profile != "" {
		return nil, configError("ja3_string cannot be combined with client_identifier")
	}
	if cfg.custom != nil {
		// checked before the profile: a malformed JA3 is the first error, as in Python
		if err := checkJA3(cfg.custom.JA3); err != nil {
			return nil, err
		}
	}
	profile, err := validateProfile(cfg.profile)
	if err != nil {
		return nil, err
	}
	if s.os, err = validateOS(cfg.os, profile); err != nil {
		return nil, err
	}
	styleProfile := profile
	if cfg.custom != nil {
		styleProfile = "" // a ja3 session has no profile: raw unless WithHeaderStyle says otherwise
	}
	if s.style, err = resolveHeaderStyle(styleProfile, cfg.headerStyle); err != nil {
		return nil, err
	}
	if s.proxy, err = proxyURL(cfg.proxy, "proxy"); err != nil {
		return nil, err
	}
	if s.udpProxy, err = proxyURL(cfg.udpProxy, "udp_proxy"); err != nil {
		return nil, err
	}
	if s.httpVersion, err = normalizeVersion(cfg.httpVersion); err != nil {
		return nil, err
	}
	var alpn []string
	if cfg.custom != nil {
		alpn = cfg.custom.ALPNProtocols
	}
	if err := checkProtocol(s.httpVersion, s.forceHTTP1, s.disableHTTP3, s.keepALPN, s.udpProxy, "", alpn); err != nil {
		return nil, err
	}
	identity := profile
	if cfg.custom != nil {
		identity = ""
	}
	if err := checkClientProtocol(s.httpVersion, identity, s.style); err != nil {
		return nil, err
	}
	if cfg.verify && cfg.caFile != "" {
		if s.caID, err = caFile(cfg.caFile, "verify"); err != nil {
			return nil, err
		}
	}
	if cfg.certFile != "" {
		if s.certID, err = certFile(cfg.certFile, cfg.keyFile, "cert"); err != nil {
			return nil, err
		}
	}
	switch strings.ToLower(cfg.proxyAuth) {
	case "basic", "digest", "ntlm", "negotiate", "auto":
		s.proxyAuth = strings.ToLower(cfg.proxyAuth)
	default:
		return nil, configError("proxy_auth must be one of 'basic', 'digest', 'ntlm', 'negotiate', 'auto', got %q",
			cfg.proxyAuth)
	}
	if cfg.proxyVerify != nil {
		v := *cfg.proxyVerify
		s.proxyVerify = &v
		if cfg.proxyCAFile != "" {
			if s.proxyCaID, err = caFile(cfg.proxyCAFile, "proxy_verify"); err != nil {
				return nil, err
			}
		}
	}
	if cfg.proxyCertFile != "" {
		if s.proxyCertID, err = certFile(cfg.proxyCertFile, cfg.proxyKeyFile, "proxy_cert"); err != nil {
			return nil, err
		}
	}
	// the environment as it is now: http_proxy / https_proxy / all_proxy and NO_PROXY,
	// unless WithProxy is given ("" included) or WithTrustEnv(false); WithNoProxy wins
	// over NO_PROXY
	envNoProxy := &noProxy{}
	if cfg.trustEnv && !cfg.proxySet {
		if s.envProxies, envNoProxy, err = readEnvironment(cfg.environ()); err != nil {
			return nil, err
		}
	}
	s.noProxy = envNoProxy
	if cfg.noProxy != nil {
		rules, perr := parseNoProxy(cfg.noProxy, "no_proxy")
		if perr != nil {
			return nil, perr
		}
		s.noProxy = rules
	}
	retry, rerr := cfg.retry.checked()
	if rerr != nil {
		return nil, rerr
	}
	s.retry = retry
	if cfg.tlsResumption != nil && *cfg.tlsResumption && cfg.disableSessionTickets {
		return nil, configError("tls_resumption=True cannot be combined with disable_session_tickets=True")
	}
	if s.resolve, err = resolveMap(cfg.resolve); err != nil {
		return nil, err
	}
	if s.dns, err = dnsServer(cfg.dns); err != nil {
		return nil, err
	}
	if s.tcpSyn, err = tcpSynTarget(cfg.tcpSyn, cfg.custom == nil, s.os); err != nil {
		return nil, err
	}
	if s.tcpSyn != "" && s.proxy != "" {
		return nil, configError("%s", synProxyMessage)
	}
	if s.udpProxy != "" {
		l := strings.ToLower(s.udpProxy)
		if !strings.HasPrefix(l, "socks5://") && !strings.HasPrefix(l, "socks5h://") {
			return nil, configError("udp_proxy must be a socks5:// proxy (QUIC goes through its UDP ASSOCIATE)")
		}
	}
	// the default headers come from the profile (the latest Chrome for a ja3 session)
	s.headers = defaultHeaderList(profile, s.os, s.style)
	for i, f := range s.headers {
		if strings.EqualFold(f.name, "priority") {
			// the profile's own Priority: a request can tell it from one the caller set
			s.headers[i].profile, s.profilePriority = true, true
		}
	}
	for _, f := range cfg.headers {
		s.headers.set(f)
	}
	if len(cfg.headerOrder) > 0 {
		s.headerOrder = cfg.headerOrder
	}
	s.profile = profile
	if cfg.custom != nil {
		if s.custom, err = customData(cfg.custom, s.httpVersion); err != nil {
			return nil, err
		}
		s.profile, s.chromeDefaults, s.customALPN = "", !cfg.custom.NoChromeDefaults, cfg.custom.ALPNProtocols
	}
	switch {
	case cfg.disableSessionTickets:
		off := false
		s.tlsResumption = &off
	case cfg.tlsResumption != nil:
		v := *cfg.tlsResumption
		s.tlsResumption = &v
	case s.custom == nil:
		v := resumesByDefault(s.profile)
		s.tlsResumption = &v
	}
	return s, nil
}

// h3Identity is _h3Identity: the profile whose HTTP/2 and HTTP/3 traits apply.
func (s *Session) h3Identity() string {
	if s.custom == nil {
		return s.profile
	}
	if s.chromeDefaults {
		return "*chrome"
	}
	return ""
}

// alpn: the ALPN list of a custom session, nil for none.
func (s *Session) alpn() []string { return s.customALPN }

// jarSnapshot: the "jar" payload field (empty for a transport).
func (s *Session) jarSnapshot() []jarCookie {
	if !s.keepCookies {
		return []jarCookie{}
	}
	return s.jar.snapshot()
}

// Profile returns the session's profile, or "" for a custom (JA3) session.
func (s *Session) Profile() string { return s.profile }

// OS returns the client OS whose headers the session sends.
func (s *Session) OS() string { return s.os }

// Headers returns a copy of the session's default headers (the profile's and
// WithHeaders') and their order.
func (s *Session) Headers() (http.Header, []string) {
	h := make(http.Header, len(s.headers))
	order := make([]string, 0, len(s.headers))
	for _, f := range s.headers {
		h[f.name] = append(h[f.name], f.value)
		order = append(order, f.name)
	}
	return h, order
}

// Client returns an http.Client that sends its requests through the session. The
// session follows redirects itself (with the browser's rules) and keeps the cookies,
// so the client's Jar is nil and its CheckRedirect is never called. (A client with
// Jar: s works too: see SetCookies.)
func (s *Session) Client() *http.Client { return &http.Client{Transport: s} }

// Close closes the session's connections. Requests already sent fail with an *Error
// of kind "cancelled", response bodies still open with one of kind "stream_closed",
// a request waiting to be retried with one of kind "session_closed" and WebSockets
// still open with one of kind "websocket_closed" (code 1006).
func (s *Session) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	close(s.done)
	// a request registers itself before it checks closed (do), so each one is either
	// cancelled here or sees the session closed
	s.requests.Range(func(id, _ any) bool {
		native.Cancel(id.(string))
		return true
	})
	s.streams.Range(func(_, b any) bool {
		b.(*streamBody).abort()
		return true
	})
	native.CloseSession(s.id)
	s.derived.Range(func(id, _ any) bool {
		native.CloseSession(id.(string))
		return true
	})
	s.sockets.Range(func(ws, _ any) bool {
		ws.(*WebSocket).closeNative()
		return true
	})
	return nil
}

// RoundTrip is Do, so that a Session is an http.RoundTripper.
func (s *Session) RoundTrip(req *http.Request) (*http.Response, error) { return s.Do(req) }

type headerOrderKey struct{}
type extraHeaderOrderKey struct{}
type timeoutsKey struct{}

// ContextWithHeaderOrder returns a context whose requests send their headers in this
// order (Python: header_order= of a request), in place of the profile's. Headers it
// does not name follow in sorted order, as with Python's header_order=. To keep the
// profile's order and only place the headers you add, use ContextWithExtraHeaderOrder.
func ContextWithHeaderOrder(ctx context.Context, order ...string) context.Context {
	return context.WithValue(ctx, headerOrderKey{}, append([]string(nil), order...))
}

// ContextWithExtraHeaderOrder returns a context whose requests send the headers they
// add to the session's in this order. The profile's (and WithHeaders') headers keep
// their positions, also when the request sets their value; the added headers follow
// them, the ones named here first in this order, then the others in sorted order
// (an http.Header has no order). It is how to send added headers in the order of a
// Python headers= dict, which keeps the order its keys were set in. It applies to
// DialWebSocket too.
func ContextWithExtraHeaderOrder(ctx context.Context, names ...string) context.Context {
	return context.WithValue(ctx, extraHeaderOrderKey{}, append([]string(nil), names...))
}

// extraHeaderOrder: the names of ContextWithExtraHeaderOrder, nil without them.
func extraHeaderOrder(ctx context.Context) []string {
	if ctx == nil {
		return nil
	}
	names, _ := ctx.Value(extraHeaderOrderKey{}).([]string)
	return names
}

// ContextWithTimeouts returns a context whose requests take these limits instead of
// the session's (Python: timeout= of a request). A deadline of the context still
// lowers Total.
func ContextWithTimeouts(ctx context.Context, t Timeouts) context.Context {
	return context.WithValue(ctx, timeoutsKey{}, t)
}

// Do sends a request and returns the response. The response body streams from the
// connection and must be closed; it is already decompressed (Content-Encoding and
// Content-Length are removed then, and Response.Uncompressed is set).
//
// The request's context cancels the request and a body still being read; its deadline
// also limits the exchange up to the response headers (Timeouts.Total). A Body with a
// GetBody function (bytes.Reader, strings.Reader, bytes.Buffer bodies of
// http.NewRequest) of up to 1 MiB is sent from memory; another body is streamed.
// The Host field overrides the Host header. Errors are *Error.
func (s *Session) Do(req *http.Request) (*http.Response, error) {
	req = s.echo.request(req)
	resp, err := s.doRetrying(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Session) do(req *http.Request) (*http.Response, error) {
	closeBody := func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = "GET"
	}
	safe := safeURL(req.URL)
	if s.closed.Load() {
		closeBody()
		return nil, requestError("session_closed", method, safe, "the session is closed")
	}
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		closeBody()
		e := requestError("cancelled", method, safe, "request cancelled before it was sent: %v", err)
		e.ctxErr = err
		return nil, e
	}
	timeouts, _ := s.requestTimeouts(ctx)
	order, _ := ctx.Value(headerOrderKey{}).([]string)

	body, stream, err := readRequestBody(req)
	if err != nil {
		closeBody()
		return nil, requestError("invalid_request", method, safe, "reading the request body: %v", err)
	}
	requestID := strings.ReplaceAll(uuid.NewString(), "-", "")
	plan, err := s.buildRequest(req, order, timeouts, body, requestID)
	if err != nil {
		if stream != nil {
			_ = stream.Close()
		}
		return nil, err
	}
	input, err := json.Marshal(plan.payload)
	if err != nil {
		if stream != nil {
			_ = stream.Close()
		}
		return nil, requestError("invalid_request", method, safe, "encoding the request: %v", err)
	}
	if stream != nil {
		native.UploadOpen(requestID)
		go pumpUpload(requestID, stream)
	}
	// endUpload: the request no longer reads its body; closing it (as a RoundTripper
	// must) ends a Read of pumpUpload that still waits. It may run more than once.
	endUpload := func() {}
	if stream != nil {
		endUpload = func() {
			native.UploadRelease(requestID)
			_ = stream.Close()
		}
	}
	s.requests.Store(requestID, struct{}{})
	if s.closed.Load() {
		native.Cancel(requestID) // Close ran before the request was registered
	}
	// while the call runs, a cancel only cancels it: the engine releases the upload once
	// it has it, and ending the upload before that would fail the call as an unknown upload
	// (one Cancel per request: a second one, after the body has ended, would leave the
	// engine a tombstone for nothing)
	cancel := sync.OnceFunc(func() { native.Cancel(requestID) })
	stop := context.AfterFunc(ctx, cancel)
	res := native.CallRaw(input, body.data)
	s.requests.Delete(requestID)
	if _, failed := res["errorKind"]; failed {
		endUpload()
		stop()
		return nil, s.errorFrom(res, method, safe, ctx)
	}
	var r callResult
	if err := remarshal(res, &r); err != nil {
		stop()
		if id, ok := res["streamId"].(string); ok {
			native.StreamClose(id)
		}
		endUpload()
		return nil, requestError("protocol", method, safe, "reading the engine's result: %v", err)
	}
	if s.keepCookies {
		s.jar.apply(r.JarDelta)
	}
	info := newResponseInfo(&r, plan)
	resp := buildResponse(req, &r, info, s.serverName)
	sb := &streamBody{session: s, streamID: r.StreamID, method: method, url: safe, ctx: ctx, stop: stop,
		info: info}
	resp.Body = sb
	if r.StreamID == "" {
		endUpload()
	} else if stream != nil {
		// the response may come before the whole body went (an HTTP/2 server that
		// answers while it still reads it): the upload ends with the response's body,
		// as in Python and Node.js (the engine also releases it when the request ends)
		// a cancel ends the upload too, while the response's body is still open, which
		// the caller may never read or close (at once if the context is done already):
		// after it cancels the request, so that the engine does not report the closed
		// upload as the request's error. One hook does both, in that order, in place of
		// the call's: AfterFunc runs two hooks in no fixed order. When the call's hook
		// has started already (stop returns false), this one does not cancel again but
		// waits for that Cancel to return (sync.OnceFunc), and then ends the upload.
		stop()
		stopUpload := context.AfterFunc(ctx, func() {
			cancel()
			endUpload()
		})
		sb.stop = func() bool {
			stopped := stopUpload()
			endUpload()
			return stopped
		}
		sb.endUpload = endUpload
	}
	if r.StreamID != "" {
		s.streams.Store(r.StreamID, sb)
		if s.closed.Load() {
			sb.abort() // Close ran before the body was registered
		}
	}
	return resp, nil
}

// readRequestBody: a replayable body of up to uploadChunk bytes is read now and sent
// with the call; another is returned as stream, to be sent through an upload pipe.
func readRequestBody(req *http.Request) (requestBody, io.ReadCloser, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return requestBody{}, nil, nil
	}
	if req.GetBody != nil && req.ContentLength >= 0 && req.ContentLength <= uploadChunk {
		data, err := io.ReadAll(io.LimitReader(req.Body, uploadChunk+1))
		_ = req.Body.Close()
		if err != nil {
			return requestBody{}, nil, err
		}
		if len(data) == 0 {
			return requestBody{}, nil, nil // as in requests, an empty body is none
		}
		return requestBody{data: data, byteBody: true}, nil, nil
	}
	length := req.ContentLength
	if length <= 0 {
		length = -1 // 0 with a Body: the length is unknown (net/http's convention)
	}
	return requestBody{upload: true, length: length, byteBody: true}, &onceCloser{ReadCloser: req.Body}, nil
}

// onceCloser closes a streamed request body once: do closes it when the request no
// longer reads it, while pumpUpload may still wait in its Read and close it after.
type onceCloser struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (c *onceCloser) Close() error {
	c.once.Do(func() { c.err = c.ReadCloser.Close() })
	return c.err
}

// pumpUpload copies a request body into the engine's upload pipe.
func pumpUpload(id string, body io.ReadCloser) {
	defer func() { _ = body.Close() }()
	buf := make([]byte, 64<<10)
	for {
		n, err := body.Read(buf)
		if n > 0 && native.UploadWrite(id, buf[:n]) < 0 {
			return // the request no longer reads the body
		}
		if err == io.EOF {
			native.UploadClose(id, nil)
			return
		}
		if err != nil {
			msg := "reading the request body: " + err.Error()
			native.UploadClose(id, &msg)
			return
		}
	}
}

// callResult is the engine's result of a streamed call (native/call.go).
type callResult struct {
	Status         int                 `json:"status"`
	Headers        map[string][]string `json:"headers"`
	UsedProtocol   string              `json:"usedProtocol"`
	Target         string              `json:"target"`
	RequestID      string              `json:"requestId"`
	StreamID       string              `json:"streamId"`
	JarDelta       []jarChange         `json:"jarDelta"`
	History        []historyEntry      `json:"history"`
	ConnectionInfo map[string]any      `json:"connectionInfo"`
	Fingerprint    map[string]any      `json:"fingerprint"`
}

type historyEntry struct {
	Status       int                 `json:"status"`
	URL          string              `json:"url"`
	Method       string              `json:"method"`
	UsedProtocol string              `json:"usedProtocol"`
	Headers      map[string][]string `json:"headers"`
	Elapsed      float64             `json:"elapsed"`
}

// remarshal converts the engine's result (Go values of its own types) into v.
func remarshal(res map[string]any, v any) error {
	data, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// buildResponse makes the http.Response of a result.
func buildResponse(req *http.Request, r *callResult, info *ResponseInfo, serverName string) *http.Response {
	header := make(http.Header, len(r.Headers))
	for k, v := range r.Headers {
		if strings.HasSuffix(k, ":") { // fhttp's order keys, never on the wire
			continue
		}
		header[k] = v
	}
	resp := &http.Response{StatusCode: r.Status, Status: fmt.Sprintf("%d %s", r.Status, http.StatusText(r.Status)),
		Proto: r.UsedProtocol, Header: header, ContentLength: -1, Request: req}
	if major, minor, ok := http.ParseHTTPVersion(r.UsedProtocol); ok {
		resp.ProtoMajor, resp.ProtoMinor = major, minor
	}
	switch header.Get("Content-Encoding") {
	case "gzip", "br", "deflate", "zstd":
		// the engine decodes these (native/call.go DecompressBodyByType)
		header.Del("Content-Encoding")
		header.Del("Content-Length")
		resp.Uncompressed = true
	default:
		if n, err := strconv.ParseInt(header.Get("Content-Length"), 10, 64); err == nil && n >= 0 {
			resp.ContentLength = n
		}
	}
	if req.Method == http.MethodHead || r.Status == http.StatusNoContent || r.Status == http.StatusNotModified {
		resp.ContentLength = 0
	}
	if r.Target != "" && r.Target != req.URL.String() {
		if u, err := url.Parse(r.Target); err == nil {
			final := req.Clone(req.Context())
			final.URL, final.Host = u, ""
			if len(r.History) > 0 {
				final.Method = r.History[len(r.History)-1].nextMethod(req.Method)
			}
			resp.Request = final
		}
	}
	if resp.Request.URL.Scheme == "https" {
		resp.TLS = info.connectionState(resp.Request.URL.Hostname(), serverName)
	}
	return resp
}

// nextMethod: the method of the request after this redirect (a 301 or 302 POST and
// any 303 but HEAD become a GET).
func (h historyEntry) nextMethod(method string) string {
	m := strings.ToUpper(h.Method)
	if m == "" {
		m = method
	}
	switch h.Status {
	case 303:
		if m != http.MethodHead {
			return http.MethodGet
		}
	case 301, 302:
		if m == http.MethodPost {
			return http.MethodGet
		}
	}
	return m
}

var (
	userinfoRe  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#]*@`)
	authValueRe = regexp.MustCompile(`\b((?i:basic|bearer|ntlm|negotiate))\s+([A-Za-z0-9._~+/=-]+)`)
	authWords   = regexp.MustCompile(`(?i)^(challenge|message|authentication|authenticate|authenticates|negotiate|` +
		`realm|tokens?|and|or|with|without|only|from|the|under|against|is|in|goes|answers?)(?:[^A-Za-z0-9._~+/-]|$)`)
)

// redact drops credentials from an engine message (tamamo/__init__.py _redact).
func redact(text string) string {
	text = userinfoRe.ReplaceAllString(text, "${1}***@")
	return authValueRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := authValueRe.FindStringSubmatch(m)
		if authWords.MatchString(sub[2]) {
			return m
		}
		return sub[1] + " ***"
	})
}

// errorFrom turns a failed result into an *Error (_errorFromResult).
func (s *Session) errorFrom(res map[string]any, method, safe string, ctx context.Context) *Error {
	kind, _ := res["errorKind"].(string)
	if kind == "" {
		kind = "request"
	}
	msg, _ := res["body"].(string)
	if msg == "" {
		msg = "request failed"
	}
	e := &Error{Kind: kind, Message: redact(msg), Method: method, URL: safe}
	e.Stage, _ = res["errorStage"].(string)
	e.RequestID, _ = res["requestId"].(string)
	e.Final, _ = res["errorFinal"].(bool)
	switch v := res["redirects"].(type) {
	case float64:
		e.sent = v > 0
	case []any:
		e.sent = len(v) > 0
	case bool:
		e.sent = v
	}
	if ctx != nil {
		e.ctxErr = ctx.Err()
	}
	return e
}

// proxyURL is _proxyUrl: a proxy URL, checked now.
func proxyURL(value, option string) (string, error) {
	if value == "" {
		return "", nil
	}
	shown := value
	if scheme, rest, ok := strings.Cut(value, "://"); ok && strings.Contains(rest, "@") {
		shown = scheme + "://***@" + rest[strings.LastIndex(rest, "@")+1:]
	}
	schemes := []string{"http", "https", "socks5", "socks5h", "socks4", "socks4a"}
	if !strings.Contains(value, "://") {
		return "", configError("%s %q has no scheme; write it as http://host:port (or https://, socks5://, "+
			"socks5h://, socks4://, socks4a://)", option, shown)
	}
	scheme := strings.ToLower(value[:strings.Index(value, "://")])
	if !contains(schemes, scheme) {
		return "", configError("%s %q: unsupported scheme %q; use one of http://, https://, socks5://, socks5h://, "+
			"socks4://, socks4a://", option, shown, value[:strings.Index(value, "://")])
	}
	rest := value[strings.Index(value, "://")+3:]
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		for _, c := range rest[:at] {
			if !userinfoChar(c) {
				what := fmt.Sprintf("%q", string(c))
				hint := ""
				switch c {
				case ' ':
					what = "a space"
				case '\\':
					what, hint = "a backslash", ` (DOMAIN\user as DOMAIN%5Cuser)`
				}
				return "", configError("%s %q: the user name or password holds %s; write it as %s%s", option, shown,
					what, url.QueryEscape(string(c)), hint)
			}
		}
	}
	u, err := url.Parse(value)
	if err != nil {
		// a *url.Error quotes the whole URL, credentials included: only its cause
		var cause error = err
		if ue, ok := err.(*url.Error); ok {
			cause = ue.Err
		}
		if strings.Contains(cause.Error(), "port") {
			return "", configError("%s %q: invalid port", option, shown)
		}
		if _, ok := cause.(url.EscapeError); ok { // its text quotes the escape, maybe of the password
			return "", configError("%s %q: invalid percent-escape; write %% as %%25", option, shown)
		}
		return "", configError("%s %q: %s", option, shown, redact(cause.Error()))
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n > 65535 {
			return "", configError("%s %q: invalid port", option, shown)
		}
	}
	if u.Hostname() == "" {
		return "", configError("%s %q: no host", option, shown)
	}
	if badPercent.MatchString(value) {
		return "", configError("%s %q: invalid percent-escape; write %% as %%25", option, shown)
	}
	if u.Port() == "" && strings.HasPrefix(scheme, "socks") {
		return "", configError("%s %q: a SOCKS proxy needs a port (usually 1080)", option, shown)
	}
	return value, nil
}

var badPercent = regexp.MustCompile(`%([^0-9A-Fa-f]|.[^0-9A-Fa-f]|.?$)`)

func userinfoChar(c rune) bool {
	return c < 0x80 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		strings.ContainsRune("-._~!$&'()*+,;=:%@", c))
}

// normalizeVersion is _version.
func normalizeVersion(v string) (string, error) {
	switch strings.ToLower(v) {
	case "", "auto":
		return "auto", nil
	case "1", "1.1", "h1":
		return "1.1", nil
	case "2", "h2":
		return "2", nil
	case "3", "h3", "quic":
		return "3", nil
	}
	return "", configError("invalid http_version: %q", v)
}

// caFile is _caFile: the CAs of a PEM file, handed to the engine now.
func caFile(path, option string) (string, error) {
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		return "", configError("%s: %q is a directory; give a PEM file of CA certificates", option, path)
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return "", configError("%s: cannot read %q: %v", option, path, err)
	}
	res := native.CAAdd(pem)
	if id, ok := res["id"].(string); ok {
		return id, nil
	}
	msg, _ := res["error"].(string)
	if msg == "" {
		msg = "cannot be read"
	}
	return "", configError("%s: %q %s", option, path, msg)
}

// certFile is _certFile: a client certificate and its key (keyFile "" for one PEM
// file with both), handed to the engine now.
func certFile(certPath, keyPath, option string) (string, error) {
	if keyPath == "" {
		keyPath = certPath
	}
	read := func(path string) ([]byte, error) {
		if st, err := os.Stat(path); err == nil && st.IsDir() {
			return nil, configError("%s: %q is a directory, not a PEM file", option, path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, configError("%s: cannot read %q: %v", option, path, err)
		}
		return data, nil
	}
	certPEM, err := read(certPath)
	if err != nil {
		return "", err
	}
	keyPEM := certPEM
	if keyPath != certPath {
		if keyPEM, err = read(keyPath); err != nil {
			return "", err
		}
	}
	res := native.CertAdd(certPEM, keyPEM)
	if id, ok := res["id"].(string); ok {
		return id, nil
	}
	path := certPath
	if f, _ := res["file"].(string); f == "key" {
		path = keyPath
	}
	msg, _ := res["error"].(string)
	if msg == "" {
		msg = "cannot be read"
	}
	return "", configError("%s: %q %s", option, path, msg)
}

// resolveMap is _resolveMap: host names (lower case, no final dot) to IP addresses.
func resolveMap(in map[string][]string) (map[string][]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := map[string][]string{}
	for name, values := range in {
		host := strings.ToLower(strings.TrimRight(strings.TrimSpace(name), "."))
		if host == "" || strings.ContainsAny(host, "/:@[]% ") {
			return nil, configError("resolve: %q is not a host name", name)
		}
		if !isASCII(host) {
			res := native.Host(mustJSON(host))
			h, ok := res["host"].(string)
			if !ok || h == "" {
				return nil, configError("resolve: %q is not a host name", name)
			}
			host = h
		}
		labels := strings.Split(host, ".")
		bad := len(host) > 253
		for _, l := range labels {
			bad = bad || l == "" || len(l) > 63
		}
		if bad {
			return nil, configError("resolve: %q is not a host name (an empty label, a label longer than 63 "+
				"bytes or a name longer than 253)", name)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil, configError("resolve: %q is an IP address, not a host name", name)
		}
		if len(values) == 0 {
			return nil, configError("resolve: %q has no address", name)
		}
		for _, v := range values {
			addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(v), "[]"))
			if err != nil || strings.Contains(v, "%") {
				return nil, configError("resolve: %q: %q is not an IP address", name, v)
			}
			out[host] = append(out[host], addr.Unmap().String())
		}
	}
	return out, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func mustJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
}

// dnsServer is _dnsServer: a DNS-over-HTTPS URL or the IP address of a DNS server.
func dnsServer(dns string) (string, error) {
	if dns == "" {
		return "", nil
	}
	value := strings.TrimSpace(dns)
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		if u, err := url.Parse(strings.ReplaceAll(value, "{?dns}", "")); err == nil && u.Hostname() != "" {
			return value, nil
		}
	} else {
		server := value
		if strings.HasPrefix(strings.ToLower(server), "udp://") {
			server = server[len("udp://"):]
		}
		host, port, hasPort := server, "", false
		if strings.HasPrefix(server, "[") {
			h, rest, _ := strings.Cut(server[1:], "]")
			host = h
			if rest != "" {
				hasPort = true
				port = strings.TrimPrefix(rest, ":")
				if !strings.HasPrefix(rest, ":") {
					port = "x"
				}
			}
		} else if strings.Count(server, ":") == 1 {
			host, port, _ = strings.Cut(server, ":")
			hasPort = true
		}
		portOK := !hasPort
		if hasPort && port != "" && strings.Trim(port, "0123456789") == "" {
			n, err := strconv.Atoi(port)
			portOK = err == nil && n > 0 && n < 65536
		}
		if ip := net.ParseIP(host); ip != nil && !strings.Contains(host, "%") && portOK {
			return value, nil
		}
	}
	return "", configError("dns must be an https:// DNS-over-HTTPS URL or the IP address of a DNS server, not %q", dns)
}
