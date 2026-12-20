package native

// The session's proxy: options from the payload (proxy_auth, proxy_verify), the
// CONNECT dialer for http:// and https:// proxies, the SOCKS4 dialer, and the
// transport of http:// requests forwarded to an HTTP proxy. Also the CAs of
// verify='ca.pem', read the same way as proxy_verify='ca.pem'.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	crandtls "crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// proxyOptions: proxy_auth and proxy_verify of the session.
type proxyOptions struct {
	auth   string           // basic, digest, ntlm, auto
	verify bool             // check the https:// proxy's certificate
	roots  *x509.CertPool   // the CAs proxy_verify='ca.pem' trusts; nil = the system's
	cert   *tls.Certificate // proxy_cert=: presented when the proxy asks; nil = none
	// userAgent: the User-Agent of CONNECT requests, the one of the request that
	// built the session ("" = none), as browsers send theirs
	userAgent string
}

func proxyOptionsFrom(rawPayload []byte) (proxyOptions, error) {
	opts := proxyOptions{auth: proxyAuthBasic}
	var env struct {
		ProxyAuth   string `json:"proxyAuth"`
		ProxyVerify *bool  `json:"proxyVerify"`
		ProxyCaId   string `json:"proxyCaId"`
		ProxyCertId string `json:"proxyCertId"`
		UserAgent   string `json:"proxyUserAgent"`
	}
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		// fail closed: never fall back to Basic or to an unchecked proxy certificate
		return opts, fmt.Errorf("proxy options: %w", err)
	}
	if env.ProxyAuth != "" {
		if !validProxyAuth(env.ProxyAuth) {
			return opts, fmt.Errorf("unknown proxy_auth %q", env.ProxyAuth)
		}
		opts.auth = env.ProxyAuth
	}
	opts.verify = env.ProxyVerify == nil || *env.ProxyVerify
	opts.userAgent = env.UserAgent
	if env.ProxyCaId != "" {
		pool, err := caPool(env.ProxyCaId, "proxy_verify")
		if err != nil {
			return opts, err
		}
		opts.roots, opts.verify = pool, true
	}
	cert, err := clientCert(env.ProxyCertId, "proxy_cert")
	if err != nil {
		return opts, err
	}
	opts.cert = cert
	return opts, nil
}

// caPools: the CAs of verify='ca.pem' and proxy_verify='ca.pem', read once when the
// session is created (tamamo_ca_add): a file changed or removed later changes
// nothing. Named by the SHA-256 of the file and kept for the life of the process,
// one entry per distinct file.
var caPools = struct {
	sync.Mutex
	m map[string]*x509.CertPool
}{m: map[string]*x509.CertPool{}}

// addCAs: the id of the CAs of a PEM file, or why the file cannot be used.
func addCAs(data []byte) (string, error) {
	pool, err := parseCAs(data)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	id := hex.EncodeToString(sum[:])
	caPools.Lock()
	caPools.m[id] = pool
	caPools.Unlock()
	return id, nil
}

// parseCAs: every certificate of a PEM file. A certificate that cannot be read is
// an error, not skipped as AppendCertsFromPEM would: the CAs trusted would silently
// be fewer than the file holds.
func parseCAs(data []byte) (*x509.CertPool, error) {
	// a block must start the input or a line: after Notepad's UTF-8 BOM or a
	// leading space, pem.Decode would skip the first certificate
	data = bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), " \t\r\n")
	want := bytes.Count(data, []byte("-----BEGIN CERTIFICATE-----"))
	pool, got := x509.NewCertPool(), 0
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("holds a certificate that cannot be read (certificate %d: %v)", got+1, err)
		}
		pool.AddCert(cert)
		got++
	}
	if got == 0 {
		return nil, errors.New("holds no PEM certificate")
	}
	if got != want {
		return nil, fmt.Errorf("holds a certificate that is not valid PEM (%d of %d read)", got, want)
	}
	return pool, nil
}

// caPool: the CAs that tamamo_ca_add read, trusted instead of the system roots.
func caPool(id, option string) (*x509.CertPool, error) {
	caPools.Lock()
	pool := caPools.m[id]
	caPools.Unlock()
	if pool == nil {
		// fail closed: never fall back to the system roots
		return nil, fmt.Errorf("%s: unknown CA set %q", option, id)
	}
	return pool, nil
}

// serverRootsFrom: verify='ca.pem' - the CAs that the servers' certificates must chain
// to; nil = the system roots. insecure: the payload turns the check off, which
// a CA file contradicts.
func serverRootsFrom(rawPayload []byte, insecure bool) (*x509.CertPool, error) {
	var env struct {
		CaId string `json:"caId"`
	}
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		return nil, fmt.Errorf("verify: %w", err) // fail closed: never fall back to the system roots
	}
	if env.CaId == "" {
		return nil, nil
	}
	if insecure {
		// fail closed: a CA file never turns the check off
		return nil, errors.New("verify: a CA file with insecureSkipVerify")
	}
	return caPool(env.CaId, "verify")
}

// withRoots: the transport options that carry verify='ca.pem' to every TLS
// connection tls-client opens (HTTP/1.1, HTTP/2, HTTP/3).
func withRoots(opts *tls_client.TransportOptions, roots *x509.CertPool) *tls_client.TransportOptions {
	if roots == nil {
		return opts
	}
	if opts == nil {
		opts = &tls_client.TransportOptions{}
	}
	opts.RootCAs = roots
	return opts
}

// sessionProxy: a session's http:// or https:// proxy - its address, credentials
// and certificate check - shared by the CONNECT dialer and the http:// transport.
type sessionProxy struct {
	url       *url.URL // the default port filled in
	auth      *proxyAuth
	verify    bool
	roots     *x509.CertPool
	cert      *tls.Certificate // proxy_cert=; nil = none
	userAgent string           // of CONNECT requests; "" = none
}

// newSessionProxy: nil for no proxy and for SOCKS proxies.
func newSessionProxy(proxyUrl string, opts proxyOptions) (*sessionProxy, error) {
	lower := strings.ToLower(proxyUrl)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return nil, nil
	}
	parsed, err := url.Parse(proxyUrl)
	if err != nil {
		return nil, err
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("invalid proxy url %q", proxyUrl)
	}
	if parsed.Port() == "" {
		port := "443"
		if strings.EqualFold(parsed.Scheme, "http") {
			port = "80"
		}
		parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
	}
	return &sessionProxy{url: parsed, auth: newProxyAuth(opts.auth, parsed), verify: opts.verify, roots: opts.roots,
		cert: opts.cert, userAgent: opts.userAgent}, nil
}

// sessionProxyFrom: the session's http:// or https:// proxy with the payload's
// proxy_auth and proxy_verify; nil for no proxy and for SOCKS proxies.
func sessionProxyFrom(rawPayload []byte, proxyUrl string) (*sessionProxy, error) {
	if lower := strings.ToLower(proxyUrl); !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		// a direct or SOCKS session reads no proxy options: the payload of a request
		// whose redirects may take an HTTP proxy carries them for every session
		return nil, nil
	}
	opts, err := proxyOptionsFrom(rawPayload)
	if err != nil {
		return nil, err
	}
	return newSessionProxy(proxyUrl, opts)
}

func (p *sessionProxy) https() bool { return strings.EqualFold(p.url.Scheme, "https") }

// forwardURL: the proxy URL for http:// requests forwarded to the proxy; with
// Basic the transport sends the credentials of its user info with each request,
// other schemes answer the 407 (forwardProxyTransport).
func (p *sessionProxy) forwardURL() *url.URL {
	u := *p.url
	if p.auth != nil && p.auth.scheme != proxyAuthBasic {
		u.User = nil
	}
	return &u
}

// errProxyCertificate: the https:// proxy's certificate failed the check.
type errProxyCertificate struct{ err error }

func (e *errProxyCertificate) Error() string {
	return "the proxy's certificate: " + e.err.Error() + " (proxy_verify=False skips this check, proxy_verify='ca.pem' trusts a private CA)"
}

func (e *errProxyCertificate) Unwrap() error { return e.err }

// errProxyDenied: the proxy answered CONNECT with a 407 that ends the exchange.
type errProxyDenied struct{ err error }

func (e *errProxyDenied) Error() string { return e.err.Error() }
func (e *errProxyDenied) Unwrap() error { return e.err }

// errProxyTLS: the https:// proxy refused the TLS handshake in a way a retry would
// repeat, such as its alert for a client certificate (proxy_cert) it lacks or
// refuses, or it does not speak TLS (isTLSRefusal).
type errProxyTLS struct{ err error }

func (e *errProxyTLS) Error() string { return e.err.Error() }
func (e *errProxyTLS) Unwrap() error { return e.err }

// proxyTLSFailure: err as the failure of the TLS leg to an https:// proxy, final
// (errProxyCertificate, errProxyTLS) when a retry would repeat it; ok = false when
// it is no TLS failure (a timeout, a reset). Without the "proxyconnect tcp: " of
// fhttp's forwarding transport, so http:// and https:// targets read alike.
func proxyTLSFailure(err error) (failure error, ok bool) {
	var op *net.OpError
	inner := err
	if errors.As(err, &op) && op.Op == "proxyconnect" && op.Err != nil {
		inner = op.Err
	}
	switch {
	case isCertificateError(inner):
		return &errProxyCertificate{inner}, true
	case isTLSRefusal(inner):
		return &errProxyTLS{inner}, true
	case isTLSError(inner, true): // a dial: its text names no response
		return inner, true
	}
	return err, false
}

// proxyLegFailure: err as a failure of the connection to an https:// proxy after
// its handshake (the answer to CONNECT, the tunnel, a request that the proxy
// forwards), final (errProxyTLS: a refusal, a renegotiation that we decline or that
// the proxy gets wrong) unless it is no TLS failure or the connection broke
// (tlsBreak), when another attempt may pass. As a TLS failure after the handshake
// with the server.
func proxyLegFailure(err error) error {
	if isTLSError(err, false) && !tlsBreak(err) {
		return &errProxyTLS{err}
	}
	return err
}

// errLegTLS: a failure of the TLS connection to an https:// proxy after its
// handshake that crypto/tls and utls give without a type, such as of a
// renegotiation that the proxy gets wrong ("tls: server's identity changed during
// renegotiation", "tls: incorrect renegotiation extension contents"). The
// connection words it itself, so legTLSConn tells it by where it comes from, not
// by its text.
type errLegTLS struct{ err error }

func (e *errLegTLS) Error() string { return e.err.Error() }
func (e *errLegTLS) Unwrap() error { return e.err }

// legTLSConn: the TLS connection to an https:// proxy once its handshake is done.
type legTLSConn struct{ net.Conn }

func (c *legTLSConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, legTLSFailure(err)
}

func (c *legTLSConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, legTLSFailure(err)
}

// legTLSFailure: err of the TLS connection to the proxy, an errLegTLS unless it has
// a type: the end of the connection, a failure of the network under it (a reset, a
// deadline), a cancellation, a TLS alert or a damaged record.
func legTLSFailure(err error) error {
	var network net.Error
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.As(err, &network) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || isTLSError(err, false) {
		return err
	}
	return &errLegTLS{err}
}

// proxyStreamFailure: a failure of the connection to an https:// proxy after its
// handshake, the proxy's when it is a TLS failure (proxyLegFailure tells whether
// it is final). Other failures stay as they are: the end of the connection or a
// reset, which fhttp's own checks tell.
func proxyStreamFailure(err error) error {
	if err == nil || !isTLSError(err, false) {
		return err
	}
	return &proxyStreamError{err: proxyLegFailure(err)}
}

// forwardLegConn: the legTLSConn of the transport that forwards http:// requests to
// an https:// proxy. Its TLS failures are the proxy's, also while the body of a
// response is read, which forwardProxyTransport.send does not see.
// connection_info reports its TLS fields, as remote_address is the proxy's.
type forwardLegConn struct {
	*legTLSConn
	tls *tls.Conn
}

func (c *forwardLegConn) Read(p []byte) (int, error) {
	n, err := c.legTLSConn.Read(p)
	return n, proxyStreamFailure(err)
}

func (c *forwardLegConn) Write(p []byte) (int, error) {
	n, err := c.legTLSConn.Write(p)
	return n, proxyStreamFailure(err)
}

func (c *forwardLegConn) ConnectionState() tls.ConnectionState { return c.tls.ConnectionState() }

// errProxyHandshakeTimeout: the TLS handshake with an https:// proxy that fhttp's
// forwarding transport bounds (TLSHandshakeTimeout), as fhttp words it.
type errProxyHandshakeTimeout struct{}

func (errProxyHandshakeTimeout) Error() string   { return "net/http: TLS handshake timeout" }
func (errProxyHandshakeTimeout) Timeout() bool   { return true }
func (errProxyHandshakeTimeout) Temporary() bool { return true }

// proxyTLSDialer: the DialTLSContext of the transport that forwards http://
// requests to an https:// proxy. It does what fhttp would do (the transport's
// dialer, its TLS config with the proxy's name, its handshake timeout) and gives
// a forwardLegConn. Unlike fhttp, it offers http/1.1 in ALPN also for a request
// with Upgrade (fhttp left ALPN out for those), so every connection to the proxy
// has the same ClientHello; and responses have no TLS state (resp.TLS), which
// nothing reads: connection_info takes the conn's ConnectionState.
func proxyTLSDialer(t *http.Transport) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := t.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		config := t.TLSClientConfig.Clone()
		if config.ServerName == "" {
			config.ServerName, _, _ = net.SplitHostPort(addr)
		}
		config.DynamicRecordSizingDisabled = true // records as a browser's TLS fills them
		conn := tls.Client(raw, config)
		handshake := ctx
		if t.TLSHandshakeTimeout > 0 {
			var cancel context.CancelFunc
			handshake, cancel = context.WithTimeout(ctx, t.TLSHandshakeTimeout)
			defer cancel()
		}
		if err := conn.HandshakeContext(handshake); err != nil {
			_ = raw.Close()
			if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				return nil, errProxyHandshakeTimeout{}
			}
			return nil, err
		}
		return &forwardLegConn{legTLSConn: &legTLSConn{Conn: conn}, tls: conn}, nil
	}
}

// isTLSRefusal: a TLS failure that a retry would repeat - the peer does not speak
// TLS, or its alert is about the certificates or the versions and ciphers both
// sides support. Not alerts such as internal_error (a loaded proxy) or a local
// bad_record_mac (a damaged record): those may pass.
func isTLSRefusal(err error) bool {
	var record tls.RecordHeaderError
	var stdRecord crandtls.RecordHeaderError
	if errors.As(err, &record) || errors.As(err, &stdRecord) ||
		strings.Contains(err.Error(), "tls: server selected unsupported protocol version") {
		return true
	}
	return isRefusalAlert(err)
}

// isRefusalAlert: the peer's alert about the certificates or the versions and
// ciphers both sides support (isTLSRefusal). TLS 1.3 sends the one about a client
// certificate after the handshake.
func isRefusalAlert(err error) bool {
	return inChain(err, func(e error) bool {
		op, ok := e.(*net.OpError)
		if !ok || op.Op != "remote error" {
			return false
		}
		// crypto/tls and utls: the alert as their unexported "type alert uint8"
		v := reflect.ValueOf(op.Err)
		return v.IsValid() && v.Kind() == reflect.Uint8 && refusalAlert(v.Uint())
	})
}

// refusalAlert: a TLS alert about the certificates or the versions and ciphers
// both sides support.
func refusalAlert(alert uint64) bool {
	switch alert {
	case 40, // handshake_failure
		42, 43, 44, 45, 46, // bad, unsupported, revoked, expired, unknown certificate
		47,     // illegal_parameter
		48, 49, // unknown_ca, access_denied
		51,     // decrypt_error (a CertificateVerify it refuses)
		70, 71, // protocol_version, insufficient_security
		109, 110, // missing_extension, unsupported_extension
		112, // unrecognized_name
		116, // certificate_required
		120: // no_application_protocol
		return true
	}
	return false
}

// finalProxyError: a proxy failure that a retry would only repeat - a certificate
// that fails the check, a TLS handshake the proxy refuses (the same proxy_cert, or
// none, again), or a 407 (the same credentials again, and repeated failed logins can
// lock an account on the proxy).
func finalProxyError(err error) bool {
	var cert *errProxyCertificate
	var tlsErr *errProxyTLS
	var denied *errProxyDenied
	return errors.As(err, &cert) || errors.As(err, &tlsErr) || errors.As(err, &denied)
}

func isCertificateError(err error) bool {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var std *crandtls.CertificateVerificationError
	var utlsErr *tls.CertificateVerificationError
	return errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid) ||
		errors.As(err, &std) || errors.As(err, &utlsErr)
}

// ---------------------------------------------------------------------------
// CONNECT
// ---------------------------------------------------------------------------

// maxProxyAuthRounds: the 407s one CONNECT or request answers (NTLM under auto
// takes two, a stale Digest nonce one more). A Digest nc that lost a race to
// another connection's (ncRace) is answered again outside this count, up to
// maxNCRaces times.
const maxProxyAuthRounds = 4

const maxNCRaces = 32

// proxyConnectDialer opens a tunnel through an http:// or https:// proxy (TLS to
// the proxy for https://, checked as proxy_verify says); the target's TLS stays
// with the uTLS client.
type proxyConnectDialer struct {
	proxy     *sessionProxy
	timeout   time.Duration
	localAddr *net.TCPAddr  // local_address binds the connection to the proxy
	resolver  *hostResolver // resolve= / dns=: the proxy's name (nil: the system's)
}

// tunneledConn serves bytes buffered during the CONNECT handshake first. A TLS
// failure of the connection to an https:// proxy (https) is the proxy's: the
// server's TLS runs inside the tunnel, and fails with errors of its own.
type tunneledConn struct {
	net.Conn
	r     *bufio.Reader
	https bool
}

func (t *tunneledConn) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	return n, t.failure(err)
}

func (t *tunneledConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	return n, t.failure(err)
}

func (t *tunneledConn) failure(err error) error {
	if !t.https {
		return err
	}
	return proxyStreamFailure(err)
}

// proxyLeg: one connection to the proxy while the tunnel opens.
type proxyLeg struct {
	raw    net.Conn
	conn   net.Conn // raw, or TLS over raw
	reader *bufio.Reader
	stop   func() bool
}

func (l *proxyLeg) close() {
	l.stop()
	_ = l.conn.Close()
}

// open: the TLS handshake and the CONNECT exchange are bounded by the session limit
// and by the request context, so a proxy that never answers does not hold the
// connection and its goroutine after the request gave up.
func (d *proxyConnectDialer) open(ctx context.Context) (*proxyLeg, error) {
	rawDialer := &net.Dialer{Timeout: d.timeout}
	if d.localAddr != nil {
		rawDialer.LocalAddr = d.localAddr
	}
	raw, err := d.resolver.dial(ctx, rawDialer, "tcp", d.proxy.url.Host)
	if err != nil {
		return nil, err
	}
	if d.timeout > 0 {
		_ = raw.SetDeadline(time.Now().Add(d.timeout))
	}
	leg := &proxyLeg{raw: raw, conn: raw}
	leg.stop = context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	if d.proxy.https() {
		tlsConn := crandtls.Client(raw, &crandtls.Config{
			NextProtos:           []string{"http/1.1"},
			ServerName:           d.proxy.url.Hostname(),
			InsecureSkipVerify:   !d.proxy.verify,
			RootCAs:              d.proxy.roots,
			GetClientCertificate: stdClientCert(d.proxy.cert),
			// TLS 1.2: proxy_cert also when the proxy asks for it by a renegotiation,
			// once, as for the server's cert= (tls-client's profiles)
			Renegotiation: crandtls.RenegotiateOnceAsClient,
			// records filled up to 16 KiB, as a browser's TLS fills them
			DynamicRecordSizingDisabled: true,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			leg.close()
			failure, _ := proxyTLSFailure(err)
			return nil, failure
		}
		leg.conn = &legTLSConn{Conn: tlsConn}
	}
	leg.reader = bufio.NewReader(leg.conn)
	return leg, nil
}

func (l *proxyLeg) send(address, authorization, userAgent string) (*http.Response, error) {
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Host: address}, Header: make(http.Header), Host: address}
	// not fhttp's "Go-http-client/1.1": the session's, or none (a key without values)
	req.Header["User-Agent"] = []string{}
	if userAgent != "" {
		req.Header["User-Agent"] = []string{userAgent}
	}
	if authorization != "" {
		req.Header.Set("Proxy-Authorization", authorization)
	}
	if err := req.Write(l.conn); err != nil {
		return nil, err
	}
	return http.ReadResponse(l.reader, req)
}

// drained: the 407's body is read and the connection can carry the next request.
func drained(resp *http.Response) bool {
	chunked := len(resp.TransferEncoding) > 0 && resp.TransferEncoding[0] == "chunked"
	if resp.Close || (resp.ContentLength < 0 && !chunked) {
		return false
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	return err == nil && n < 1<<16
}

func (d *proxyConnectDialer) connect(ctx context.Context, address string) (net.Conn, error) {
	var x *authExchange
	authorization := ""
	if d.proxy.auth != nil {
		x = d.proxy.auth.exchange(ctx, "CONNECT", address)
		defer x.release()
		authorization = x.first()
	}
	leg, err := d.open(ctx)
	if err != nil {
		return nil, err
	}
	reused, sameConn := false, false // the connection carried a 407; the next header must follow it there (NTLM, Negotiate)
	for round := 0; ; round++ {
		resp, err := leg.send(address, authorization, d.proxy.userAgent)
		if err != nil && reused && !sameConn && ctx.Err() == nil {
			// some proxies close the connection after a 407 without Connection: close
			leg.close()
			if leg, err = d.open(ctx); err != nil {
				return nil, err
			}
			resp, err = leg.send(address, authorization, d.proxy.userAgent)
		}
		if err != nil {
			leg.close()
			if d.proxy.https() {
				// TLS 1.3: the proxy checks proxy_cert after the handshake, and its
				// alert arrives with the answer to CONNECT; TLS 1.2: it asks for
				// proxy_cert by a renegotiation
				err = proxyLegFailure(err)
			}
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			if !leg.stop() {
				// the request gave up while the tunnel was opening
				_ = leg.conn.Close()
				return nil, context.Cause(ctx)
			}
			_ = leg.raw.SetDeadline(time.Time{})
			if x != nil {
				x.accepted()
			}
			return &tunneledConn{Conn: leg.conn, r: leg.reader, https: d.proxy.https()}, nil
		}
		// the same text as upstream's CONNECT dialer (docs/proxies.md quotes it)
		failure := fmt.Errorf("Proxy responded with non 200 code: %s", resp.Status)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			leg.close()
			return nil, failure
		}
		if x == nil || round-x.ncRaces >= maxProxyAuthRounds {
			leg.close()
			return nil, &errProxyDenied{failure}
		}
		next, stay, authErr := x.next(resp.Header)
		if authErr != nil {
			leg.close()
			return nil, &errProxyDenied{fmt.Errorf("%w (%v)", failure, authErr)}
		}
		reused, sameConn = true, stay
		if !drained(resp) {
			leg.close()
			if sameConn {
				return nil, fmt.Errorf("%w (the proxy closed the connection during %s authentication)", failure, schemeName(x.scheme))
			}
			if leg, err = d.open(ctx); err != nil {
				return nil, err
			}
			reused = false
		}
		authorization = next
	}
}

func (d *proxyConnectDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.connect(ctx, address)
}

func (d *proxyConnectDialer) Dial(network, address string) (net.Conn, error) {
	return d.connect(context.Background(), address)
}

// ---------------------------------------------------------------------------
// SOCKS4 / SOCKS4a
// ---------------------------------------------------------------------------

// socks4Dialer, as curl does it: the user ID is the proxy URL's user name (empty
// without one); socks4:// resolves the host to an IPv4 address itself, socks4a://
// leaves a host name to the proxy.
type socks4Dialer struct {
	addr      string
	userID    string
	remote    bool // socks4a
	timeout   time.Duration
	localAddr *net.TCPAddr
	resolver  *hostResolver // resolve= / dns=: the proxy's and the target's names
}

// lookup4: the first IPv4 address of host (socks4:// carries IPv4 only).
func (d *socks4Dialer) lookup4(ctx context.Context, host string) (net.IP, error) {
	if d.resolver != nil {
		if addrs, ok, err := d.resolver.lookup(ctx, host); ok {
			if err != nil {
				return nil, err
			}
			for _, addr := range addrs {
				if addr.Is4() {
					return net.IP(addr.AsSlice()), nil
				}
			}
			return nil, &net.DNSError{Err: "no IPv4 address", Name: host, IsNotFound: true}
		}
	}
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	return addrs[0].To4(), nil
}

func newSocks4Dialer(proxyUrl string, timeout time.Duration, localAddr *net.TCPAddr) (*socks4Dialer, error) {
	parsed, err := url.Parse(proxyUrl)
	if err != nil {
		return nil, err
	}
	if parsed.Port() == "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), "1080")
	}
	d := &socks4Dialer{addr: parsed.Host, remote: strings.EqualFold(parsed.Scheme, "socks4a"), timeout: timeout, localAddr: localAddr}
	if parsed.User != nil {
		d.userID = parsed.User.Username()
	}
	if strings.IndexByte(d.userID, 0) >= 0 {
		return nil, errors.New("socks4: the user ID contains a NUL byte")
	}
	return d, nil
}

func (d *socks4Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks4: invalid port in %q", address)
	}
	var ip net.IP
	if literal := net.ParseIP(host); literal != nil {
		if ip = literal.To4(); ip == nil {
			return nil, fmt.Errorf("socks4: %s is an IPv6 address; SOCKS4 carries IPv4 only", host)
		}
	} else if !d.remote {
		if ip, err = d.lookup4(ctx, host); err != nil {
			return nil, fmt.Errorf("socks4: resolving %s: %w", host, err)
		}
	} else if strings.IndexByte(host, 0) >= 0 {
		return nil, errors.New("socks4: the host name contains a NUL byte")
	}
	nd := &net.Dialer{Timeout: d.timeout}
	if d.localAddr != nil {
		nd.LocalAddr = d.localAddr
	}
	conn, err := d.resolver.dial(ctx, nd, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	if d.timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(d.timeout))
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	fail := func(err error) (net.Conn, error) {
		stop()
		_ = conn.Close()
		return nil, err
	}
	req := []byte{4, 1, byte(port >> 8), byte(port)}
	if ip != nil {
		req = append(req, ip...)
	} else {
		req = append(req, 0, 0, 0, 1) // SOCKS4a: the host name follows the user ID
	}
	req = append(append(req, d.userID...), 0)
	if ip == nil {
		req = append(append(req, host...), 0)
	}
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	var reply [8]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return fail(fmt.Errorf("socks4: reading the reply: %w", err))
	}
	if !stop() {
		return fail(context.Cause(ctx))
	}
	if reply[0] != 0 {
		return fail(fmt.Errorf("socks4: the proxy sent an invalid reply (version %d)", reply[0]))
	}
	switch reply[1] {
	case 0x5a:
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	case 0x5b:
		return fail(fmt.Errorf("socks4: the proxy rejected the connection to %s", address))
	case 0x5c, 0x5d:
		return fail(fmt.Errorf("socks4: the proxy wants an identd-confirmed user ID (reply %#x)", reply[1]))
	}
	return fail(fmt.Errorf("socks4: the proxy sent an invalid reply (code %#x)", reply[1]))
}

func (d *socks4Dialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// ---------------------------------------------------------------------------
// http:// requests through an HTTP proxy
// ---------------------------------------------------------------------------

// forwardProxyTransport: http:// requests go to the proxy in absolute form
// (forward); with Digest or auto it answers the 407, and with NTLM the requests go
// through a CONNECT tunnel instead (tunnel), since NTLM authenticates a connection.
type forwardProxyTransport struct {
	proxy   *sessionProxy
	forward http.RoundTripper
	tunnel  func() http.RoundTripper
}

func (f *forwardProxyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	a := f.proxy.auth
	if a != nil {
		// the proxy URL's credentials answer the proxy, and a tunnel would carry the
		// caller's header to the server
		req = withoutProxyAuthorization(req)
	}
	if a.tunnelsPlain() {
		return f.tunnel().RoundTrip(req)
	}
	if a == nil || a.scheme == proxyAuthBasic {
		return f.send(req) // the transport adds Basic from the proxy URL
	}
	x := a.exchange(req.Context(), req.Method, forwardURI(req))
	defer x.release()
	authorization := x.first()
	for round := 0; ; round++ {
		out, ok := rewound(req, round > 0)
		if !ok {
			return nil, errors.New("the proxy asked for authentication and the request body cannot be sent again")
		}
		if authorization != "" {
			out.Header.Set("Proxy-Authorization", authorization)
		}
		resp, err := f.send(out)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusProxyAuthRequired {
			x.accepted()
			return resp, nil
		}
		// a 407 that cannot be answered is the response, as for any client
		if round-x.ncRaces >= maxProxyAuthRounds || (req.Body != nil && req.Body != http.NoBody && req.GetBody == nil) {
			return resp, nil
		}
		scheme, err := x.pick(parseChallenges(resp.Header.Values("Proxy-Authenticate")))
		if err != nil {
			return resp, nil
		}
		if connectionScheme(scheme) {
			again, ok := rewound(req, true)
			if !ok {
				return resp, nil
			}
			discard(resp)
			return f.tunnel().RoundTrip(again)
		}
		next, _, err := x.next(resp.Header)
		if err != nil {
			return resp, nil
		}
		discard(resp)
		authorization = next
	}
}

// send: fhttp's "proxyconnect" error is a failure of the connection to the proxy,
// before anything went out: the proxy's (proxyDialError, without that prefix, so
// http:// and https:// targets read alike), such as a refused dial, its
// certificate or its alert for a client certificate (proxy_cert) during the
// handshake. A TLS failure later is the proxy's too (http:// targets have no TLS),
// but the request may have reached it (proxyStreamError, which forwardLegConn
// gives already); told by its type, as the text can be that of a malformed answer.
func (f *forwardProxyTransport) send(req *http.Request) (*http.Response, error) {
	resp, err := f.forward.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "proxyconnect" && op.Err != nil {
		if f.proxy.https() {
			if failure, ok := proxyTLSFailure(op.Err); ok {
				return nil, &proxyDialError{err: failure}
			}
		}
		return nil, &proxyDialError{err: op.Err}
	}
	var ps *proxyStreamError
	if f.proxy.https() && !errors.As(err, &ps) {
		return nil, proxyStreamFailure(err)
	}
	return nil, err
}

func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
}

// rewound: a copy of the request; again = with its body from GetBody.
func rewound(req *http.Request, again bool) (*http.Request, bool) {
	out := req.Clone(req.Context())
	if !again || req.Body == nil || req.Body == http.NoBody {
		return out, true
	}
	if req.GetBody == nil {
		return nil, false
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, false
	}
	out.Body = body
	return out, true
}

// forwardURI: the request target as the transport writes it to a proxy (fhttp
// Request.write: the host of the URL, without an IPv6 zone), which the Digest
// response covers.
func forwardURI(req *http.Request) string {
	host := req.URL.Host
	if strings.HasPrefix(host, "[") {
		if j := strings.LastIndex(host, "]"); j > 0 {
			if i := strings.LastIndex(host[:j], "%"); i >= 0 {
				host = host[:i] + host[j:]
			}
		}
	}
	return req.URL.Scheme + "://" + host + req.URL.RequestURI()
}
