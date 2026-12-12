package main

// The session's proxy: options from the payload (proxy_auth, proxy_verify), the
// CONNECT dialer for http:// and https:// proxies, the SOCKS4 dialer, and the
// transport of http:// requests forwarded to an HTTP proxy. Also the CA file of
// verify='ca.pem', read the same way as proxy_verify='ca.pem'.

import (
	"bufio"
	"context"
	crandtls "crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"
)

// proxyOptions: proxy_auth and proxy_verify of the session.
type proxyOptions struct {
	auth   string         // basic, digest, ntlm, auto
	verify bool           // check the https:// proxy's certificate
	roots  *x509.CertPool // the CAs proxy_verify='ca.pem' trusts; nil = the system's
}

func proxyOptionsFrom(rawPayload []byte) (proxyOptions, error) {
	opts := proxyOptions{auth: proxyAuthBasic}
	var env struct {
		ProxyAuth   string `json:"proxyAuth"`
		ProxyVerify *bool  `json:"proxyVerify"`
		ProxyCaFile string `json:"proxyCaFile"`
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
	if env.ProxyCaFile != "" {
		pool, err := caPool(env.ProxyCaFile, "proxy_verify")
		if err != nil {
			return opts, err
		}
		opts.roots, opts.verify = pool, true
	}
	return opts, nil
}

// caPool: the CA certificates of a PEM file (verify='ca.pem', proxy_verify='ca.pem'),
// trusted instead of the system roots.
func caPool(path, option string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", option, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: %q holds no PEM certificate", option, path)
	}
	return pool, nil
}

// serverRootsFrom: verify='ca.pem' - the CAs that the servers' certificates must chain
// to; nil = the system roots.
func serverRootsFrom(rawPayload []byte) (*x509.CertPool, error) {
	var env struct {
		CaFile string `json:"caFile"`
	}
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		return nil, fmt.Errorf("verify: %w", err) // fail closed: never fall back to the system roots
	}
	if env.CaFile == "" {
		return nil, nil
	}
	return caPool(env.CaFile, "verify")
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
	url    *url.URL // the default port filled in
	auth   *proxyAuth
	verify bool
	roots  *x509.CertPool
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
	return &sessionProxy{url: parsed, auth: newProxyAuth(opts.auth, parsed), verify: opts.verify, roots: opts.roots}, nil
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
// takes two, a stale Digest nonce one more).
const maxProxyAuthRounds = 4

// proxyConnectDialer opens a tunnel through an http:// or https:// proxy (TLS to
// the proxy for https://, checked as proxy_verify says); the target's TLS stays
// with the uTLS client.
type proxyConnectDialer struct {
	proxy     *sessionProxy
	timeout   time.Duration
	localAddr *net.TCPAddr // local_address binds the connection to the proxy
}

// tunneledConn serves bytes buffered during the CONNECT handshake first.
type tunneledConn struct {
	net.Conn
	r *bufio.Reader
}

func (t *tunneledConn) Read(p []byte) (int, error) { return t.r.Read(p) }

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
	raw, err := rawDialer.DialContext(ctx, "tcp", d.proxy.url.Host)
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
			NextProtos:         []string{"http/1.1"},
			ServerName:         d.proxy.url.Hostname(),
			InsecureSkipVerify: !d.proxy.verify,
			RootCAs:            d.proxy.roots,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			leg.close()
			if isCertificateError(err) {
				return nil, &errProxyCertificate{err}
			}
			return nil, err
		}
		leg.conn = tlsConn
	}
	leg.reader = bufio.NewReader(leg.conn)
	return leg, nil
}

func (l *proxyLeg) send(address, authorization string) (*http.Response, error) {
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Host: address}, Header: make(http.Header), Host: address}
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
		x = d.proxy.auth.exchange("CONNECT", address)
		authorization = x.first()
	}
	leg, err := d.open(ctx)
	if err != nil {
		return nil, err
	}
	reused, sameConn := false, false // the connection carried a 407; the next header must follow it there (NTLM)
	for round := 0; ; round++ {
		resp, err := leg.send(address, authorization)
		if err != nil && reused && !sameConn && ctx.Err() == nil {
			// some proxies close the connection after a 407 without Connection: close
			leg.close()
			if leg, err = d.open(ctx); err != nil {
				return nil, err
			}
			resp, err = leg.send(address, authorization)
		}
		if err != nil {
			leg.close()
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
			return &tunneledConn{Conn: leg.conn, r: leg.reader}, nil
		}
		// the same text as upstream's CONNECT dialer (docs/proxies.md quotes it)
		failure := fmt.Errorf("Proxy responded with non 200 code: %s", resp.Status)
		if resp.StatusCode != http.StatusProxyAuthRequired || x == nil || round == maxProxyAuthRounds {
			leg.close()
			return nil, failure
		}
		next, stay, authErr := x.next(resp.Header)
		if authErr != nil {
			leg.close()
			return nil, fmt.Errorf("%w (%v)", failure, authErr)
		}
		reused, sameConn = true, stay
		if !drained(resp) {
			leg.close()
			if sameConn {
				return nil, fmt.Errorf("%w (the proxy closed the connection during NTLM authentication)", failure)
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
		addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		if err != nil {
			return nil, fmt.Errorf("socks4: resolving %s: %w", host, err)
		}
		ip = addrs[0].To4()
	} else if strings.IndexByte(host, 0) >= 0 {
		return nil, errors.New("socks4: the host name contains a NUL byte")
	}
	nd := &net.Dialer{Timeout: d.timeout}
	if d.localAddr != nil {
		nd.LocalAddr = d.localAddr
	}
	conn, err := nd.DialContext(ctx, "tcp", d.addr)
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
	if a.tunnelsPlain() {
		return f.tunnel().RoundTrip(req)
	}
	if a == nil || a.scheme == proxyAuthBasic {
		return f.send(req) // the transport adds Basic from the proxy URL
	}
	x := a.exchange(req.Method, forwardURI(req))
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
		if round == maxProxyAuthRounds || (req.Body != nil && req.Body != http.NoBody && req.GetBody == nil) {
			return resp, nil
		}
		scheme, err := x.pick(parseChallenges(resp.Header.Values("Proxy-Authenticate")))
		if err != nil {
			return resp, nil
		}
		if scheme == proxyAuthNTLM {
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

// send: a certificate failure here is the proxy's (http:// targets have no TLS).
func (f *forwardProxyTransport) send(req *http.Request) (*http.Response, error) {
	resp, err := f.forward.RoundTrip(req)
	if err != nil && f.proxy.https() && isCertificateError(err) {
		return nil, &proxyDialError{err: &errProxyCertificate{err}}
	}
	return resp, err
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

// forwardURI: the request target as the transport writes it to a proxy, which
// the Digest response covers.
func forwardURI(req *http.Request) string {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	return req.URL.Scheme + "://" + host + req.URL.RequestURI()
}
