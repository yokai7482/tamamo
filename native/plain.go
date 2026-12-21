package native

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// plainRoutes: the transports of a session's http:// requests.
//
// The session's client follows every redirect and hopTransport picks the transport
// per hop: https:// goes to the tls-client transport, http:// here. A separate
// http.Client for http:// that followed redirects itself would take a redirect from
// http:// to https:// through Go's default transport - Go's own ClientHello instead
// of the profile's, system certificate checks despite verify=False.
//
//   - HTTP/1.1: a plain transport with the session's proxy (absolute-form requests
//     to an HTTP proxy, like any client) and local address
//   - HTTP/2 with prior knowledge (h2c) for http_version="2": the tls-client round
//     tripper's HTTP/2 fingerprint over its dialer (third_party tls-client h2c.go)
type plainRoutes struct {
	proxyUrl    string
	proxy       *sessionProxy // an http:// or https:// proxy
	localAddr   *net.TCPAddr
	dialTimeout time.Duration
	resolver    *hostResolver // resolve= / dns= (nil: the system resolver)
	syn         *tcpSyn       // tcp_syn (nil: the kernel's SYN)
	layer       httpLayer
	jar         http.CookieJar
	h2cOf       func() http.RoundTripper // nil: the session cannot speak h2c
	// dial: the session's own dialer (proxy, local address); SOCKS proxies go
	// through it (the plain transport would send socks5h:// / socks4:// requests
	// to the proxy as plaintext HTTP-proxy requests)
	dial func(ctx context.Context, network, addr string) (net.Conn, error)

	mu sync.Mutex
	t1 *http.Transport
	t2 *http.Transport // http:// requests through a CONNECT tunnel (NTLM)
	h1 http.RoundTripper
}

type plainConfig struct {
	proxyUrl  string
	proxy     *sessionProxy // nil: no proxy, or a SOCKS proxy
	localAddr *net.TCPAddr
	// dialTimeout: the session's limit on opening a connection (timeoutMilliseconds);
	// 30 s when unset
	dialTimeout time.Duration
	resolver    *hostResolver // resolve= / dns=
	syn         *tcpSyn       // tcp_syn (nil: the kernel's SYN)
}

func newPlainRoutes(client interface{ GetCookieJar() http.CookieJar }, cfg plainConfig, layer httpLayer, inner http.RoundTripper) *plainRoutes {
	p := &plainRoutes{proxyUrl: cfg.proxyUrl, proxy: cfg.proxy, localAddr: cfg.localAddr, dialTimeout: cfg.dialTimeout, resolver: cfg.resolver, syn: cfg.syn, layer: layer, jar: client.GetCookieJar()}
	if p.dialTimeout <= 0 {
		p.dialTimeout = 30 * time.Second
	}
	if h, ok := unwrapBridge(inner).(interface{ H2C() http.RoundTripper }); ok {
		p.h2cOf = h.H2C
	}
	if d, ok := unwrapBridge(inner).(interface {
		DialPlain(ctx context.Context, network, addr string) (net.Conn, error)
	}); ok {
		p.dial = d.DialPlain
	}
	return p
}

// unwrapBridge: the transport under the okhttp bridge, if any.
func unwrapBridge(rt http.RoundTripper) http.RoundTripper {
	if b, ok := rt.(*okhttpBridge); ok {
		return b.inner
	}
	return rt
}

// errNoH2C: the session's transport cannot speak h2c (keep_alpn sessions).
type errNoH2C struct{}

func (errNoH2C) Error() string { return "HTTP/2 over cleartext is not available for this session" }

func (p *plainRoutes) transport(h2c bool) (http.RoundTripper, error) {
	if h2c {
		if p.h2cOf == nil {
			return nil, errNoH2C{}
		}
		return p.layer.bridge(p.h2cOf(), p.jar), nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.h1 == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		// HTTP/1.1 only: its only TLS is to an https:// proxy, offered http/1.1 alone
		// as for CONNECT (proxydial.go); h2 there would take fhttp's h2_bundle
		t.ForceAttemptHTTP2 = false
		// the session's proxy only: the https:// transport does not read
		// HTTP_PROXY / HTTPS_PROXY from the environment either
		t.Proxy = proxyFuncFromUrl(p.proxyUrl)
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		if p.proxy != nil {
			// the TLS leg to an https:// proxy is checked as for https:// requests
			// (proxy_verify), so http:// and https:// requests through the same
			// proxy behave alike; the URL keeps its credentials for Basic only
			u := p.proxy.forwardURL()
			t.Proxy = func(*http.Request) (*url.URL, error) { return u, nil }
			// TLS 1.2: proxy_cert also when the proxy asks for it by a renegotiation,
			// once, as for the server's cert= (tls-client's profiles)
			t.TLSClientConfig = &tls.Config{InsecureSkipVerify: !p.proxy.verify, RootCAs: p.proxy.roots,
				Certificates: utlsCerts(p.proxy.cert), NextProtos: []string{"http/1.1"},
				Renegotiation: tls.RenegotiateOnceAsClient}
			if p.proxy.https() {
				t.DialTLSContext = proxyTLSDialer(t)
			}
		}
		d := &net.Dialer{Timeout: p.dialTimeout, KeepAlive: 30 * time.Second}
		if p.localAddr != nil {
			d.LocalAddr = p.localAddr
		}
		t.DialContext = p.syn.contextDialer(p.resolver, d).DialContext
		if strings.HasPrefix(strings.ToLower(p.proxyUrl), "socks") && p.dial != nil {
			t.Proxy, t.DialContext = nil, p.dial
		}
		if p.layer.active() {
			t.IdleConnTimeout, t.MaxIdleConns, t.MaxIdleConnsPerHost = okhttpKeepAlive, okhttpMaxIdle, okhttpMaxIdle
		}
		var rt http.RoundTripper = t
		if p.proxy != nil {
			rt = &forwardProxyTransport{proxy: p.proxy, forward: t, tunnel: p.tunnel}
		}
		p.t1, p.h1 = t, p.layer.bridge(rt, p.jar)
	}
	return p.h1, nil
}

// tunnel: the transport of http:// requests through a CONNECT tunnel to the
// session's proxy, over the session's dialer.
func (p *plainRoutes) tunnel() http.RoundTripper {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.t2 == nil {
		t := p.t1.Clone()
		t.Proxy, t.DialTLSContext = nil, nil
		if p.dial != nil {
			t.DialContext = p.dial
		} else {
			d := &proxyConnectDialer{proxy: p.proxy, timeout: p.dialTimeout, localAddr: p.localAddr, resolver: p.resolver}
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := d.DialContext(ctx, network, addr)
				if err != nil && ctx.Err() == nil {
					return nil, &proxyDialError{err: err}
				}
				return conn, err
			}
		}
		p.t2 = t
	}
	return p.t2
}

// closeIdle closes the idle HTTP/1.1 connections (h2c ones close with the
// tls-client round tripper).
func (p *plainRoutes) closeIdle() {
	p.mu.Lock()
	t1, t2 := p.t1, p.t2
	p.mu.Unlock()
	for _, t := range []*http.Transport{t1, t2} {
		if t != nil {
			t.CloseIdleConnections()
		}
	}
}
