package tls_client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	quic "github.com/yokai7482/tamamo/native/third_party/quic-go-utls"
	"github.com/yokai7482/tamamo/native/third_party/quic-go-utls/http3"
	"github.com/yokai7482/tamamo/native/third_party/tls-client/bandwidth"
	"github.com/yokai7482/tamamo/native/third_party/tls-client/profiles"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
	"golang.org/x/net/proxy"
)

const defaultIdleConnectionTimeout = 90 * time.Second
const CHROME_MAX_FIELD_SECTION_SIZE = 262144

type roundTripper struct {
	initialStreamID   uint32
	allowHTTP         bool
	clientHelloId     tls.ClientHelloID
	certificatePinner CertificatePinner

	dialer proxy.ContextDialer

	bandwidthTracker bandwidth.BandwidthTracker

	clientSessionCache tls.ClientSessionCache

	badPinHandlerFunc BadPinHandlerFunc
	// cachedConnections: the connection of a first dial for an address
	// (getTransport), kept for the transport built from it (guarded by the
	// embedded mutex)
	cachedConnections map[string]stashedConn
	cachedTransports  map[string]http.RoundTripper
	// firstDials (tamamo): the first dial in flight for an address, closed when it
	// ends (guarded by cachedTransportsLck)
	firstDials map[string]chan struct{}

	headerPriority      *http2.PriorityParam
	settings            map[http2.SettingID]uint32
	transportOptions    *TransportOptions
	serverNameOverwrite string
	priorities          []http2.Priority
	pseudoHeaderOrder   []string
	settingsOrder       []http2.SettingID
	sync.Mutex

	cachedTransportsLck sync.Mutex
	// h2c: HTTP/2 over cleartext with prior knowledge (h2c.go)
	h2c h2cState
	// closed: Close was called, nothing is cached or sent any more (guarded by
	// cachedTransportsLck)
	closed         bool
	connectionFlow uint32

	forceHttp1   bool
	disableHttp3 bool
	proxyURL     string

	// racer handles HTTP/3 racing (nil if racing is disabled)
	racer *protocolRacer

	// HTTP/3 specific settings
	http3Settings          map[uint64]uint64
	http3SettingsOrder     []uint64
	http3PriorityParam     uint32
	http3PseudoHeaderOrder []string
	http3SendGreaseFrames  bool
	http3Fingerprint       *profiles.HTTP3Fingerprint
	http2Pings             http2.PingPolicy      // tamamo: the browser's own PINGs
	http2DataFrames        http2.DataFramePolicy // tamamo: its DATA frames
	http2Streams           http2.StreamPolicy    // tamamo: its limit of streams

	insecureSkipVerify          bool
	withRandomTlsExtensionOrder bool
	disableIPV6                 bool
	disableIPV4                 bool
}

// http3Config contains all parameters needed to build an HTTP/3 transport
type http3Config struct {
	clientSessionCache     tls.ClientSessionCache
	insecureSkipVerify     bool
	serverNameOverwrite    string
	transportOptions       *TransportOptions
	http3Settings          map[uint64]uint64
	http3SettingsOrder     []uint64
	http3PriorityParam     uint32
	http3PseudoHeaderOrder []string
	http3SendGreaseFrames  bool
	http3Fingerprint       *profiles.HTTP3Fingerprint
	proxyURL               string
}

// transportKind is which of the three transports an ALPN result maps to.
// Several protocols share one, which is why the kind rather than the protocol
// string is what gets compared on a reconnect: a server that negotiates nothing
// and one that negotiates "http/1.1" both get the HTTP/1 transport, and comparing
// the raw strings would throw away a perfectly good transport when a load
// balancer omits ALPN on one connection.
type transportKind int

// stashedConn: the connection of a first dial, for the transport built from it.
type stashedConn struct {
	conn  net.Conn
	owner http.RoundTripper
}

const (
	transportHTTP1 transportKind = iota
	transportHTTP2
	transportHTTP3
)

func kindForProtocol(protocol string) transportKind {
	switch protocol {
	case http2.NextProtoTLS:
		return transportHTTP2
	case http3.NextProtoH3:
		return transportHTTP3
	default:
		return transportHTTP1
	}
}

// errProtocolChanged is returned by a transport's dial (dialAs) when the
// handshake negotiated a protocol the transport cannot speak.
var errProtocolChanged = errors.New("tls-client: the server negotiated a protocol the cached transport does not speak")

// dropCachedTransport forgets the transport cached for addr and closes its idle
// connections. It is only dropped when it is still the one that failed, so a
// transport another goroutine has already replaced is left alone.
func (rt *roundTripper) dropCachedTransport(addr string, stale http.RoundTripper) {
	rt.cachedTransportsLck.Lock()
	if rt.cachedTransports[addr] == stale {
		delete(rt.cachedTransports, addr)
	}
	rt.cachedTransportsLck.Unlock()

	if closer, ok := stale.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (rt *roundTripper) CloseIdleConnections() {
	rt.cachedTransportsLck.Lock()
	defer rt.cachedTransportsLck.Unlock()

	type closeIdler interface {
		CloseIdleConnections()
	}

	for _, transport := range rt.cachedTransports {
		if tr, ok := transport.(closeIdler); ok {
			tr.CloseIdleConnections()
		}
	}
	rt.closeH2C()
}

// Close closes every cached transport — HTTP/3 ones with their UDP sockets, which
// CloseIdleConnections leaves open — and connections stashed by first dials. Responses
// still being read are left alone: HTTP/3 transports close after them, HTTP/1.1 and
// HTTP/2 ones close idle connections only.
func (rt *roundTripper) Close() {
	var transports []http.RoundTripper
	if rt.racer != nil {
		rt.racer.close()
	}
	rt.cachedTransportsLck.Lock()
	rt.closed = true
	for addr, transport := range rt.cachedTransports {
		transports = append(transports, transport)
		delete(rt.cachedTransports, addr)
	}
	rt.cachedTransportsLck.Unlock()
	for _, transport := range transports {
		closeTransport(transport)
	}
	rt.closeH2C()

	rt.Lock()
	for addr, stashed := range rt.cachedConnections {
		_ = stashed.conn.Close()
		delete(rt.cachedConnections, addr)
	}
	rt.Unlock()
}

// takeCachedConnection takes the connection of the first dial stashed for addr and
// owner out of the stash (nil if there is none), for the caller to close.
func (rt *roundTripper) takeCachedConnection(addr string, owner http.RoundTripper) net.Conn {
	rt.Lock()
	defer rt.Unlock()
	stashed, ok := rt.cachedConnections[addr]
	if !ok || stashed.owner != owner {
		return nil
	}
	delete(rt.cachedConnections, addr)
	return stashed.conn
}

func (rt *roundTripper) getHttp3Settings() map[uint64]uint64 {
	if len(rt.http3Settings) == 0 {
		return nil
	}

	// Build settings in the correct order
	orderedSettings := make(map[uint64]uint64)
	if len(rt.http3SettingsOrder) > 0 {
		for _, id := range rt.http3SettingsOrder {
			if val, ok := rt.http3Settings[id]; ok {
				orderedSettings[id] = val
			}
		}
		return orderedSettings
	}

	return rt.http3Settings
}

func buildHTTP3Transport(cfg *http3Config) (http.RoundTripper, error) {
	utlsConfig := &tls.Config{
		ClientSessionCache: cfg.clientSessionCache,
		InsecureSkipVerify: cfg.insecureSkipVerify,
		OmitEmptyPsk:       true,
	}
	if cfg.transportOptions != nil {
		utlsConfig.RootCAs = cfg.transportOptions.RootCAs
		utlsConfig.Certificates = cfg.transportOptions.Certificates
	}

	if cfg.serverNameOverwrite != "" {
		utlsConfig.ServerName = cfg.serverNameOverwrite
	}

	t3 := &http3.Transport{
		TLSClientConfig: utlsConfig,
		EnableDatagrams: true, // Chrome enables H3_DATAGRAM (setting 0x33)
	}
	if fp := cfg.http3Fingerprint; fp != nil {
		t3.EnableDatagrams = fp.H3Datagram
		t3.QUICConfig = &quic.Config{
			InitialPacketSize:              fp.InitialPacketSize,
			InitialStreamReceiveWindow:     fp.StreamReceiveWindow,
			MaxStreamReceiveWindow:         max(fp.StreamReceiveWindow, 6<<20),
			InitialConnectionReceiveWindow: fp.ConnectionReceiveWindow,
			MaxConnectionReceiveWindow:     max(fp.ConnectionReceiveWindow, 15<<20),
			MaxIncomingStreams:             fp.MaxIncomingStreams,
			MaxIncomingUniStreams:          fp.MaxIncomingUniStreams,
			MaxIdleTimeout:                 fp.MaxIdleTimeout,
			EnableDatagrams:                fp.Datagrams || fp.H3Datagram,
			Fingerprint:                    fp.QUIC,
		}
		t3.QPACKStreams = fp.QPACK
		t3.Fingerprint = fp.Control
		t3.EarlyData = fp.EarlyData && cfg.clientSessionCache != nil
	}

	if cfg.proxyURL != "" {
		parsedURL, parseErr := url.Parse(cfg.proxyURL)
		if parseErr != nil {
			return nil, fmt.Errorf("can not use proxy for HTTP/3: invalid proxy url: %w", parseErr)
		}

		// Only SOCKS5 can tunnel UDP (via UDP ASSOCIATE), which QUIC requires. Every other
		// scheme would leave the QUIC connection unproxied and leak the real IP, so refuse
		// here instead of silently dialing direct.
		if parsedURL.Scheme != "socks5" && parsedURL.Scheme != "socks5h" {
			return nil, fmt.Errorf("can not use proxy for HTTP/3: proxy scheme %q only supports TCP and can not tunnel QUIC/UDP traffic. Use a socks5:// proxy or disable HTTP/3", parsedURL.Scheme)
		}

		t3.Dial = newSOCKS5QUICDialer(cfg.proxyURL, hostLookup(cfg.transportOptions))
	}

	http3Settings := cfg.http3Settings

	if http3Settings != nil {
		settingsCopy := make(map[uint64]uint64, len(http3Settings))
		for k, v := range http3Settings {
			settingsCopy[k] = v
		}
		http3Settings = settingsCopy
	}

	// Add random GREASE setting only for browsers that send it (Chrome)
	// Firefox sends GREASE frames but not random GREASE settings
	// Use priority parameter as identification: Chrome has it, Firefox doesn't
	if (cfg.http3Fingerprint == nil && cfg.http3PriorityParam > 0) || (cfg.http3Fingerprint != nil && cfg.http3Fingerprint.GreaseSetting) {
		greaseID := generateGREASESettingID()
		greaseValue := generateGREASESettingValue()

		if http3Settings == nil {
			http3Settings = make(map[uint64]uint64)
		}
		http3Settings[greaseID] = greaseValue

		// Set the order if available, and append GREASE at the end
		if len(cfg.http3SettingsOrder) > 0 {
			orderWithGrease := make([]uint64, len(cfg.http3SettingsOrder)+1)
			copy(orderWithGrease, cfg.http3SettingsOrder)
			orderWithGrease[len(cfg.http3SettingsOrder)] = greaseID
			t3.AdditionalSettingsOrder = orderWithGrease
		}
	} else {
		// Just use the settings order as-is without random GREASE
		if len(cfg.http3SettingsOrder) > 0 {
			t3.AdditionalSettingsOrder = cfg.http3SettingsOrder
		}
	}

	t3.AdditionalSettings = http3Settings

	if len(cfg.http3PseudoHeaderOrder) > 0 {
		t3.PseudoHeaderOrder = cfg.http3PseudoHeaderOrder
	}

	// Enable GREASE frames based on profile (Chrome sends GREASE frames, Firefox doesn't)
	t3.SendGreaseFrames = cfg.http3SendGreaseFrames

	t3.PriorityParam = cfg.http3PriorityParam

	if cfg.transportOptions != nil {
		t3.DisableCompression = cfg.transportOptions.DisableCompression

		maxResponseHeaderBytes, convErr := Int64ToInt(cfg.transportOptions.MaxResponseHeaderBytes)
		if convErr != nil {
			return nil, fmt.Errorf("error converting MaxResponseHeaderBytes to int: %w", convErr)
		}

		if maxResponseHeaderBytes > 0 {
			t3.MaxResponseHeaderBytes = maxResponseHeaderBytes
		} else if maxResponseHeaderBytes < 0 {
			// -1 means don't send SETTINGS_MAX_FIELD_SECTION_SIZE (Firefox behavior)
			t3.MaxResponseHeaderBytes = -1
		} else {
			t3.MaxResponseHeaderBytes = profileDefaultMaxResponseHeaderBytes(cfg)
		}
	} else {
		t3.MaxResponseHeaderBytes = profileDefaultMaxResponseHeaderBytes(cfg)
	}
	if cfg.http3Fingerprint != nil {
		// SETTINGS_MAX_FIELD_SECTION_SIZE, if the browser sends it, is among the settings
		t3.MaxResponseHeaderBytes = -1
	}

	return t3, nil
}

func profileDefaultMaxResponseHeaderBytes(cfg *http3Config) int {
	if cfg.http3PriorityParam > 0 {
		return CHROME_MAX_FIELD_SECTION_SIZE
	}
	return -1
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	addr := rt.getDialTLSAddr(req)

	if rt.racer != nil && !rt.forceHttp1 && !rt.disableHttp3 && strings.ToLower(req.URL.Scheme) == "https" {
		return rt.racer.race(req, addr, rt.getTransport)
	}

	t, err := rt.lockedGetTransport(req, addr)
	if err != nil {
		if errors.Is(err, ErrBadPinDetected) && rt.badPinHandlerFunc != nil {
			rt.badPinHandlerFunc(req)
		}

		return nil, err
	}

	resp, err := t.RoundTrip(req)
	if err != nil && errors.Is(err, errProtocolChanged) {
		rt.dropCachedTransport(addr, t)
	}

	return resp, err
}

// getTransport returns the transport cached for addr, or builds one from a first
// connection: for https, the protocol that the server negotiates on it picks the
// transport, which then takes the connection over (cachedConnections). dialed
// reports that this call built the transport.
//
// It is called with cachedTransportsLck held and returns with it held, but
// releases it during the dial (tamamo): the lock, and the round tripper's own
// mutex that the dial held as well, kept every request of the session, to every
// server, waiting for one slow handshake until its timeout. A concurrent call for
// the same address waits for that dial and takes its transport, as it waited for
// the lock before (or until its own context ends); when the dial fails, it dials
// itself. It returns with the lock held from a panic in the dial too, so a caller
// that unlocks in a defer leaves the lock free (unlockedFirstDial).
func (rt *roundTripper) getTransport(req *http.Request, addr string) (t http.RoundTripper, dialed bool, err error) {
	ctx := req.Context()
	for {
		if rt.closed {
			return nil, false, errClosed
		}
		if cached, ok := rt.cachedTransports[addr]; ok {
			return cached, false, nil
		}
		pending := rt.firstDials[addr]
		if pending == nil {
			break
		}
		rt.cachedTransportsLck.Unlock()
		select {
		case <-pending:
		case <-ctx.Done():
			rt.cachedTransportsLck.Lock()
			return nil, false, context.Cause(ctx)
		}
		rt.cachedTransportsLck.Lock()
	}

	switch strings.ToLower(req.URL.Scheme) {
	case "http":
		t = rt.buildHttp1Transport()
		rt.cachedTransports[addr] = t
		return t, true, nil
	case "https":
	default:
		return nil, false, fmt.Errorf("invalid URL scheme: [%v]", req.URL.Scheme)
	}

	t, conn, err := rt.unlockedFirstDial(ctx, addr)
	if err == nil && rt.closed {
		// closed during the dial
		closeTransport(t)
		err = errClosed
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, false, err
	}
	rt.cachedTransports[addr] = t
	if conn != nil {
		// for use servicing the actual request (should be near-immediate)
		rt.Lock()
		old, had := rt.cachedConnections[addr]
		rt.cachedConnections[addr] = stashedConn{conn: conn, owner: t}
		rt.Unlock()
		if had {
			// of a transport that never dialed (closed without holding the lock)
			go old.conn.Close()
		}
	}
	return t, true, nil
}

// lockedGetTransport is getTransport under cachedTransportsLck, unlocked by a
// defer (tamamo): a panic in a dial (a bug in vendored code) leaves the lock free
// for the session's other requests, and the panic to safeCall.
func (rt *roundTripper) lockedGetTransport(req *http.Request, addr string) (http.RoundTripper, error) {
	rt.cachedTransportsLck.Lock()
	defer rt.cachedTransportsLck.Unlock()
	t, _, err := rt.getTransport(req, addr)
	return t, err
}

// unlockedFirstDial is firstDial announced in firstDials, made without
// cachedTransportsLck, which it takes back before it returns (tamamo). It does
// that in a defer, so that a panic in the dial (a bug in vendored code) ends the
// dial too: an entry left in firstDials would keep every later request for the
// address waiting until its timeout, and the caller's deferred unlock of a lock
// that is not held is a fatal error, which not even safeCall recovers.
func (rt *roundTripper) unlockedFirstDial(ctx context.Context, addr string) (http.RoundTripper, net.Conn, error) {
	done := make(chan struct{})
	rt.firstDials[addr] = done
	rt.cachedTransportsLck.Unlock()
	defer func() {
		rt.cachedTransportsLck.Lock()
		delete(rt.firstDials, addr)
		close(done)
	}()
	return rt.firstDial(ctx, addr)
}

// firstDial (tamamo: was dialTLS's first half) dials addr and builds the transport
// for the protocol the server negotiates, which takes the connection over. No lock
// is held.
func (rt *roundTripper) firstDial(ctx context.Context, addr string) (http.RoundTripper, net.Conn, error) {
	conn, err := rt.handshakeTLS(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	returned := false
	defer func() {
		if !returned {
			_ = conn.Close() // a panic in building the transport (tamamo)
		}
	}()
	// create the transport based on the results of ALPN
	kind := kindForProtocol(conn.ConnectionState().NegotiatedProtocol)
	t, err := rt.buildTransport(kind)
	returned = true
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if kind == transportHTTP3 {
		_ = conn.Close() // HTTP/3 has a connection of its own
		return t, nil, nil
	}
	return t, conn, nil
}

// dialAs is the dial of owner, a transport of kind: it takes the connection of the
// first dial for addr when owner was built from it, and dials one otherwise.
//
// Servers do change their mind: an address behind a load balancer can offer
// http/1.1 on one connection and h2 on the next. Handing the new connection to
// the transport regardless means an HTTP/1 transport reading an HTTP/2 SETTINGS
// frame as if it were a status line, which fails with a "malformed HTTP response"
// naming the raw frame bytes and keeps failing for that address until the whole
// client is thrown away.
//
// This connection cannot be rescued, because the dial belongs to the transport
// that speaks the wrong protocol. Report it instead (errProtocolChanged), and let
// RoundTrip drop the transport so the next request builds one that fits.
//
// tamamo: the kind is the transport's own, not the one cached for the address,
// which a transport that is no longer cached (dropped after a failure, while one
// of its requests dials again) did not find, and took its connection for a first
// dial: it built a transport behind cachedTransportsLck's back and failed the
// request. Nor does such a transport take the connection of the first dial that
// built its successor (of another kind, it spoke the wrong protocol on it; of its
// kind, the successor dialed again for the request that built it).
func (rt *roundTripper) dialAs(ctx context.Context, network, addr string, kind transportKind, owner http.RoundTripper) (net.Conn, error) {
	rt.Lock()
	if stashed, ok := rt.cachedConnections[addr]; ok && stashed.owner == owner {
		delete(rt.cachedConnections, addr)
		rt.Unlock()
		return stashed.conn, nil
	}
	rt.Unlock()

	conn, err := rt.handshakeTLS(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if negotiated := conn.ConnectionState().NegotiatedProtocol; kindForProtocol(negotiated) != kind {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %s negotiated %q", errProtocolChanged, addr, negotiated)
	}
	return conn, nil
}

// handshakeTLS dials addr and completes the TLS handshake with the profile's
// ClientHello, and pins the certificate.
func (rt *roundTripper) handshakeTLS(ctx context.Context, network, addr string) (conn *tls.UConn, err error) {
	return rt.handshakeTLSWith(ctx, network, addr, rt.forceHttp1, false, false)
}

// tamamo: webSocketTransport returns the session's HTTP/2 transport for addr (host:
// port), nil when there is none, for a WebSocket over HTTP/2 (RFC 8441). With dial,
// an address without a transport gets one as a request's first dial does
// (getTransport: the profile's ClientHello, and the connection stashed for the
// transport); when the server negotiated HTTP/1.1 on it, that connection is
// returned too, taken from the stash, for the WebSocket's opening handshake (Firefox
// opens a WebSocket with the profile's ALPN, and keeps a connection that came out
// http/1.1).
func (rt *roundTripper) webSocketTransport(ctx context.Context, addr string, dial bool) (*http2.Transport, net.Conn, error) {
	rt.cachedTransportsLck.Lock()
	defer rt.cachedTransportsLck.Unlock()
	if !dial {
		if rt.closed {
			return nil, nil, errClosed
		}
		t2, _ := rt.cachedTransports[addr].(*http2.Transport)
		return t2, nil, nil
	}
	req := (&http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: addr}, Header: http.Header{}}).WithContext(ctx)
	t, dialed, err := rt.getTransport(req, addr)
	if err != nil {
		return nil, nil, err
	}
	if t2, ok := t.(*http2.Transport); ok {
		return t2, nil, nil
	}
	if dialed {
		return nil, rt.takeCachedConnection(addr, t), nil
	}
	return nil, nil, nil
}

// webSocketTransportFailed (tamamo): t, the transport webSocketTransport gave for
// addr, got no connection with err; a server that negotiates another protocol now
// drops it, as a request's RoundTrip does, so that the next request or WebSocket
// gets a transport of that protocol
func (rt *roundTripper) webSocketTransportFailed(addr string, t *http2.Transport, err error) {
	if errors.Is(err, errProtocolChanged) {
		rt.dropCachedTransport(addr, t)
	}
}

// tamamo: dialWebSocket dials addr for a WebSocket's opening handshake through the
// session's dialer (its proxy), with the session's TLS session cache and pins:
// secure, the profile's ClientHello, with ALPN http/1.1 only when h1Only and without
// the compress_certificate extension when noCertCompression (h1Only also leaves ALPS
// out, as Chromium's hello with http/1.1 alone); the negotiated ALPN
// protocol is returned. Not secure: the TCP connection (ws://).
func (rt *roundTripper) dialWebSocket(ctx context.Context, addr string, secure, h1Only, noCertCompression bool) (net.Conn, string, error) {
	if !secure {
		network := "tcp"
		if rt.disableIPV6 {
			network = "tcp4"
		} else if rt.disableIPV4 {
			network = "tcp6"
		}
		conn, err := rt.dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, "", err
		}
		return rt.bandwidthTracker.TrackConnection(ctx, conn), "", nil
	}
	conn, err := rt.handshakeTLSWith(ctx, "tcp", addr, h1Only || rt.forceHttp1, noCertCompression, h1Only)
	if err != nil {
		return nil, "", err
	}
	return conn, conn.ConnectionState().NegotiatedProtocol, nil
}

func (rt *roundTripper) handshakeTLSWith(ctx context.Context, network, addr string, forceHttp1, noCertCompression, webSocketH1 bool) (conn *tls.UConn, err error) {
	if network == "tcp" && rt.disableIPV6 {
		network = "tcp4"
	}

	if network == "tcp" && rt.disableIPV4 {
		network = "tcp6"
	}

	rawConn, err := rt.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer func() {
		if conn == nil && err == nil {
			_ = rawConn.Close() // a panic in the handshake or the pinning (tamamo)
		}
	}()

	host, _, splitErr := net.SplitHostPort(addr) // not err: the deferred close reads it
	if splitErr != nil {
		host = addr
	}

	if rt.serverNameOverwrite != "" {
		host = rt.serverNameOverwrite
	}

	// tamamo: records filled up to 16 KiB, as BoringSSL and NSS fill them; Go's
	// adaptive sizing cuts the first 128 KB into records of ~1.2 KB and up
	tlsConfig := &tls.Config{ClientSessionCache: ScopedSessionCache(rt.clientSessionCache, "tcp", addr), ServerName: host, InsecureSkipVerify: rt.insecureSkipVerify, OmitEmptyPsk: true,
		DynamicRecordSizingDisabled: true}
	if rt.transportOptions != nil {
		tlsConfig.RootCAs = rt.transportOptions.RootCAs
		tlsConfig.KeyLogWriter = rt.transportOptions.KeyLogWriter
		tlsConfig.Certificates = rt.transportOptions.Certificates
		tlsConfig.EncryptedClientHelloConfigList = rt.transportOptions.EncryptedClientHelloConfigList
	}

	rawConn = rt.bandwidthTracker.TrackConnection(ctx, rawConn)

	uconn := tls.UClient(rawConn, tlsConfig, rt.clientHelloId, rt.withRandomTlsExtensionOrder, forceHttp1, rt.disableHttp3)
	uconn.WithoutCertCompression = noCertCompression
	uconn.WithoutALPS = webSocketH1
	if err = uconn.HandshakeContext(ctx); err != nil {
		_ = uconn.Close()

		return nil, err
	}

	err = rt.certificatePinner.Pin(uconn, host)

	if err != nil {
		_ = uconn.Close()
		return nil, err
	}

	return uconn, nil
}

// buildTransport builds the transport of kind for the round tripper's
// fingerprint, with a dial of its kind (dialAs).
func (rt *roundTripper) buildTransport(kind transportKind) (http.RoundTripper, error) {
	switch kind {
	case transportHTTP2:
		utlsConfig := &tls.Config{ClientSessionCache: rt.clientSessionCache, InsecureSkipVerify: rt.insecureSkipVerify, OmitEmptyPsk: true}
		if rt.transportOptions != nil {
			utlsConfig.RootCAs = rt.transportOptions.RootCAs
			utlsConfig.Certificates = rt.transportOptions.Certificates
		}

		if rt.serverNameOverwrite != "" {
			utlsConfig.ServerName = rt.serverNameOverwrite
		}

		idleConnectionTimeout := defaultIdleConnectionTimeout

		if rt.transportOptions != nil && rt.transportOptions.IdleConnTimeout != nil {
			idleConnectionTimeout = *rt.transportOptions.IdleConnTimeout
		}

		var t2 http2.Transport
		t2 = http2.Transport{
			DialTLS: func(network, addr string, _ *tls.Config) (net.Conn, error) {
				return rt.dialAs(context.Background(), network, addr, transportHTTP2, &t2)
			},
			// tamamo: later connections get the request context
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return rt.dialAs(ctx, network, addr, transportHTTP2, &t2)
			},
			TLSClientConfig: utlsConfig,
			ConnectionFlow:  rt.connectionFlow,
			HeaderPriority:  rt.headerPriority,
			IdleConnTimeout: idleConnectionTimeout,
			InitialStreamID: rt.initialStreamID,
			AllowHTTP:       rt.allowHTTP,
			Pings:           rt.http2Pings, // tamamo
			DataFrames:      rt.http2DataFrames,
			Streams:         rt.http2Streams,
		}

		if rt.transportOptions != nil {
			t2.DisableCompression = rt.transportOptions.DisableCompression

			t1 := t2.GetT1()
			if t1 != nil {
				t1.DisableKeepAlives = rt.transportOptions.DisableKeepAlives
				t1.DisableCompression = rt.transportOptions.DisableCompression
				t1.MaxIdleConns = rt.transportOptions.MaxIdleConns
				t1.MaxIdleConnsPerHost = rt.transportOptions.MaxIdleConnsPerHost
				t1.MaxConnsPerHost = rt.transportOptions.MaxConnsPerHost
				// Only set MaxResponseHeaderBytes if > 0 (HTTP/1.1 transport doesn't understand -1)
				if rt.transportOptions.MaxResponseHeaderBytes > 0 {
					t1.MaxResponseHeaderBytes = rt.transportOptions.MaxResponseHeaderBytes
				}
				t1.WriteBufferSize = rt.transportOptions.WriteBufferSize
				t1.ReadBufferSize = rt.transportOptions.ReadBufferSize
				t1.IdleConnTimeout = idleConnectionTimeout
			}
		}

		if rt.pseudoHeaderOrder == nil {
			t2.PseudoHeaderOrder = []string{}
		} else {
			t2.PseudoHeaderOrder = rt.pseudoHeaderOrder
		}

		if rt.settings == nil {
			// when we not provide a map of custom http2 settings
			t2.Settings = map[http2.SettingID]uint32{
				http2.SettingMaxConcurrentStreams: 1000,
				http2.SettingMaxFrameSize:         16384,
				http2.SettingInitialWindowSize:    6291456,
				http2.SettingHeaderTableSize:      65536,
			}

			keys := make([]http2.SettingID, len(t2.Settings))

			i := 0
			// attention: the order might be random here for default values!
			for k := range t2.Settings {
				keys[i] = k
				i++
			}

			t2.SettingsOrder = keys
		} else {
			// use custom http2 settings
			t2.Settings = rt.settings
			t2.SettingsOrder = rt.settingsOrder
		}

		t2.Priorities = rt.priorities

		t2.PushHandler = &http2.DefaultPushHandler{}
		return &t2, nil
	case transportHTTP3:
		return buildHTTP3Transport(&http3Config{
			clientSessionCache:     rt.clientSessionCache,
			insecureSkipVerify:     rt.insecureSkipVerify,
			serverNameOverwrite:    rt.serverNameOverwrite,
			transportOptions:       rt.transportOptions,
			http3Settings:          rt.getHttp3Settings(),
			http3SettingsOrder:     rt.http3SettingsOrder,
			http3PriorityParam:     rt.http3PriorityParam,
			http3PseudoHeaderOrder: rt.http3PseudoHeaderOrder,
			http3SendGreaseFrames:  rt.http3SendGreaseFrames,
			http3Fingerprint:       rt.http3Fingerprint,
			proxyURL:               rt.proxyURL,
		})
	default:
		return rt.buildHttp1Transport(), nil
	}
}

func (rt *roundTripper) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network == "tcp" && rt.disableIPV6 {
		network = "tcp4"
	}
	return rt.dialer.DialContext(ctx, network, addr)
}

func (rt *roundTripper) buildHttp1Transport() *http.Transport {
	utlsConfig := &tls.Config{ClientSessionCache: rt.clientSessionCache, InsecureSkipVerify: rt.insecureSkipVerify, OmitEmptyPsk: true}
	if rt.transportOptions != nil {
		utlsConfig.RootCAs = rt.transportOptions.RootCAs
		utlsConfig.Certificates = rt.transportOptions.Certificates
	}

	if rt.serverNameOverwrite != "" {
		utlsConfig.ServerName = rt.serverNameOverwrite
	}

	idleConnectionTimeout := defaultIdleConnectionTimeout

	if rt.transportOptions != nil && rt.transportOptions.IdleConnTimeout != nil {
		idleConnectionTimeout = *rt.transportOptions.IdleConnTimeout
	}

	var t *http.Transport
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return rt.dialAs(ctx, network, addr, transportHTTP1, t)
	}
	t = &http.Transport{DialContext: rt.dial, DialTLSContext: dialTLS, TLSClientConfig: utlsConfig, ConnectionFlow: rt.connectionFlow, IdleConnTimeout: idleConnectionTimeout}

	if rt.transportOptions != nil {
		t.DisableKeepAlives = rt.transportOptions.DisableKeepAlives
		t.DisableCompression = rt.transportOptions.DisableCompression
		t.MaxIdleConns = rt.transportOptions.MaxIdleConns
		t.MaxIdleConnsPerHost = rt.transportOptions.MaxIdleConnsPerHost
		t.MaxConnsPerHost = rt.transportOptions.MaxConnsPerHost
		// Only set MaxResponseHeaderBytes if > 0 (HTTP/1.1 transport doesn't understand -1)
		if rt.transportOptions.MaxResponseHeaderBytes > 0 {
			t.MaxResponseHeaderBytes = rt.transportOptions.MaxResponseHeaderBytes
		}
		t.WriteBufferSize = rt.transportOptions.WriteBufferSize
		t.ReadBufferSize = rt.transportOptions.ReadBufferSize
	}

	return t
}

// dialTLSForWebsocket establishes a TLS connection for WebSocket use.
// Unlike a first dial (getTransport), this method doesn't cache connections or create transports -
// it simply performs the TLS handshake with the same fingerprinting configuration.
func (rt *roundTripper) dialTLSForWebsocket(ctx context.Context, network, addr string) (net.Conn, error) {
	if network == "tcp" && rt.disableIPV6 {
		network = "tcp4"
	}

	if network == "tcp" && rt.disableIPV4 {
		network = "tcp6"
	}

	rawConn, err := rt.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	var host string
	if host, _, err = net.SplitHostPort(addr); err != nil {
		host = addr
	}

	if rt.serverNameOverwrite != "" {
		host = rt.serverNameOverwrite
	}

	tlsConfig := &tls.Config{
		ClientSessionCache:          ScopedSessionCache(rt.clientSessionCache, "tcp", addr),
		ServerName:                  host,
		InsecureSkipVerify:          rt.insecureSkipVerify,
		OmitEmptyPsk:                true,
		DynamicRecordSizingDisabled: true, // tamamo: as handshakeTLS
	}
	if rt.transportOptions != nil {
		tlsConfig.RootCAs = rt.transportOptions.RootCAs
		tlsConfig.KeyLogWriter = rt.transportOptions.KeyLogWriter
		tlsConfig.Certificates = rt.transportOptions.Certificates
		tlsConfig.EncryptedClientHelloConfigList = rt.transportOptions.EncryptedClientHelloConfigList
	}

	rawConn = rt.bandwidthTracker.TrackConnection(ctx, rawConn)

	// Force HTTP/1.1 for WebSocket connections (WebSocket doesn't work over HTTP/2)
	conn := tls.UClient(rawConn, tlsConfig, rt.clientHelloId, rt.withRandomTlsExtensionOrder, true, true)
	if err = conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}

	err = rt.certificatePinner.Pin(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	return conn, nil
}

func (rt *roundTripper) getDialTLSAddr(req *http.Request) string {
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(host, "443")
}

func newRoundTripper(clientProfile profiles.ClientProfile, transportOptions *TransportOptions, serverNameOverwrite string, insecureSkipVerify, withRandomTlsExtensionOrder, forceHttp1, disableHttp3, disableSessionTickets bool, sessionCachePolicy SessionCachePolicy, enableH3Racing bool, certificatePins map[string][]string, badPinHandlerFunc BadPinHandlerFunc, disableIPV6, disableIPV4 bool, bandwidthTracker bandwidth.BandwidthTracker, proxyURL string, dialer ...proxy.ContextDialer) (http.RoundTripper, error) {
	pinner, err := NewCertificatePinner(certificatePins)
	if err != nil {
		return nil, fmt.Errorf("can not instantiate certificate pinner: %w", err)
	}

	var clientSessionCache tls.ClientSessionCache

	withSessionResumption := !disableSessionTickets && supportsSessionResumption(clientProfile.GetClientHelloId())

	if withSessionResumption {
		// tamamo: per host, port and protocol, with the policy of the browser (session_cache.go)
		clientSessionCache = NewSessionCache(64, sessionCachePolicy)
	}

	rt := &roundTripper{
		dialer:                      dialer[0],
		certificatePinner:           pinner,
		badPinHandlerFunc:           badPinHandlerFunc,
		transportOptions:            transportOptions,
		clientSessionCache:          clientSessionCache,
		serverNameOverwrite:         serverNameOverwrite,
		settings:                    clientProfile.GetSettings(),
		settingsOrder:               clientProfile.GetSettingsOrder(),
		priorities:                  clientProfile.GetPriorities(),
		headerPriority:              clientProfile.GetHeaderPriority(),
		pseudoHeaderOrder:           clientProfile.GetPseudoHeaderOrder(),
		insecureSkipVerify:          insecureSkipVerify,
		forceHttp1:                  forceHttp1,
		disableHttp3:                disableHttp3,
		withRandomTlsExtensionOrder: withRandomTlsExtensionOrder,
		connectionFlow:              clientProfile.GetConnectionFlow(),
		clientHelloId:               clientProfile.GetClientHelloId(),
		cachedTransports:            make(map[string]http.RoundTripper),
		cachedConnections:           make(map[string]stashedConn),
		firstDials:                  make(map[string]chan struct{}),
		disableIPV6:                 disableIPV6,
		disableIPV4:                 disableIPV4,
		bandwidthTracker:            bandwidthTracker,
		initialStreamID:             clientProfile.GetStreamID(),
		allowHTTP:                   clientProfile.GetAllowHTTP(),
		http3Settings:               clientProfile.GetHttp3Settings(),
		http3SettingsOrder:          clientProfile.GetHttp3SettingsOrder(),
		http3PriorityParam:          clientProfile.GetHttp3PriorityParam(),
		http3PseudoHeaderOrder:      clientProfile.GetHttp3PseudoHeaderOrder(),
		http3SendGreaseFrames:       clientProfile.GetHttp3SendGreaseFrames(),
		http3Fingerprint:            clientProfile.GetHTTP3Fingerprint(),
		http2Pings:                  clientProfile.GetHTTP2Pings(),
		http2DataFrames:             clientProfile.GetHTTP2DataFrames(),
		http2Streams:                clientProfile.GetHTTP2Streams(),
		proxyURL:                    proxyURL,
	}

	// Create protocol racer if HTTP/3 racing is enabled
	if enableH3Racing {
		rt.racer = newProtocolRacer(
			clientSessionCache,
			insecureSkipVerify,
			serverNameOverwrite,
			transportOptions,
			clientProfile.GetSettings(),
			rt.cachedTransports,
			&rt.cachedTransportsLck,
			rt.dropCachedTransport,
			pinner,
			badPinHandlerFunc,
			bandwidthTracker,
			clientProfile.GetHttp3Settings(),
			clientProfile.GetHttp3SettingsOrder(),
			clientProfile.GetHttp3PriorityParam(),
			clientProfile.GetHttp3PseudoHeaderOrder(),
			clientProfile.GetHttp3SendGreaseFrames(),
			proxyURL,
		)
		rt.racer.takeConn = rt.takeCachedConnection
		rt.racer.http3Fingerprint = clientProfile.GetHTTP3Fingerprint()
	}

	if len(dialer) > 0 {
		rt.dialer = dialer[0]
	} else {
		rt.dialer = proxy.Direct
	}

	return rt, nil
}

func supportsSessionResumption(id tls.ClientHelloID) bool {
	spec, err := id.ToSpec()
	if err != nil {
		spec, err = tls.UTLSIdToSpec(id)
		if err != nil {
			return false
		}
	}

	for _, ext := range spec.Extensions {
		if _, ok := ext.(*tls.UtlsPreSharedKeyExtension); ok {
			return true
		}
	}

	return false
}
