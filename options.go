package tamamo

import (
	"net/http"
	"time"
)

// Option configures a Session (NewSession). Each option mirrors one keyword of the
// Python Session constructor; an invalid value makes NewSession return an *Error of
// kind "session_configuration".
type Option func(*config)

// Timeouts are the time limits of a request. A zero field means no limit.
//
//   - Connect: DNS, proxy, TCP and TLS handshake of every hop (redirects included).
//   - Read: waiting for the response headers, and the longest pause between body chunks.
//   - Write: sending the request headers and body once a connection is available.
//   - Total: the whole exchange up to the response headers (Do always streams the
//     body, which is then bounded by Read, or by Total when Read is zero).
//
// A request context with a deadline lowers Total to the time left.
type Timeouts struct {
	Total   time.Duration
	Connect time.Duration
	Read    time.Duration
	Write   time.Duration
}

// H2Setting is one HTTP/2 SETTINGS entry of a custom fingerprint: ID is a setting name
// (HEADER_TABLE_SIZE, ENABLE_PUSH, MAX_CONCURRENT_STREAMS, INITIAL_WINDOW_SIZE,
// MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE, ENABLE_CONNECT_PROTOCOL, NO_RFC7540_PRIORITIES)
// or a numeric id ("0x8", "9").
type H2Setting struct {
	ID    string
	Value uint32
}

// CustomTLS is a fingerprint given as a JA3 string and the options it leaves open
// (Python: ja3_string= and the options that require it). List values take the names
// the Python package takes, or numeric ids as decimal or 0x-hex strings.
type CustomTLS struct {
	// JA3 is "TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats".
	JA3                  string
	SignatureAlgorithms  []string // e.g. "ECDSAWithP256AndSHA256" or "0403"
	KeyShareCurves       []string // e.g. "X25519MLKEM768", "X25519", "GREASE"
	SupportedVersions    []string // e.g. "GREASE", "1.3", "1.2"
	ALPNProtocols        []string
	ALPSProtocols        []string
	CertCompressionAlgos []string // "zlib", "brotli", "zstd"
	// TrustAnchorsPayload is the data of the trust_anchors extension (51764): a 2-byte
	// length followed by that many bytes.
	TrustAnchorsPayload []byte
	H2Settings          []H2Setting // in the order they are sent
	ConnectionFlow      uint32
	// PseudoHeaderOrder lists ":method", ":authority", ":scheme" and ":path" once each.
	PseudoHeaderOrder []string
	PriorityFrames    []map[string]any
	HeaderPriority    map[string]any
	// NoChromeDefaults leaves what the JA3 and these options do not say at generic
	// values instead of the latest Chrome profile's (fill_custom_with_chrome_defaults=False).
	NoChromeDefaults bool
	ExtensionOrder   []uint16
	ECHConfigList    []byte
	GREASE           *bool
	PSKMode          string // "psk" or "no_psk"
	KeyShareData     map[uint16][]byte
}

// config holds the options as given; NewSession checks and resolves them.
type config struct {
	retry                 Retry
	retrySet              bool
	profile               string
	os                    string
	proxy                 string
	udpProxy              string
	proxyAuth             string
	verify                bool
	caFile                string
	certFile, keyFile     string
	proxyVerify           *bool
	proxyCAFile           string
	proxyCertFile         string
	proxyKeyFile          string
	timeouts              Timeouts
	resolve               map[string][]string
	dns                   string
	tcpSyn                *string // nil: WithTCPSyn not given
	httpVersion           string
	forceHTTP1            bool
	disableHTTP3          bool
	headers               []headerField
	headerOrder           []string
	headerStyle           string
	tlsResumption         *bool
	disableSessionTickets bool
	serverName            string
	localAddress          string
	randomExtensionOrder  bool
	custom                *CustomTLS
	keepALPN              bool
	maxContentSize        int64
	proxySet              bool     // WithProxy was given, "" (direct) included
	trustEnv              bool     // read the proxy variables of the environment
	noProxy               []string // WithNoProxy; nil: NO_PROXY of the environment
	env                   []string // the environment a test gives; nil: os.Environ()
	errors                []string
}

func defaultConfig() config {
	return config{proxyAuth: "basic", verify: true, timeouts: Timeouts{Total: 30 * time.Second},
		httpVersion: "auto", randomExtensionOrder: true, trustEnv: true}
}

// WithProfile selects the client profile (client_identifier), e.g. "chrome_160",
// "firefox_162", "safari_ios_27_2". The default is the latest Chrome. See Profiles.
func WithProfile(name string) Option { return func(c *config) { c.profile = name } }

// WithOS selects the client OS of the profile: "windows", "android", "ios" or "macos"
// (client_os). The default follows the profile.
func WithOS(name string) Option { return func(c *config) { c.os = name } }

// WithProxy sends the requests through a proxy: http://, https://, socks5://,
// socks5h://, socks4:// or socks4a:// with optional user:password@. WithProxy("")
// connects directly and ignores the proxy variables of the environment (WithTrustEnv).
func WithProxy(proxyURL string) Option {
	return func(c *config) { c.proxy, c.proxySet = proxyURL, true }
}

// WithUDPProxy carries QUIC (HTTP/3) through a socks5:// proxy's UDP ASSOCIATE.
func WithUDPProxy(proxyURL string) Option { return func(c *config) { c.udpProxy = proxyURL } }

// WithProxyAuth selects the proxy authentication scheme: "basic" (the default),
// "digest", "ntlm", "negotiate" or "auto".
func WithProxyAuth(scheme string) Option { return func(c *config) { c.proxyAuth = scheme } }

// WithVerify turns the check of the servers' certificates on (the default) or off.
func WithVerify(verify bool) Option { return func(c *config) { c.verify = verify; c.caFile = "" } }

// WithCAFile checks the servers' certificates against the CAs of a PEM file instead
// of the system roots (verify="ca.pem"). The file is read by NewSession.
func WithCAFile(path string) Option { return func(c *config) { c.verify = true; c.caFile = path } }

// WithClientCert presents a client certificate (cert=): certFile holds the
// certificate chain, keyFile its private key ("" when certFile holds both).
func WithClientCert(certFile, keyFile string) Option {
	return func(c *config) { c.certFile, c.keyFile = certFile, keyFile }
}

// WithProxyVerify turns the check of an https:// proxy's certificate on or off. By
// default the proxy is checked as the servers are (WithVerify, WithCAFile).
func WithProxyVerify(verify bool) Option {
	return func(c *config) { c.proxyVerify = &verify; c.proxyCAFile = "" }
}

// WithProxyCAFile checks an https:// proxy's certificate against the CAs of a PEM file.
func WithProxyCAFile(path string) Option {
	return func(c *config) { on := true; c.proxyVerify = &on; c.proxyCAFile = path }
}

// WithProxyCert presents a client certificate to an https:// proxy (proxy_cert=).
func WithProxyCert(certFile, keyFile string) Option {
	return func(c *config) { c.proxyCertFile, c.proxyKeyFile = certFile, keyFile }
}

// WithTimeout sets the time limits of every request (timeout=). The default is a
// Total of 30 seconds; Timeouts{} means no limits. ContextWithTimeouts sets them per
// request.
func WithTimeout(t Timeouts) Option { return func(c *config) { c.timeouts = t } }

// WithResolve maps host names to IP addresses, as curl's --resolve does (resolve=).
func WithResolve(hosts map[string][]string) Option {
	return func(c *config) {
		if c.resolve == nil {
			c.resolve = map[string][]string{}
		}
		for host, addrs := range hosts {
			c.resolve[host] = append([]string(nil), addrs...)
		}
	}
}

// WithDNS resolves host names through a DNS-over-HTTPS URL ("https://...", a {?dns}
// template sends GET) or a DNS server's IP address ("8.8.8.8", "[2001:db8::1]:53").
func WithDNS(server string) Option { return func(c *config) { c.dns = server } }

// WithTCPSyn sends the TCP SYN of another OS on every connection the session opens
// (tcp_syn=): "profile" (the profile's OS), "windows", "macos", "ios", "linux" or
// "android". Windows only, through the WinDivert 2.2 driver that TAMAMO_WINDIVERT names,
// in a process that runs as administrator; not with a proxy. See docs/tcp-syn.md.
// Without the option the connections send this host's SYN; "" is refused, as the
// Python and Node.js tcp_syn refuse it.
func WithTCPSyn(os string) Option { return func(c *config) { c.tcpSyn = &os } }

// WithHTTPVersion selects the HTTP version: "auto" (the default: HTTP/2 or HTTP/1.1
// by ALPN, HTTP/3 where the server announces it), "1.1", "2" or "3".
func WithHTTPVersion(version string) Option { return func(c *config) { c.httpVersion = version } }

// WithForceHTTP1 speaks HTTP/1.1 only (force_http1=True).
func WithForceHTTP1() Option { return func(c *config) { c.forceHTTP1 = true } }

// WithDisableHTTP3 never uses HTTP/3 (disable_http3=True).
func WithDisableHTTP3() Option { return func(c *config) { c.disableHTTP3 = true } }

// WithHeaders merges headers into the session's default headers (headers=): a name
// the profile already has keeps its place and spelling and takes the new value, other
// names follow in sorted order. A name with a nil or empty value slice removes the
// header, also one the transport would add. Multiple values are joined with ", "
// ("; " for Cookie).
func WithHeaders(h http.Header) Option {
	return func(c *config) { c.headers = append(c.headers, fieldsOf(h)...) }
}

// WithHeaderOrder sets the wire order of the headers of every request (header_order=).
// ContextWithHeaderOrder sets it per request.
func WithHeaderOrder(order ...string) Option {
	return func(c *config) { c.headerOrder = append([]string(nil), order...) }
}

// WithHeaderStyle selects the HTTP layer: "raw", "okhttp" or "urlconnection"
// (header_style=). The default follows the profile.
func WithHeaderStyle(style string) Option { return func(c *config) { c.headerStyle = style } }

// WithTLSResumption turns TLS session resumption on or off; by default the profile's
// client decides (tls_resumption=).
func WithTLSResumption(on bool) Option { return func(c *config) { c.tlsResumption = &on } }

// WithDisableSessionTickets offers no session tickets (disable_session_tickets=True).
func WithDisableSessionTickets() Option { return func(c *config) { c.disableSessionTickets = true } }

// WithServerName sends this name in SNI instead of the URL's host (server_name_overwrite=).
func WithServerName(name string) Option { return func(c *config) { c.serverName = name } }

// WithLocalAddress binds the connections to a local IP address (local_address=).
func WithLocalAddress(addr string) Option { return func(c *config) { c.localAddress = addr } }

// WithRandomExtensionOrder shuffles the TLS extensions as Chrome does (the default,
// random_tls_extension_order=True) or keeps the profile's order.
func WithRandomExtensionOrder(on bool) Option {
	return func(c *config) { c.randomExtensionOrder = on }
}

// WithJA3 uses a custom TLS and HTTP/2 fingerprint instead of a profile. It cannot be
// combined with WithProfile.
func WithJA3(custom CustomTLS) Option { return func(c *config) { cp := custom; c.custom = &cp } }

// WithKeepALPN keeps the profile's ALPN offer while speaking HTTP/1.1 (keep_alpn=True;
// needs WithHTTPVersion("1.1") or WithForceHTTP1).
func WithKeepALPN() Option { return func(c *config) { c.keepALPN = true } }

// WithMaxContentSize limits a response body (after decompression) to n bytes
// (max_content_size=); a larger one fails with an *Error of kind "body_too_large".
func WithMaxContentSize(n int64) Option {
	return func(c *config) {
		if n < 1 {
			c.errors = append(c.errors, "max_content_size must be a positive number of bytes")
			return
		}
		c.maxContentSize = n
	}
}

// WithTrustEnv sets whether the session reads the proxy variables of the environment
// when WithProxy is not given (Python: trust_env=, default True): http_proxy,
// https_proxy and all_proxy (lowercase names win over uppercase ones; HTTP_PROXY is
// ignored when REQUEST_METHOD is set), a value without a scheme naming an HTTP proxy,
// and NO_PROXY. ws:// URLs take the http proxy, wss:// the https one. The environment
// is read once, by NewSession.
func WithTrustEnv(on bool) Option { return func(c *config) { c.trustEnv = on } }

// WithNoProxy names the hosts that bypass the proxy (Python: no_proxy=), instead of
// NO_PROXY of the environment: each argument is one or more entries separated by
// commas or spaces. "*" is every host; "example.com" (also ".example.com" and
// "*.example.com") the domain and its subdomains; an IP address or network
// ("10.0.0.0/8", "::1", "[fe80::]/10") the addresses in it; ":port" after an entry
// limits it to that port. WithNoProxy() with no entries ignores NO_PROXY.
func WithNoProxy(hosts ...string) Option {
	return func(c *config) { c.noProxy = append([]string{}, hosts...) }
}

// withEnviron gives the session an environment in the os.Environ form instead of the
// process's (tests).
func withEnviron(env []string) Option { return func(c *config) { c.env = append([]string{}, env...) } }
