package tamamo

import (
	"crypto/tls"
	"net/http"
	"time"
)

// ResponseInfo is what the engine reports about a response beyond net/http's fields
// (Python: Response.connection_info, fingerprint, history, elapsed).
type ResponseInfo struct {
	RequestID string
	// Protocol is the HTTP version of the final hop: "HTTP/1.1", "HTTP/2.0" or "HTTP/3.0".
	Protocol string
	// URL is the final URL after redirects.
	URL string
	// RequestHeaders are the request's headers merged with the session's: the
	// session's (the profile's and WithHeaders') with the request's values, then the
	// headers the request adds. This is not the order on the wire, which the profile's
	// header order (or ContextWithHeaderOrder / WithHeaderOrder) decides, and the
	// transport adds Host, Cookie, Content-Length and the like there.
	RequestHeaders [][2]string
	// History lists the redirects that led to the response, oldest first.
	History []Redirect
	// Attempts is how many times the request was sent (WithRetry): 1 without a retry.
	Attempts int
	// RemoteAddress and LocalAddress are the addresses of the final connection
	// ("" when unknown, e.g. through some proxies).
	RemoteAddress string
	LocalAddress  string
	// ConnectionReused: the final hop took a connection already open.
	ConnectionReused bool
	// TLSVersion ("1.3", "1.2", ...), TLSCipher, ALPN and TLSResumed describe the TLS
	// connection of an https:// response.
	TLSVersion string
	TLSCipher  string
	ALPN       string
	TLSResumed bool
	// Timings are the stages of the exchange up to the response headers: "total",
	// "redirects", "connect", "write", "wait" (Python: connection_info["timings"]).
	Timings map[string]time.Duration
	// ConnectionInfo is the engine's connection_info as is; Fingerprint is what the
	// session sent (Python: Response.fingerprint): the ClientHello, the HTTP/2 frames
	// and the request headers as written.
	ConnectionInfo map[string]any
	Fingerprint    map[string]any
}

// Redirect is one redirect response of ResponseInfo.History.
type Redirect struct {
	StatusCode int
	URL        string // the URL that answered with the redirect
	Method     string
	Protocol   string
	Header     http.Header
	Elapsed    time.Duration
}

// Info returns what the engine reported about a response of a Session (Do, Client,
// a Transport), or nil for another response.
func Info(resp *http.Response) *ResponseInfo {
	if resp == nil {
		return nil
	}
	switch b := resp.Body.(type) {
	case *streamBody:
		return b.info
	case handshakeBody:
		return b.info
	}
	return nil
}

func newResponseInfo(r *callResult, plan *requestPlan) *ResponseInfo {
	info := &ResponseInfo{RequestID: r.RequestID, Protocol: r.UsedProtocol, URL: r.Target,
		ConnectionInfo: r.ConnectionInfo, Fingerprint: r.Fingerprint, Timings: map[string]time.Duration{}}
	if info.URL == "" {
		info.URL = plan.url
	}
	for _, f := range plan.headers {
		info.RequestHeaders = append(info.RequestHeaders, [2]string{f.name, f.value})
	}
	for _, h := range r.History {
		header := make(http.Header, len(h.Headers))
		for k, v := range h.Headers {
			header[k] = v
		}
		info.History = append(info.History, Redirect{StatusCode: h.Status, URL: h.URL, Method: h.Method,
			Protocol: h.UsedProtocol, Header: header, Elapsed: seconds(h.Elapsed)})
	}
	ci := r.ConnectionInfo
	info.RemoteAddress, _ = ci["remote_address"].(string)
	info.LocalAddress, _ = ci["local_address"].(string)
	info.ConnectionReused, _ = ci["connection_reused"].(bool)
	info.TLSVersion, _ = ci["tls_version"].(string)
	info.TLSCipher, _ = ci["tls_cipher"].(string)
	info.ALPN, _ = ci["alpn_negotiated"].(string)
	info.TLSResumed, _ = ci["tls_resumed"].(bool)
	if t, ok := ci["timings"].(map[string]any); ok {
		for k, v := range t {
			if f, ok := v.(float64); ok {
				info.Timings[k] = seconds(f)
			}
		}
	}
	return info
}

func seconds(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

var tlsVersions = map[string]uint16{"1.3": tls.VersionTLS13, "1.2": tls.VersionTLS12, "1.1": tls.VersionTLS11,
	"1.0": tls.VersionTLS10}

// connectionState: the TLS state of the final connection as far as the engine reports
// it. PeerCertificates and VerifiedChains are not reported and stay empty.
func (info *ResponseInfo) connectionState(host, serverName string) *tls.ConnectionState {
	if info.TLSVersion == "" {
		return nil
	}
	st := &tls.ConnectionState{Version: tlsVersions[info.TLSVersion], HandshakeComplete: true,
		DidResume: info.TLSResumed, NegotiatedProtocol: info.ALPN, ServerName: host}
	if serverName != "" {
		st.ServerName = serverName
	}
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, c := range list {
			if c.Name == info.TLSCipher {
				st.CipherSuite = c.ID
			}
		}
	}
	return st
}
