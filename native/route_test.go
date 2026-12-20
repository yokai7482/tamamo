package native

import (
	crandtls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	quic "github.com/yokai7482/tamamo/native/third_party/quic-go-utls"
	"github.com/yokai7482/tamamo/native/third_party/quic-go-utls/http3"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// the cases of tamamo/_proxies.py NoProxy.matches, with its rules as Python sends them
func TestNoProxyRulesMatch(t *testing.T) {
	rules := noProxyRules{Rules: []noProxyRule{
		{Domain: "example.com"},
		{Domain: "localhost", Port: 8080},
		{Domain: "secure.test", Port: 443},
		{Net: "10.0.0.0/8"},
		{Net: "::1/128"},
		{Net: "fe80::/10"},
		{Net: "fe80::1%eth0/128", Port: 0},
		{Net: "192.168.1.5/32", Port: 81},
		{Domain: "xn--bcher-kva.example"},
	}}
	cases := map[string]bool{
		"http://example.com/":           true,
		"https://www.example.com/x":     true,
		"http://EXAMPLE.com./":          true,
		"http://notexample.com/":        false,
		"http://example.com.evil/":      false,
		"http://localhost:8080/":        true,
		"http://localhost/":             false,
		"https://secure.test/":          true,
		"http://secure.test/":           false,
		"https://secure.test:8443/":     false,
		"http://10.1.2.3/":              true,
		"http://11.0.0.1/":              false,
		"http://[::ffff:10.1.2.3]/":     false, // an IPv6 address, not in an IPv4 network
		"http://[::1]:9000/":            true,
		"http://[fe80::1%25eth0]/":      true,
		"http://192.168.1.5:81/":        true,
		"http://192.168.1.5/":           false,
		"ws://localhost:8080/":          true,
		"http://10.example.com/":        true,
		"http://sub.10.0.0.1.nip.test/": false,
		"https://secure.test:0/":        true, // port 0: the default
		"https://secure.test:99999/":    false,
		"http://[fe80::1]/":             true,
		// an internationalized name: Python sends the rule in its xn-- form
		"http://b\u00fccher.example/":      true,
		"http://WWW.B\u00dcCHER.example./": true,
		"http://b%C3%BCcher.example/":      true,
		"http://xn--bcher-kva.example/":    true,
		"http://bu\u0308cher.example/":     true,
		"http://bucher.example/":           false,
		// the name the transport connects to: IDNA maps the compatibility forms
		"http://\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com/": true,
		"http://10\uff0e20\uff0e30\uff0e40/":                     true,
		"http://[fe80::1%25eth\u00fc]/":                          true,
	}
	for raw, want := range cases {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := rules.matches(u); got != want {
			t.Errorf("%s: matches=%v, want %v", raw, got, want)
		}
	}
	all := noProxyRules{Everything: true}
	if u, _ := url.Parse("http://anything/"); !all.matches(u) {
		t.Fatal("* matches every host")
	}
	if u, _ := url.Parse("http://anything/"); (&noProxyRules{}).matches(u) {
		t.Fatal("no rules match no host")
	}
}

func TestRedirectRoutesProxyFor(t *testing.T) {
	r := &redirectRoutes{Proxies: map[string]string{"http": "http://a:1", "https": "http://b:2"},
		NoProxy: noProxyRules{Rules: []noProxyRule{{Domain: "intranet.test"}}}}
	cases := map[string]string{
		"http://example.com/":       "http://a:1",
		"https://example.com/":      "http://b:2",
		"ftp://example.com/":        "", // RoundTrip refuses it before a route is chosen
		"https://intranet.test/":    "",
		"http://www.intranet.test/": "",
	}
	for raw, want := range cases {
		u, _ := url.Parse(raw)
		if got := r.proxyFor(u); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
	r.Proxies = map[string]string{"https": "http://b:2", "all": "socks5://c:3"}
	for raw, want := range map[string]string{"http://x/": "socks5://c:3", "https://x/": "http://b:2", "https://intranet.test/": ""} {
		u, _ := url.Parse(raw)
		if got := r.proxyFor(u); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

// A connection the server reset or aborted is connection_closed (connect while it
// opens), whatever words the system uses.
func TestClosedConnectionsAreConnectionClosed(t *testing.T) {
	for _, text := range []string{
		"write tcp 127.0.0.1:1->127.0.0.1:2: wsasend: An established connection was aborted by the software in your host machine.",
		"write tcp 127.0.0.1:1->127.0.0.1:2: wsasend: An existing connection was forcibly closed by the remote host.",
		"read tcp 127.0.0.1:1->127.0.0.1:2: read: software caused connection abort",
		"read tcp 127.0.0.1:1->127.0.0.1:2: read: connection reset by peer",
	} {
		if kind, _ := classifyError(errors.New(text), nil); kind != "connection_closed" {
			t.Errorf("%q: %s", text, kind)
		}
	}
	// Windows' errors by number, in the words of a German system
	want := map[syscall.Errno]string{
		wsaECONNABORTED: "connection_closed",
		wsaECONNRESET:   "connection_closed",
		wsaENETRESET:    "connection_closed",
		wsaECONNREFUSED: "connect",
		wsaENETUNREACH:  "connect",
		wsaEHOSTUNREACH: "connect",
		wsaETIMEDOUT:    "read_timeout", // no stage without a request: read
	}
	if runtime.GOOS == "windows" {
		want[errorNetnameDeleted] = "connection_closed"
	}
	// and the reset errors of the other systems (their texts are English, but
	// macOS's EPROTOTYPE says nothing of a reset)
	want[syscall.EPIPE] = "connection_closed"
	if runtime.GOOS == "darwin" {
		want[darwinEPROTOTYPE] = "connection_closed"
	}
	for errno, want := range want {
		err := &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("wsasend", localizedErrno{errno})}
		if kind, _ := classifyError(err, nil); kind != want {
			t.Errorf("%d: %s, want %s", errno, kind, want)
		}
	}
}

type localizedErrno struct{ errno syscall.Errno }

func (e localizedErrno) Error() string { return "Die Verbindung wurde vom Host beendet." }
func (e localizedErrno) Unwrap() error { return e.errno }

// Words in the URL name no failure: http.Client puts the URL before the error,
// and a path such as /proxy/upload made any failure a retryable ProxyError of the
// connect stage, so retries= sent a POST again.
func TestTheURLNamesNoFailure(t *testing.T) {
	malformed := errors.New(`malformed HTTP status code "2x0"`)
	for _, path := range []string{"/proxy/upload", "/socks/", "/certificates/tls:x509:", "/connection%20refused"} {
		err := &url.Error{Op: "Post", URL: "http://example.com" + path, Err: malformed}
		if kind, stage := classifyError(err, readingControl(t)); kind != "request" || stage != "read" {
			t.Errorf("%s: %s at %s, want request at read", path, kind, stage)
		}
		// and while the hop connects
		c := newReqControl("t", requestOptions{}, false)
		c.hopBegin()
		err = &url.Error{Op: "Post", URL: "http://example.com" + path, Err: errors.New("dial tcp 127.0.0.1:1: failed")}
		if kind, stage := classifyError(err, c); kind != "connect" || stage != "connect" {
			t.Errorf("%s: %s at %s, want connect at connect", path, kind, stage)
		}
		c.finish()
	}
}

// The text of a response (a malformed status line or header line) names no
// failure of a dial or of TLS once the request has gone out; while the hop
// connects, the text of upstream's proxy dialer, of a refused dial and of a TLS
// stack still does.
func TestAResponseNamesNoDialFailure(t *testing.T) {
	for _, text := range []string{
		`malformed HTTP status code "proxy"`,
		`malformed MIME header line: socks`,
		`malformed MIME header line: connection refused`,
		`malformed MIME header line: no route to host`,
		`malformed MIME header line: certificate`,
		`malformed MIME header line: tls: x509: oops`,
		`malformed MIME header line: server gave http response to https client`,
	} {
		err := &url.Error{Op: "Post", URL: "http://example.com/", Err: errors.New(text)}
		if kind, stage := classifyError(err, readingControl(t)); kind != "request" || stage != "read" {
			t.Errorf("%q: %s at %s, want request at read", text, kind, stage)
		}
	}
	for text, want := range map[string]string{
		"proxy responded with non 200 code: 407 Proxy Authentication Required": "proxy",
		"socks connect tcp 127.0.0.1:1080->example.com:443: unknown error":     "proxy",
		"dial tcp 127.0.0.1:1: connect: connection refused":                    "connect",
		"tls: first record does not look like a TLS handshake":                 "tls",
	} {
		c := newReqControl("t", requestOptions{}, false)
		c.hopBegin()
		err := &url.Error{Op: "Get", URL: "http://example.com/", Err: errors.New(text)}
		if kind, stage := classifyError(err, c); kind != want || stage != "connect" {
			t.Errorf("%q: %s at %s, want %s at connect", text, kind, stage, want)
		}
		c.finish()
	}
}

// Quoted words name no failure: Go quotes the status line and header line of a
// malformed response, a GOAWAY's debug data and URLs, which the server or the
// caller chose. A header line "connection reset" made the failure a retryable
// connection_closed, so a GET was sent again.
func TestQuotedWordsNameNoFailure(t *testing.T) {
	for _, text := range []string{
		`malformed MIME header: missing colon: "connection reset"`,
		`malformed MIME header line: "broken pipe"`,
		`malformed HTTP status code "server closed"`,
		`malformed HTTP version "unexpected EOF"`,
		`bad Content-Length "connection was aborted\" or \"eof"`,
		`malformed HTTP response "x509: certificate"`,
	} {
		err := &url.Error{Op: "Get", URL: "http://example.com/", Err: errors.New(text)}
		if kind, stage := classifyError(err, readingControl(t)); kind != "request" || stage != "read" {
			t.Errorf("%q: %s at %s, want request at read", text, kind, stage)
		}
	}
	// the words outside the quotes still count
	err := errors.New(`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug="ok"`)
	if kind, stage := classifyError(err, readingControl(t)); kind != "connection_closed" || stage != "read" {
		t.Errorf("GOAWAY: %s at %s, want connection_closed at read", kind, stage)
	}
}

// A TLS failure after the handshake is told by its type: a TLS failure of the
// stage it came in, also behind an error that wraps two (where errors.Unwrap
// stops) and over HTTP/3, whose alert closes the QUIC connection with CRYPTO_ERROR
// (0x100 + the alert) and unwraps to net.ErrClosed: another attempt meets it again
// (TLS 1.3 refuses a client certificate so, TLS 1.2 renegotiates). A record
// damaged on the way or the peer's internal_error (a loaded server) is a broken
// connection, as it is through an https:// proxy (TestForwardProxyFailures).
func TestATLSAlertKeepsItsStage(t *testing.T) {
	remote := func(alert uint8) error { return &net.OpError{Op: "remote error", Err: alertTest(alert)} }
	local := func(alert uint8) error { return &net.OpError{Op: "local error", Err: alertTest(alert)} }
	for name, c := range map[string]struct {
		err  error
		kind string
	}{
		"refused":          {remote(116), "tls"},
		"bad cert":         {remote(42), "tls"},
		"joined":           {fmt.Errorf("%w; %w", errors.New("read failed"), remote(116)), "tls"},
		"renegotiation":    {local(10), "tls"}, // unexpected_message: a HelloRequest
		"no renegotiation": {local(100), "tls"},
		"undecodable":      {remote(50), "tls"}, // decode_error, as of a client certificate
		"our internal":     {local(80), "tls"},
		"our refusal":      {local(116), "tls"},
		"quic":             {fmt.Errorf("HTTP/3 request failed: %w", &quic.TransportError{Remote: true, ErrorCode: 0x174}), "tls"},
		"quic reason":      {&quic.TransportError{Remote: true, ErrorCode: 0x12a, FrameType: 6, ErrorMessage: "bye"}, "tls"},
		"quic local":       {&quic.TransportError{ErrorCode: 0x10a}, "tls"},
		"quic refusing":    {&quic.TransportError{ErrorCode: 0x178}, "tls"}, // our no_application_protocol
		"quic internal":    {&quic.TransportError{ErrorCode: 0x150}, "tls"},
		"certificate":      {x509.UnknownAuthorityError{}, "tls"}, // a resumed HTTP/3 handshake ends after the request went out
		// quic-go's close of a handshake whose certificate fails, unwrapping to the failure
		"quic certificate":   {fmt.Errorf("%w: %w", &quic.TransportError{ErrorCode: 0x12a}, x509.UnknownAuthorityError{}), "tls"},
		"loaded certificate": {fmt.Errorf("%w: %w", remote(80), x509.UnknownAuthorityError{}), "tls"},
		"damaged":            {local(20), "connection_closed"},
		"damaged there":      {remote(20), "connection_closed"},
		"garbage":            {tls.RecordHeaderError{Msg: "received record with version 9 when expecting version 303"}, "connection_closed"},
		"proxy's garbage":    {crandtls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, "connection_closed"},
		"loaded":             {remote(80), "connection_closed"},
		"joined loaded":      {fmt.Errorf("%w; %w", errors.New("read failed"), remote(80)), "connection_closed"},
		"quic loaded":        {&quic.TransportError{Remote: true, ErrorCode: 0x150}, "connection_closed"},
	} {
		err := &url.Error{Op: "Get", URL: "https://example.com/", Err: c.err}
		if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != "read" {
			t.Errorf("%s: %v: %s at %s, want %s at read", name, err, kind, stage, c.kind)
		}
	}
	// a new HTTP/2 connection that broke before the request went out: a connection
	// that failed, as one the server reset; a refusal stays a TLS failure
	for _, c := range []struct {
		err  error
		kind string
	}{{remote(80), "connect"}, {local(20), "connect"}, {remote(116), "tls"}, {local(10), "tls"}} {
		err := &url.Error{Op: "Get", URL: "https://example.com/", Err: &http2.NotSentError{Err: c.err}}
		if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != "connect" {
			t.Errorf("%v: %s at %s, want %s at connect", err, kind, stage, c.kind)
		}
	}
	// while the hop connects, each is a TLS failure
	ctl := newReqControl("t", requestOptions{}, false)
	defer ctl.finish()
	ctl.hopBegin()
	for _, err := range []error{local(20), remote(80), &quic.TransportError{Remote: true, ErrorCode: 0x150}} {
		if kind, stage := classifyError(err, ctl); kind != "tls" || stage != "connect" {
			t.Errorf("%v: %s at %s, want tls at connect", err, kind, stage)
		}
	}
}

// The reason phrase of an HTTP/3 or QUIC close is the peer's words: they name no
// failure. "connection reset" made the close of a request a retryable
// connection_closed, so a GET was sent again; "certificate" made the close of a
// connection a TLS failure.
func TestAPeersReasonNamesNoFailure(t *testing.T) {
	for _, c := range []struct {
		err         error
		kind, stage string
	}{
		{&http3.Error{Remote: true, ErrorCode: 0x10c, ErrorMessage: "connection reset", Connection: true},
			"request", "read"},
		{&http3.Error{Remote: true, ErrorCode: 0x101, ErrorMessage: "goaway: server closed", Connection: true},
			"request", "read"},
		{&quic.ApplicationError{Remote: true, ErrorCode: 0x100, ErrorMessage: "tls: x509: certificate"},
			"connection_closed", "read"},
		{&quic.TransportError{Remote: true, ErrorCode: 0x1, ErrorMessage: "tls: x509: certificate"},
			"connection_closed", "read"},
	} {
		err := &url.Error{Op: "Get", URL: "https://example.com/", Err: fmt.Errorf("HTTP/3 request failed: %w", c.err)}
		if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != c.stage {
			t.Errorf("%v: %s at %s, want %s at %s", err, kind, stage, c.kind, c.stage)
		}
	}
	// while the hop connects, the text of a TLS stack still counts, the peer's does not
	c := newReqControl("t", requestOptions{}, false)
	defer c.finish()
	c.hopBegin()
	for _, err := range []error{
		&quic.TransportError{Remote: true, ErrorCode: 0x1, ErrorMessage: "tls: x509: certificate"},
		&quic.ApplicationError{Remote: true, ErrorCode: 0x100, ErrorMessage: "tls: x509: certificate"},
	} {
		if kind, stage := classifyError(err, c); kind != "connect" || stage != "connect" {
			t.Errorf("%v: %s at %s, want connect at connect", err, kind, stage)
		}
	}
	// a local close keeps its words: quic-go's own
	local := &quic.TransportError{ErrorCode: 0x1, ErrorMessage: "tls: handshake failed"}
	if kind, stage := classifyError(local, c); kind != "tls" || stage != "connect" {
		t.Errorf("%v: %s at %s, want tls at connect", local, kind, stage)
	}
	localH3 := &http3.Error{ErrorCode: 0x101, ErrorMessage: "connection reset"}
	if kind, stage := classifyError(localH3, readingControl(t)); kind != "connection_closed" || stage != "read" {
		t.Errorf("%v: %s at %s, want connection_closed at read", localH3, kind, stage)
	}
}

// readingControl: a request whose hop wrote its request and waits for the answer.
func readingControl(t *testing.T) *reqControl {
	c := newReqControl("t", requestOptions{}, false)
	t.Cleanup(c.finish)
	tr := c.trace(c.hopBegin())
	tr.GotConn(httptrace.GotConnInfo{})
	tr.WroteRequest(httptrace.WroteRequestInfo{})
	return c
}

// A server that refuses the request over HTTP/2 or HTTP/3 and asks for HTTP/1.1
// (as for a TLS 1.2 renegotiation, which HTTP/2 forbids): a protocol failure of
// its stage, which says what to do; a GOAWAY of it was a retryable
// connection_closed, so a GET was sent again to meet it again.
func TestTheServerAsksForHTTP11(t *testing.T) {
	for _, c := range []struct {
		err         error
		kind, stage string
	}{
		{http2.StreamError{StreamID: 1, Code: http2.ErrCodeHTTP11Required}, "protocol", "read"},
		{http2.GoAwayError{LastStreamID: 1, ErrCode: http2.ErrCodeHTTP11Required}, "protocol", "read"},
		{&http2.NotSentError{Err: http2.GoAwayError{ErrCode: http2.ErrCodeHTTP11Required}}, "protocol", "connect"},
		{fmt.Errorf("HTTP/3 request failed: %w", &http3.Error{Remote: true, ErrorCode: http3.ErrCodeVersionFallback}),
			"protocol", "read"},
		{&http3.Error{Remote: true, ErrorCode: http3.ErrCodeVersionFallback, Connection: true}, "protocol", "read"},
		// other codes, our own close
		{http2.StreamError{StreamID: 1, Code: http2.ErrCodeRefusedStream}, "request", "read"},
		{http2.GoAwayError{LastStreamID: 1, ErrCode: http2.ErrCodeNo}, "connection_closed", "read"},
		{&http3.Error{ErrorCode: http3.ErrCodeVersionFallback}, "request", "read"},
	} {
		err := &url.Error{Op: "Get", URL: "https://example.com/", Err: c.err}
		if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != c.stage {
			t.Errorf("%v: %s at %s, want %s at %s", err, kind, stage, c.kind, c.stage)
		}
		msg := errorPayload(err, readingControl(t))["body"].(string)
		if hint := strings.Contains(msg, "http_version='1.1'"); hint != (c.kind == "protocol") {
			t.Errorf("%v: message %q", err, msg)
		}
	}
	// a response that has begun: the GOAWAY or QUIC close that refused another
	// request of the connection ends it too, and it was served (over HTTP/3 as any
	// close of the connection by the server: request)
	for _, c := range []struct {
		err  error
		kind string
	}{
		{http2.GoAwayError{LastStreamID: 3, ErrCode: http2.ErrCodeHTTP11Required}, "connection_closed"},
		{&http3.Error{Remote: true, ErrorCode: http3.ErrCodeVersionFallback, Connection: true}, "request"},
	} {
		ctl := readingControl(t)
		ctl.arm("body", 0)
		err := &url.Error{Op: "Get", URL: "https://example.com/", Err: c.err}
		if kind, stage := classifyError(err, ctl); kind != c.kind || stage != "body" {
			t.Errorf("body %v: %s at %s, want %s at body", err, kind, stage, c.kind)
		}
		if msg := errorPayload(err, ctl)["body"].(string); strings.Contains(msg, "http_version") {
			t.Errorf("body %v: message %q", err, msg)
		}
	}
}

// A new HTTP/2 connection the server ended before the request went out: stage
// connect, so retries= repeats it for every method.
func TestNotSentIsConnect(t *testing.T) {
	for _, c := range []struct {
		err  error
		kind string
	}{
		{http2.GoAwayError{ErrCode: http2.ErrCodeNo, DebugData: "draining"}, "connect"},
		{&net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("wsarecv", syscall.Errno(wsaECONNRESET))}, "connect"},
		{&net.OpError{Op: "remote error", Err: errors.New("tls: certificate required")}, "tls"},
	} {
		kind, stage := classifyError(&http2.NotSentError{Err: c.err}, nil)
		if kind != c.kind || stage != "connect" {
			t.Errorf("%v: %s at %s, want %s at connect", c.err, kind, stage, c.kind)
		}
	}
}

func TestRouteErrorIsConfiguration(t *testing.T) {
	u, _ := url.Parse("http://user:secret@x/path?q=1#f")
	for _, kind := range []string{"session_configuration", "configuration", "request"} {
		re := newRouteError(u, kind, "no")
		if re.Error() != "redirect to http://x/path: no" {
			t.Fatalf("message %q", re.Error())
		}
		err := &url.Error{Op: "Get", URL: "http://x/", Err: re}
		if got, _ := classifyError(err, nil); got != kind || !isRouteError(err) {
			t.Fatalf("kind %q, want %q", got, kind)
		}
	}
	// a URL without a host and a path: quoted, not "javascript::"
	if js, _ := url.Parse("javascript:alert(1)"); newRouteError(js, "invalid_request", "no").Error() != `redirect to "javascript:": no` {
		t.Fatalf("message %q", newRouteError(js, "invalid_request", "no").Error())
	}
	if got := stripZone("fe80::1%eth0/128"); got != "fe80::1/128" {
		t.Fatalf("stripZone %q", got)
	}
}

// the same table as tests/test_proxies.py test_no_proxy_host, which reaches this function
// through tamamo_host for the names that are not ASCII
func TestNoProxyHost(t *testing.T) {
	cases := []struct{ host, want string }{
		{"B\u00fccher.Example.", "xn--bcher-kva.example"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"XN--BCHER-KVA.example", "xn--bcher-kva.example"},
		{"STRA\u1e9eE.de", "xn--strae-oqa.de"},
		{"\u00df.de", "xn--zca.de"},
		{"\u0130stanbul.example", "xn--istanbul-o0e.example"},
		{"\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com", "example.com"},
		{"10\uff0e0\uff0e0\uff0e1", "10.0.0.1"},
		{"b\u00fccher\u3002example", "xn--bcher-kva.example"},
		{"\u4f8b\u3048.\u30c6\u30b9\u30c8", "xn--r8jz45g.xn--zckzah"},
		{"bu\u0308cher.example", "xn--bcher-kva.example"},
		{"ascii.EXAMPLE..", "ascii.example"},
		{"a.b\u00fccher.xn--abc", "a.b\u00fccher.xn--abc"}, // IDNA rejects xn--abc
		{"\u00c4\u00d6\u00dc.\u00fc", "xn--4ca0bs.xn--tda"},
	}
	for _, c := range cases {
		if got := noProxyHost(c.host); got != c.want {
			t.Errorf("noProxyHost(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// one form of the host for every transport: the URL that the connection, SNI, the pools,
// HTTP/3 and the cookies see
func TestAsciiURL(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"https://B\u00dcCHER.example/p?q=1", "https://xn--bcher-kva.example/p?q=1"},
		{"https://b\u00fccher.example:8443/p", "https://xn--bcher-kva.example:8443/p"},
		{"http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54:8080/", "http://localhost:8080/"},
		{"https://\u4f8b\u3048\u3002test/", "https://xn--r8jz45g.test/"},
		{"https://b\u00fccher.example./", "https://xn--bcher-kva.example./"},
		{"http://user:pw@b\u00fccher.example/", "http://user:pw@xn--bcher-kva.example/"},
		{"http://\uff11\uff12\uff17.0.0.1:81/", "http://127.0.0.1:81/"},
		{"https://Example.COM/", "https://example.com/"}, // in lower case, as browsers and requests send it
		{"https://[FE80::1]/", "https://[fe80::1]/"},
		{"https://[fe80::1%25eth0]:8443/", "https://[fe80::1%25eth0]:8443/"},
		{"https://[FE80::A%25Eth0]/", "https://[fe80::a%25Eth0]/"}, // the zone as it is
		{"https://a.example./", "https://a.example./"},
		// one form of an address and a port, as browsers and okhttp write them: the
		// short form, a port as a number, no default port
		{"http://b\u00fccher.example:/", "http://xn--bcher-kva.example/"},
		{"https://[fe80::1%25eth0]:443/", "https://[fe80::1%25eth0]/"},
		{"http://[0:0:0:0:0:0:0:1]:080/", "http://[::1]/"},
		{"http://[::FFFF:127.0.0.1]:08080/", "http://[::ffff:7f00:1]:8080/"},
		{"http://a.example:443/", "http://a.example:443/"}, {"https://a.example:0443/", "https://a.example/"},
		{"http://a.example:000081/x", "http://a.example:81/x"},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", c.raw, err)
		}
		got, err := asciiURL(u)
		if err != nil || got.String() != c.want {
			t.Errorf("asciiURL(%q) = %q, %v; want %q", c.raw, got.String(), err, c.want)
		}
		if got.String() == u.String() && got != u {
			t.Errorf("asciiURL(%q) copied a URL that did not change", c.raw)
		}
	}
	if u, err := asciiURL(nil); u != nil || err != nil {
		t.Error("asciiURL(nil) != nil")
	}
	// names that IDNA refuses or DNS cannot carry fail, as requests raises InvalidURL for them
	long := strings.Repeat("x", 60) + "\u00fc" // 64 bytes encoded
	refused := map[string]string{"https://a.b\u00fccher.xn--abc/": "invalid host name",
		"https://a\u200db.example/": "invalid host name", "https://b\u00fccher..example/": "is empty",
		"https://.b\u00fccher.example/": "is empty", "https://" + long + ".example/": "longer than 63",
		"https://" + strings.Repeat("a.", 125) + "b\u00fccher.example/": "longer than 253",
		// what url.Parse takes in a name and the WHATWG URL standard does not
		"http://a%25b.example/":  `invalid host name "a%b.example": %, <, and > cannot be in a host name`,
		"http://a<b.example/":    `invalid host name "a<b.example": %, <, and > cannot be in a host name`,
		"http://a>b.example:80/": `invalid host name "a>b.example": %, <, and > cannot be in a host name`,
		// a port that neither okhttp nor a request URL in Python takes
		"http://a.example:65536/": `invalid port "65536": out of range 1-65535`,
		"http://a.example:0/":     `invalid port "0": out of range 1-65535`,
		"http://[::1]:00/":        `invalid port "00": out of range 1-65535`}
	for raw, want := range refused {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if _, err := asciiURL(u); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("asciiURL(%q): err = %v, want %q", raw, err, want)
		}
	}
	for _, port := range []string{"", "1", "080", "65535"} {
		if !validPort(port) {
			t.Errorf("validPort(%q) = false", port)
		}
	}
}

// okhttp's canReuseConnectionFor and HttpEngine.sameConnection compare HttpUrl's host,
// port, and scheme, in which each spelling of a URL is one
func TestUrlconnectionSameConnection(t *testing.T) {
	same := [][2]string{{"http://xn--bcher-kva.example/", "http://b\u00fccher.example/get"},
		{"http://example.com/", "http://\uff45\uff58\uff41\uff4d\uff50\uff4c\uff45.com/get"},
		{"http://[::1]/", "http://[0:0:0:0:0:0:0:1]/get"}, {"http://a.example/", "http://a.example:080/get"},
		{"http://A.example/", "HTTP://a.EXAMPLE:80/"}, {"https://a.example:443/", "https://a.example/"}}
	other := [][2]string{{"http://a.example/", "http://sub.a.example/"}, {"http://a.example/", "http://a.example:81/"},
		{"http://a.example/", "https://a.example/"}, {"http://a.example:443/", "https://a.example/"},
		{"http://a.example/", "http://a.example./"}}
	for i, pairs := range [][][2]string{same, other} {
		for _, p := range pairs {
			a, _ := url.Parse(p[0])
			b, _ := url.Parse(p[1])
			if got := urlconnectionSameConnection(a, b); got != (i == 0) {
				t.Errorf("urlconnectionSameConnection(%q, %q) = %v", p[0], p[1], got)
			}
		}
	}
}

// the URL of a request: its path and query escaped as a Location's, so url.URL sends the
// path as written ("a%2Fb" stays "a%2Fb") and no space goes raw in the query
func TestRequestReference(t *testing.T) {
	cases := map[string]string{
		"http://h.example/p q?a b\"c<d>e'f\xc3\xbc%zz": "/p%20q?a%20b%22c%3Cd%3Ee%27f%C3%BC%zz",
		"http://h.example/x/a%2Fb c":                   "/x/a%2Fb%20c",
		"https://u:p@h.example:8443/a%zz":              "/a%25zz",
		"http://h.example?q=1 2":                       "/?q=1%202",
		"http://h.example/(a)!*'b\"c;d=e@f:g$h&i+j,k":  "/(a)!*'b%22c;d=e@f:g$h&i+j,k",
		// as browsers and okhttp read a URL: a backslash is a slash, tabs and newlines
		// are removed, and spaces at the ends; no dot segments, escaped ones too
		"http://h.example/a\\b?c\\d":       "/a/b?c\\d",
		"http://h.example/a\tb?c\nd ":      "/ab?cd",
		" \x01http://h.example/a b ":       "/a%20b",
		"http://h.example/a/../b/%2e%2E/c": "/c",
		"http://h.example/a/./b/.":         "/a/b/",
		"http://h.example/a/%2E?x/../y":    "/a/?x/../y",
		"http://h.example/..":              "/",
		"http://h.example/a/.%2e#/..":      "/",
		"http://h.example/.a/..b/a.":       "/.a/..b/a.",
		"http://h.example/a//../b":         "/a/b",
	}
	for raw, want := range cases {
		req, err := http.NewRequest("GET", http.RequestReference(raw), nil)
		if err != nil || req.URL.RequestURI() != want || req.URL.Hostname() != "h.example" {
			t.Errorf("RequestReference(%q): %v, %v; want %q", raw, req, err, want)
		}
	}
	if got := http.RequestReference("http://h.example\\a/b"); got != "http://h.example/a/b" {
		t.Errorf("RequestReference(backslash after the host) = %q", got)
	}
	for _, raw := range []string{"ftp://h/a b", "h.example/a b"} {
		if got := http.RequestReference(raw); got != raw {
			t.Errorf("RequestReference(%q) = %q", raw, got)
		}
	}
	// an empty path is "/", as browsers and requests write it
	for raw, want := range map[string]string{"http://h.example": "http://h.example/", "http://h.example?q": "http://h.example/?q",
		"http://u@h.example#f": "http://u@h.example/#f", "http://h.example/?q": "http://h.example/?q"} {
		if got := http.RequestReference(raw); got != want {
			t.Errorf("RequestReference(%q) = %q, want %q", raw, got, want)
		}
	}
}

// one spelling of a host and port; a host that is not one is left as it is, for the
// checks of the route (hostError)
func TestCanonicalHost(t *testing.T) {
	for host, want := range map[string]string{"A.EXAMPLE:0080": "a.example", "a.example:": "a.example",
		"a.example:443": "a.example:443", "[0:0:0:0:0:0:0:1]:080": "[::1]", "[::FFFF:127.0.0.1]": "[::ffff:7f00:1]",
		"[FE80::1%Eth0]:80": "[fe80::1%Eth0]", "a.example:80:80": "a.example:80:80", "a.example:x": "a.example:x",
		"[foo]:80": "[foo]", "[::1]x": "[::1]x", "a.example:00": "a.example:0"} {
		if got := http.CanonicalHost("http", host); got != want {
			t.Errorf("CanonicalHost(%q) = %q, want %q", host, got, want)
		}
	}
	if got := http.CanonicalHost("https", "a.example:443"); got != "a.example" {
		t.Errorf("CanonicalHost(https, a.example:443) = %q", got)
	}
}

// the same address, its zone too (sameAddress), or in any zone; okhttp's HttpUrl takes
// the zone only of the address of the URL before (tamamo's first URL)
func TestSameAddressAndOkhttpRefuses(t *testing.T) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	from := parse("http://[fe80::1%25eth0]/")
	for raw, want := range map[string][3]bool{ // sameAddress, sameAddressInAnyZone, okhttpRefuses
		"http://[fe80::1%25eth0]:8080/": {true, true, false}, "http://[fe80::1]/": {false, true, false},
		"http://[fe80::1%25eth1]/": {false, true, true}, "http://[fe80::1%25Eth0]/": {false, true, true},
		"http://[fe80::2%25eth0]/": {false, false, true}, "http://a.example/": {false, false, false},
		"https://[fe80::2]/": {false, false, false}, "ftp://a.example/": {false, false, true},
		"http://a.example:0/": {false, false, true}, "http://a%25b.example/": {false, false, true}} {
		to := parse(raw)
		got := [3]bool{sameAddress(from, to), sameAddressInAnyZone(from, to), okhttpRefuses(from, to)}
		if got != want {
			t.Errorf("%s: sameAddress, sameAddressInAnyZone, okhttpRefuses = %v, want %v", raw, got, want)
		}
	}
	if sameAddress(nil, from) || sameAddressInAnyZone(from, nil) || !okhttpRefuses(from, nil) {
		t.Error("a nil URL")
	}
}

// HttpUrl.toHostHeader(): no zone (RFC 6874), an IPv4-mapped address as the IPv4 one
// (httpUrlRequest, as HttpUrl holds it)
func TestOkhttpHostHeader(t *testing.T) {
	for raw, want := range map[string]string{"http://[fe80::1%25Eth0]:8080/": "[fe80::1]:8080",
		"http://[::ffff:7f00:1]/": "127.0.0.1", "https://[::FFFF:127.0.0.1]:443/": "127.0.0.1",
		"http://[0:0::1]:80/": "[::1]", "http://A.example:81/": "a.example:81",
		// HttpUrlHost leaves an address with a zone as it is, and so its URL; the Host has none
		"http://[::ffff:7f00:1%25eth0]:81/": "127.0.0.1:81"} {
		req, _ := http.NewRequest("GET", raw, nil)
		req, err := asciiRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := okhttpHostHeader(httpUrlRequest(req), true); got != want {
			t.Errorf("okhttpHostHeader(%s) = %q, want %q", raw, got, want)
		}
	}
	// without httpUrlRequest (the urlconnection profiles): the form of the URL
	for raw, want := range map[string]string{"http://[::ffff:127.0.0.1]/": "[::ffff:7f00:1]",
		"http://[::ffff:7f00:1%25eth0]:81/": "[::ffff:7f00:1]:81"} {
		u, _ := url.Parse(raw)
		if got := okhttpHostHeader(&http.Request{URL: u, Host: u.Host}, false); got != want {
			t.Errorf("okhttpHostHeader(%s) = %q, want %q", raw, got, want)
		}
	}
	// the URL, the Host, and the redirects (the client, by the context) too
	req, _ := http.NewRequest("GET", "http://[::ffff:7f00:1]:8080/x", nil)
	req, _ = asciiRequest(req)
	if out := httpUrlRequest(req); out.URL.String() != "http://127.0.0.1:8080/x" || out.Host != "127.0.0.1:8080" ||
		req.URL.Host != "[::ffff:7f00:1]:8080" {
		t.Errorf("httpUrlRequest: %s, Host %q (the request: %s)", out.URL, out.Host, req.URL)
	}
	req, _ = http.NewRequest("GET", "http://[::ffff:7f00:1]/", nil)
	req.Host = "other.example"
	if out := httpUrlRequest(req); out.URL.Host != "127.0.0.1" || out.Host != "other.example" {
		t.Errorf("httpUrlRequest with a host_override: %s, Host %q", out.URL, out.Host)
	}
	for host, want := range map[string]string{"[::ffff:7f00:1]": "127.0.0.1", "[::ffff:7f00:1]:81": "127.0.0.1:81",
		"[::ffff:7f00:1%25eth0]": "[::ffff:7f00:1%25eth0]", "[::1]:80": "[::1]:80", "127.0.0.1": "127.0.0.1",
		"a.example:81": "a.example:81", "[": "[", "[::ffff:7f00:1": "[::ffff:7f00:1"} {
		if got := http.HttpUrlHost(host); got != want {
			t.Errorf("HttpUrlHost(%q) = %q, want %q", host, got, want)
		}
	}
}

// the Host of a request (the :authority of HTTP/2 and HTTP/3, a host_override) gets the
// form of its URL; a request that has nothing to change is not copied
func TestAsciiRequest(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://B\u00dcCHER.example:8443/x", nil)
	got, err := asciiRequest(req)
	if err != nil || got.URL.Host != "xn--bcher-kva.example:8443" || got.Host != "xn--bcher-kva.example:8443" {
		t.Fatalf("asciiRequest: URL host %q, Host %q, %v", got.URL.Host, got.Host, err)
	}
	if req.Host != "B\u00dcCHER.example:8443" {
		t.Errorf("asciiRequest changed the request it copied: Host %q", req.Host)
	}
	over, _ := http.NewRequest("GET", "http://127.0.0.1/", nil)
	over.Host = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"
	if got, _ := asciiRequest(over); got.Host != "localhost" || got.URL != over.URL {
		t.Errorf("asciiRequest(host override): Host %q", got.Host)
	}
	plain, _ := http.NewRequest("GET", "http://example.com/", nil)
	if got, _ := asciiRequest(plain); got != plain {
		t.Error("asciiRequest copied a request that did not change")
	}
	// a Host header of the application (an ASCII one as it is) is the Host (:authority)
	plain.Header = http.Header{"Host": {"Other.example"}}
	if got, _ := asciiRequest(plain); got.Host != "Other.example" || got.Header["Host"][0] != "Other.example" {
		t.Errorf("asciiRequest(Host header): Host %q", got.Host)
	}
	// in the asciiName form, in a copy of the headers
	named, _ := http.NewRequest("GET", "http://example.com/", nil)
	named.Header = http.Header{"host": {"b\u00fccher.example:81"}, "Accept": {"*/*"}}
	got, err = asciiRequest(named)
	if err != nil || got.Header["host"][0] != "xn--bcher-kva.example:81" || got.Header["Accept"][0] != "*/*" ||
		got.Host != "xn--bcher-kva.example:81" {
		t.Errorf("asciiRequest(Host header): %v, Host %q, %v", got.Header, got.Host, err)
	}
	// over a host_override too
	named.Host = "over.example"
	if got, _ := asciiRequest(named); got.Host != "xn--bcher-kva.example:81" {
		t.Errorf("asciiRequest(Host header, host_override): Host %q", got.Host)
	}
	named.Host = named.URL.Host
	if named.Header["host"][0] != "b\u00fccher.example:81" {
		t.Errorf("asciiRequest changed the headers of the request it copied: %v", named.Header)
	}
	named.Header["host"] = []string{"a\u200db.example"}
	if _, err := asciiRequest(named); err == nil || !strings.Contains(err.Error(), "invalid host name") {
		t.Errorf("asciiRequest(refused Host header): err = %v", err)
	}
	// a Host header or a host_override that no URL can have
	for value, want := range map[string]string{"a%b.example": "cannot be in a host name", "a.example:99999": "out of range",
		"a.example:0": "out of range", "a.example:http": "invalid port in", "a<b.example": `"a<b.example"`,
		"[foo]": "not an IPv6 address", "[127.0.0.1]": "not an IPv6 address", "[::1]x": "only a port",
		"[::1": "no ]", "[::1]:80:80": "only a port", "[::1]:0": "out of range", ":80": "no host name", ":": "no host name"} {
		named.Header["host"] = []string{value}
		if _, err := asciiRequest(named); err == nil || !strings.Contains(err.Error(), "invalid Host header") ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("asciiRequest(Host header %q): err = %v, want %q", value, err, want)
		}
		over, _ := http.NewRequest("GET", "http://127.0.0.1/", nil)
		over.Host = value
		if _, err := asciiRequest(over); err == nil || !strings.Contains(err.Error(), "invalid host_override") ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("asciiRequest(host_override %q): err = %v, want %q", value, err, want)
		}
	}
	// a name that DNS cannot carry goes to no resolver: sent as it is, as curl and requests send it
	named.Header["host"] = []string{"a..example"}
	if got, err := asciiRequest(named); err != nil || got.Host != "a..example" {
		t.Errorf("asciiRequest(Host header a..example): %v", err)
	}
	for _, value := range []string{"[::1]:8080", "[::1]", "[::1]:", "localhost:80", "example.com.", "example.com:",
		"a.example:080", "[fe80::1%eth0]"} {
		named.Header["host"] = []string{value}
		if got, err := asciiRequest(named); err != nil || got.Host != value {
			t.Errorf("asciiRequest(Host header %q): Host %q, %v", value, got.Host, err)
		}
	}
	named.Header["host"] = []string{"b\u00fccher.example:81"}
	// an override that differs from the URL only in case stays as it is
	odd, _ := http.NewRequest("GET", "http://Example.com/", nil)
	odd.Host = "EXAMPLE.com"
	if got, _ := asciiRequest(odd); got.Host != "EXAMPLE.com" || got.URL.Host != "example.com" {
		t.Errorf("asciiRequest(host override): Host %q, URL host %q", got.Host, got.URL.Host)
	}
}

// a Location resolves as browsers (the WHATWG URL parser) and okhttp (HttpUrl) resolve
// it: with the scheme of the request and fewer than two slashes, relative to it (as
// requests too); after two or more slashes or slashes and backslashes, or after another
// http(s) scheme, an authority
func TestLocationReference(t *testing.T) {
	base, _ := url.Parse("http://h.example/r/x?q=1")
	cases := map[string]string{
		"http:foo":              "http://h.example/r/foo",
		"HTTP:/get":             "http://h.example/get",
		"http:a:b":              "http://h.example/r/a:b",
		"http:?z=2":             "http://h.example/r/x?z=2",
		"http:":                 "http://h.example/r/x?q=1",
		"http://other/p":        "http://other/p",
		"http:///get":           "http://get",
		"///get/p":              "http://get/p",
		"http:////get":          "http://get",
		`http:\\evil.example\x`: "http://evil.example/x",
		`\\evil.example\x`:      "http://evil.example/x",
		`/\evil.example`:        "http://evil.example",
		`/a\b?c\d#e\f`:          `http://h.example/a/b?c\d#e%5Cf`,
		"https:foo":             "https://foo",
		"https:/foo/p":          "https://foo/p",
		"https:":                "https:",
		"1abc:x":                "http://h.example/r/1abc:x",
		" \t/abs\n ":            "http://h.example/abs",
		"/a\tb":                 "http://h.example/ab",
		"/abs":                  "http://h.example/abs",
		"rel":                   "http://h.example/r/rel",
		"javascript:alert(1)":   "javascript:alert(1)",
		"ftp://f.example/x":     "ftp://f.example/x",
		// what url.Parse refuses: a stray "%" (sent as "%25", except in the query),
		// control characters (escaped), an escaped ASCII letter in the host (decoded)
		"/100%":                    "http://h.example/100%25",
		"/get%zz?a=%zz#f%":         "http://h.example/get%25zz?a=%zz#f%25",
		"/a\x0bb?c\x01d":           "http://h.example/a%0Bb?c%01d",
		"http://ex%61mple.com/%7e": "http://example.com/%7e",
		"//ex%61mple.com:80/x":     "http://example.com:80/x",
		"http://u%40:p@ex%61.com/": "http://u%40:p@exa.com/",
		"http://u%zz@b.example/":   "http://u%25zz@b.example/",
		"//b.example:8%30/x":       "",                    // the port is digits, not escapes
		"http://a%3Cb.example/":    "http://a<b.example/", // as "<", which asciiURL refuses
		// the query escapes of browsers and okhttp, the path escapes of okhttp; an
		// escape in the path is sent as it is
		"/p q?a b\"c'<d>\xc3\xbc%zz": "http://h.example/p%20q?a%20b%22c%27%3Cd%3E%C3%BC%zz",
		"/x/a%2Fb%2Bc%3Bd e":         "http://h.example/x/a%2Fb%2Bc%3Bd%20e",
		"/x/(a)!*'b\"c":              "http://h.example/x/(a)!*'b%22c",
		"/x/^|{}`<>\xc3\xbc?^|{}`":   "http://h.example/x/%5E%7C%7B%7D%60%3C%3E%C3%BC?^|{}`",
	}
	for loc, want := range cases {
		u, err := base.Parse(http.LocationReference(base, loc))
		if want == "" {
			if err == nil {
				t.Errorf("%q: %v; want an error", loc, u)
			}
			continue
		}
		if err != nil || u.String() != want {
			t.Errorf("%q: %v, %v; want %q", loc, u, err, want)
		}
	}
	// what neither browsers nor okhttp take stays refused
	for _, loc := range []string{"http://a%20b/", "http://a%2Fb/", "http://a%3Ab/", "http://[::1%zz]/"} {
		if u, err := base.Parse(http.LocationReference(base, loc)); err == nil && u.Hostname() != "" {
			t.Errorf("%q: %v; want an error", loc, u)
		}
	}
	secure, _ := url.Parse("https://h.example/")
	if u, err := secure.Parse(http.LocationReference(secure, "http:foo")); err != nil || u.String() != "http://foo" {
		t.Errorf("http:foo from https: %v, %v", u, err)
	}
}

// a URL whose name DNS cannot carry is an error, ASCII or not
func TestAsciiURLRefusesNames(t *testing.T) {
	for _, raw := range []string{"http://a..example/", "http://.example/", "http://a.example../",
		"http://" + strings.Repeat("a", 64) + ".example/", "http://b\u00fccher..example/"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if _, err := asciiURL(u); err == nil {
			t.Errorf("asciiURL(%q): no error", raw)
		}
	}
}

// an IPv6 address in its short form in both jars: a cookie for "::1" is one for
// "0:0:0:0:0:0:0:1", and the other way around
func TestRequestJarIPv6Forms(t *testing.T) {
	j := newRequestJar()
	j.seed([]seedCookie{{Name: "short", Value: "1", Domain: "::1", Path: "/"},
		{Name: "long", Value: "2", Domain: "0:0:0:0:0:0:0:1", Path: "/"},
		{Name: "zone", Value: "3", Domain: "FE80::1%eth0", Path: "/"}})
	u, _ := url.Parse("http://[0:0::1]:8080/")
	if got := j.Cookies(u); len(got) != 2 {
		t.Errorf("Cookies(%s) = %v, want short and long", u, got)
	}
	z, _ := url.Parse("http://[fe80:0::1%25eth0]/")
	if got := j.Cookies(z); len(got) != 1 || got[0].Name != "zone" {
		t.Errorf("Cookies(%s) = %v, want zone", z, got)
	}
	if got := canonicalName("::FFFF:1.2.3.4"); got != "::ffff:1.2.3.4" {
		t.Errorf("canonicalName = %q", got)
	}
}

// a Domain attribute that is not ASCII, in its IDNA form (as Chrome 158 and okhttp take
// it: a domain cookie), and one with an address in brackets (Chrome takes "[::1]" from
// [::1], as a host-only cookie; okhttp any form of the address)
func TestRequestJarDomainAttributes(t *testing.T) {
	set := func(raw string, lines ...string) (*requestJar, *url.URL) {
		u, _ := url.Parse(raw)
		j := newRequestJar()
		j.SetCookies(u, (&http.Response{Header: http.Header{"Set-Cookie": lines}}).Cookies())
		return j, u
	}
	names := func(j *requestJar, raw string) []string {
		u, _ := url.Parse(raw)
		var out []string
		for _, c := range j.Cookies(u) {
			out = append(out, c.Name)
		}
		sort.Strings(out)
		return out
	}
	j, _ := set("http://xn--bcher-kva.example/", "c1=1; Domain=B\u00dcCHER.example", "c2=1; Domain=b\u00fccher.example",
		"c3=1; Domain=xn--bcher-kva.example", "c4=1; Domain=b\u00fccher\u3002example", "bad=1; Domain=a\u200db.example")
	if got := names(j, "http://sub.xn--bcher-kva.example/"); !reflect.DeepEqual(got, []string{"c1", "c2", "c3", "c4"}) {
		t.Errorf("non-ASCII Domain: the subdomain got %v", got)
	}
	j, _ = set("http://a.test/", "c=1; Domain=\uff41.test")
	if got := names(j, "http://sub.a.test/"); !reflect.DeepEqual(got, []string{"c"}) {
		t.Errorf("Domain=\uff41.test: the subdomain got %v", got)
	}
	j, _ = set("http://[::1]:8080/", "c5=1; Domain=[::1]", "c6=1; Domain=::1", "c7=1; Domain=[0:0:0:0:0:0:0:1]",
		"bad=1; Domain=[foo]", "bad2=1; Domain=[::2]")
	if got := names(j, "http://[::1]/"); !reflect.DeepEqual(got, []string{"c5", "c6", "c7"}) {
		t.Errorf("Domain=[::1]: [::1] got %v", got)
	}
	for _, e := range j.entries {
		if !e.hostOnly || e.domain != "::1" {
			t.Errorf("Domain=[::1]: %+v, want a host-only cookie of ::1", e)
		}
	}
	j, _ = set("http://[fe80::1%25eth0]/", "z=1; Domain=[FE80::1%25eth0]")
	if got := names(j, "http://[fe80::1%25eth0]/"); !reflect.DeepEqual(got, []string{"z"}) {
		t.Errorf("Domain=[fe80::1%%25eth0]: got %v", got)
	}
	// the zone is an interface name: its case stays
	j, _ = set("http://[fe80::1%25Eth0]/", "z=1")
	if got := names(j, "http://[fe80::1%25eth0]/"); len(got) != 0 {
		t.Errorf("a cookie of fe80::1%%Eth0 went to fe80::1%%eth0: %v", got)
	}
	if got := names(j, "http://[FE80::1%25Eth0]/"); !reflect.DeepEqual(got, []string{"z"}) {
		t.Errorf("a cookie of fe80::1%%Eth0: got %v", got)
	}
	// a Domain with a dot at the end is ignored, as okhttp ignores it: host-only; with
	// a dot that IDNA maps to one, okhttp drops the cookie
	j, _ = set("http://a.example/", "d1=1; Domain=a.example.", "d2=1; Domain=a.example\u3002", "d3=1; Domain=a.example\uff0e",
		"d4=1; Domain=.a.example", "d5=1; Domain=a.example\uff61", "d6=1; Domain= a.example. ", "d7=1; Domain=.a.example\u3002")
	if got := names(j, "http://sub.a.example/"); !reflect.DeepEqual(got, []string{"d4"}) {
		t.Errorf("Domain with a dot at the end: the subdomain got %v", got)
	}
	if got := names(j, "http://a.example/"); !reflect.DeepEqual(got, []string{"d1", "d4", "d6"}) {
		t.Errorf("Domain with a dot at the end: the host got %v", got)
	}
}

// the okhttp style (httpUrl): an IPv4-mapped address is its IPv4 address in the domain
// of a cookie, as okhttp's Cookie holds it; a cookie from the Python jar in the other
// form goes to the host, and one that the server sets in its place replaces it there
func TestRequestJarHttpUrlDomains(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:8080/")
	names := func(j *requestJar) []string {
		var out []string
		for _, c := range j.Cookies(u) {
			out = append(out, c.Name)
		}
		sort.Strings(out)
		return out
	}
	for _, httpUrl := range []bool{true, false} {
		j := newRequestJar()
		j.httpUrl = httpUrl
		j.seed([]seedCookie{{Name: "a", Value: "1", Domain: "[::ffff:7f00:1]", Path: "/"},
			{Name: "b", Value: "1", Domain: "::ffff:127.0.0.1", Path: "/", HostOnly: true},
			{Name: "z", Value: "1", Domain: "::ffff:127.0.0.1%eth0", Path: "/", HostOnly: true}})
		j.SetCookies(u, (&http.Response{Header: http.Header{"Set-Cookie": {"c=1; Domain=::ffff:127.0.0.1",
			"d=1; Domain=[::ffff:7f00:1]", "a=2"}}}).Cookies())
		want, delta := []string{"a"}, []map[string]any{{"domain": "127.0.0.1", "name": "a", "path": "/", "value": "2"}}
		if httpUrl {
			want = []string{"a", "b", "c", "d"}
			delta = []map[string]any{{"domain": "127.0.0.1", "name": "a", "path": "/", "value": "2"},
				{"domain": "127.0.0.1", "name": "c", "path": "/", "value": "1"},
				{"domain": "127.0.0.1", "name": "d", "path": "/", "value": "1"},
				{"domain": "::ffff:127.0.0.1", "name": "a", "path": "/", "deleted": true}}
		}
		if got := names(j); !reflect.DeepEqual(got, want) {
			t.Errorf("httpUrl %v: Cookies = %v, want %v", httpUrl, got, want)
		}
		var got []map[string]any
		for _, item := range j.delta() {
			short := map[string]any{}
			for _, k := range []string{"domain", "name", "path", "value", "deleted"} {
				if v, ok := item[k]; ok {
					short[k] = v
				}
			}
			got = append(got, short)
		}
		if !reflect.DeepEqual(got, delta) {
			t.Errorf("httpUrl %v: delta = %v, want %v", httpUrl, got, delta)
		}
	}
}

// the Python cookies that seed reads as one key are all replaced or deleted with it: two
// of them in the okhttp style (in either order), and one that override took out; not a
// cookie without a domain or one of another path. A path that does not start with "/"
// matches no request path, as the Python jar reads it
func TestRequestJarAliases(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:8080/")
	deleted := func(domain, path string) map[string]any {
		return map[string]any{"domain": domain, "name": "a", "path": path, "deleted": true}
	}
	set := func(value string) map[string]any {
		return map[string]any{"domain": "127.0.0.1", "name": "a", "path": "/", "value": value}
	}
	mapped := seedCookie{Name: "a", Value: "B", Domain: "::ffff:127.0.0.1", Path: "/", HostOnly: true}
	v4 := seedCookie{Name: "a", Value: "A", Domain: "127.0.0.1", Path: "/", HostOnly: true}
	odd := seedCookie{Name: "a", Value: "X", Domain: "127.0.0.1", Path: "x", HostOnly: true}
	domainless := seedCookie{Name: "a", Value: "D", Path: "/"}
	other := map[string]any{"domain": "127.0.0.1", "name": "a", "path": "/p", "value": "2"}
	for i, c := range []struct {
		seed     []seedCookie
		override bool
		sent     string
		response string
		want     []map[string]any
	}{
		{[]seedCookie{mapped, v4}, false, "A", "a=; Max-Age=0", []map[string]any{deleted("127.0.0.1", "/"), deleted("::ffff:127.0.0.1", "/")}},
		{[]seedCookie{v4, mapped}, false, "B", "a=; Max-Age=0", []map[string]any{deleted("127.0.0.1", "/"), deleted("::ffff:127.0.0.1", "/")}},
		{[]seedCookie{v4, mapped}, false, "B", "a=2", []map[string]any{set("2"), deleted("::ffff:127.0.0.1", "/")}},
		{[]seedCookie{mapped}, true, "O", "a=2", []map[string]any{set("2"), deleted("::ffff:127.0.0.1", "/")}},
		{[]seedCookie{mapped}, true, "O", "a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
			[]map[string]any{deleted("127.0.0.1", "/"), deleted("::ffff:127.0.0.1", "/")}},
		{[]seedCookie{odd}, false, "", "a=2", []map[string]any{set("2")}},
		{[]seedCookie{domainless}, false, "D", "a=2", []map[string]any{set("2")}},
		{[]seedCookie{mapped}, false, "B", "a=2; Path=/p", []map[string]any{other}},
	} {
		j := newRequestJar()
		j.httpUrl = true
		j.seed(c.seed)
		if c.override {
			j.override(u, map[string]string{"a": "O"})
		}
		if got := j.Cookies(u); (c.sent == "" && len(got) != 0) || (c.sent != "" && (len(got) != 1 || got[0].Value != c.sent)) {
			t.Errorf("%d: Cookies = %v, want a=%s", i, got, c.sent)
		}
		j.SetCookies(u, (&http.Response{Header: http.Header{"Set-Cookie": {c.response}}}).Cookies())
		var got []map[string]any
		for _, item := range j.delta() {
			short := map[string]any{}
			for _, k := range []string{"domain", "name", "path", "value", "deleted"} {
				if v, ok := item[k]; ok {
					short[k] = v
				}
			}
			got = append(got, short)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%d: delta = %v, want %v", i, got, c.want)
		}
	}
}

// cookie names in the asciiName form: a cookie set for the Unicode name is one for the
// encoded name, and the other way around
func TestRequestJarIdnHosts(t *testing.T) {
	j := newRequestJar()
	j.seed([]seedCookie{{Name: "seeded", Value: "1", Domain: "b\u00fccher.example", Path: "/"}})
	u, _ := url.Parse("https://xn--bcher-kva.example/")
	if got := j.Cookies(u); len(got) != 1 || got[0].Name != "seeded" {
		t.Errorf("Cookies(%s) = %v, want the seeded cookie", u, got)
	}
	v, _ := url.Parse("https://B\u00dcCHER.example/")
	if got := j.Cookies(v); len(got) != 1 {
		t.Errorf("Cookies(%s) = %v, want the seeded cookie", v, got)
	}
}
