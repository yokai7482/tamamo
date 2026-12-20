package native

import (
	"bufio"
	"context"
	crandtls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
)

// handshakeWith: the error of a crypto/tls handshake with a peer that answers the
// ClientHello with these bytes.
func handshakeWith(t *testing.T, answer []byte) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write(answer)
		time.Sleep(200 * time.Millisecond)
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = crandtls.Client(raw, &crandtls.Config{InsecureSkipVerify: true}).HandshakeContext(ctx)
	if err == nil {
		t.Fatal("handshake passed")
	}
	return err
}

// A proxy's TLS refusal is final when a retry would repeat it: an alert about the
// certificates or versions, or a proxy that does not speak TLS. Other alerts may
// pass on a retry.
func TestProxyTLSRefusalsThatAreFinal(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer []byte
		final  bool
	}{
		{"certificate_required", []byte{21, 3, 3, 0, 2, 2, 116}, true},
		{"handshake_failure", []byte{21, 3, 3, 0, 2, 2, 40}, true},
		{"unknown_ca", []byte{21, 3, 3, 0, 2, 2, 48}, true},
		{"protocol_version", []byte{21, 3, 3, 0, 2, 2, 70}, true},
		{"decrypt_error", []byte{21, 3, 3, 0, 2, 2, 51}, true},
		{"unrecognized_name", []byte{21, 3, 3, 0, 2, 2, 112}, true},
		{"no_application_protocol", []byte{21, 3, 3, 0, 2, 2, 120}, true},
		{"not TLS", []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), true},
		{"internal_error", []byte{21, 3, 3, 0, 2, 2, 80}, false},
		{"decode_error", []byte{21, 3, 3, 0, 2, 2, 50}, false},
	} {
		err := handshakeWith(t, c.answer)
		failure, ok := proxyTLSFailure(err)
		if !ok {
			t.Errorf("%s: %v is no TLS failure", c.name, err)
			continue
		}
		if final := finalProxyError(failure); final != c.final {
			t.Errorf("%s: %v final %v, want %v", c.name, err, final, c.final)
		}
	}
	// a TLS version that this client does not speak: the proxy picks it again
	if failure, _ := proxyTLSFailure(errTest("tls: server selected unsupported protocol version 300")); !finalProxyError(failure) {
		t.Errorf("%v is not final", failure)
	}
	// a malformed answer to CONNECT that names a certificate stays retryable
	if failure, _ := proxyTLSFailure(&net.OpError{Op: "read", Err: errTest("malformed HTTP response \"certificate\"")}); finalProxyError(failure) {
		t.Errorf("%v is final", failure)
	}
}

// forwardProxyTransport.send (http:// requests through an https:// proxy): the
// failures of the connection to the proxy are its dial's; a TLS failure after it
// is a broken connection of the stage it came in when another attempt may not
// meet it (a damaged record, a loaded proxy), else final: the proxy's late alert
// for proxy_cert, its renegotiation.
func TestForwardProxyFailures(t *testing.T) {
	sp, err := newSessionProxy("https://127.0.0.1:1", proxyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name        string
		err         error
		kind, stage string
		final       bool
	}{
		{"dns", &net.OpError{Op: "proxyconnect", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "proxy.invalid"}},
			"proxy", "connect", false},
		{"refused", &net.OpError{Op: "proxyconnect", Net: "tcp", Err: errTest("dial tcp 127.0.0.1:1: connection refused")},
			"proxy", "connect", false},
		{"handshake alert", &net.OpError{Op: "proxyconnect", Net: "tcp", Err: &net.OpError{Op: "remote error", Err: alertTest(40)}},
			"proxy", "connect", true},
		{"late alert", &net.OpError{Op: "remote error", Err: alertTest(116)}, "proxy", "read", true},
		{"renegotiation", &net.OpError{Op: "local error", Err: alertTest(10)}, "proxy", "read", true},
		{"second renegotiation", &net.OpError{Op: "local error", Err: alertTest(100)}, "proxy", "read", true},
		{"certificate", x509.UnknownAuthorityError{}, "proxy", "read", true},
		{"renegotiation gone wrong", legTest, "proxy", "read", true},
		{"damaged record", &net.OpError{Op: "local error", Err: alertTest(20)}, "connection_closed", "read", false},
		{"loaded proxy", &net.OpError{Op: "remote error", Err: alertTest(80)}, "connection_closed", "read", false},
		{"malformed answer", errTest(`malformed HTTP status code "certificate"`), "request", "read", false},
		{"malformed header", errTest(`malformed MIME header line: tls: x509: certificate`), "request", "read", false},
		// as the connection gives it (forwardLegConn): as it is
		{"told by the connection", &proxyStreamError{err: proxyLegFailure(legTest)}, "proxy", "read", true},
	} {
		f := &forwardProxyTransport{proxy: sp, forward: failingTransport{c.err}}
		_, err := f.send(&http.Request{Method: http.MethodPost})
		if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != c.stage {
			t.Errorf("%s: %v: %s at %s, want %s at %s", c.name, err, kind, stage, c.kind, c.stage)
		}
		if strings.Count(err.Error(), "proxy: ") > 1 {
			t.Errorf("%s: %v", c.name, err)
		}
		if final := finalProxyError(err); final != c.final {
			t.Errorf("%s: %v final %v, want %v", c.name, err, final, c.final)
		}
	}
}

// The tunnel through an https:// proxy runs over the TLS connection to the proxy: a
// failure of that connection is the proxy's, final unless the connection broke, as
// for a request that the proxy forwards. It was the server's TLS failure (a
// renegotiation of the proxy that tamamo declines: TLSError); one that the server's
// TLS gives, or a reset, stays as it is.
func TestATunnelFailureIsTheProxys(t *testing.T) {
	for _, c := range []struct {
		name        string
		err         error
		https       bool
		kind, stage string
		final       bool
	}{
		{"second renegotiation", &net.OpError{Op: "local error", Err: alertTest(100)}, true, "proxy", "read", true},
		{"refusal", &net.OpError{Op: "remote error", Err: alertTest(40)}, true, "proxy", "read", true},
		{"certificate", &crandtls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
			true, "proxy", "read", true},
		{"renegotiation gone wrong", legTest, true, "proxy", "read", true},
		{"damaged record", &net.OpError{Op: "local error", Err: alertTest(20)}, true, "connection_closed", "read", false},
		{"garbage", crandtls.RecordHeaderError{Msg: "bad record"}, true, "connection_closed", "read", false},
		{"loaded proxy", &net.OpError{Op: "remote error", Err: alertTest(80)}, true, "connection_closed", "read", false},
		{"reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, true, "connection_closed", "read", false},
		{"http proxy", &net.OpError{Op: "local error", Err: alertTest(100)}, false, "tls", "read", false},
	} {
		conn := &tunneledConn{Conn: brokenConn{err: c.err}, r: bufio.NewReader(brokenConn{err: c.err}), https: c.https}
		for op, call := range map[string]func([]byte) (int, error){"read": conn.Read, "write": conn.Write} {
			_, err := call(make([]byte, 1))
			var ps *proxyStreamError
			if errors.As(err, &ps) != (c.https && c.name != "reset") { // the proxy's TLS failures only
				t.Errorf("%s %s: %v", c.name, op, err)
			}
			err = &url.Error{Op: "Get", URL: "https://example.com/", Err: err}
			if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != c.stage {
				t.Errorf("%s %s: %v: %s at %s, want %s at %s", c.name, op, err, kind, stage, c.kind, c.stage)
			}
			if final := finalProxyError(err); final != c.final {
				t.Errorf("%s %s: %v final %v, want %v", c.name, op, err, final, c.final)
			}
		}
	}
}

// The answer to CONNECT, after the handshake with the proxy: final unless the
// connection broke.
func TestProxyLegFailure(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		final bool
	}{
		{"late alert", &net.OpError{Op: "remote error", Err: alertTest(116)}, true},
		{"second renegotiation", &net.OpError{Op: "local error", Err: alertTest(100)}, true},
		{"undecodable", &net.OpError{Op: "remote error", Err: alertTest(50)}, true},
		{"certificate", &crandtls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, true},
		{"renegotiation gone wrong", legTest, true},
		{"damaged record", &net.OpError{Op: "local error", Err: alertTest(20)}, false},
		{"garbage", crandtls.RecordHeaderError{Msg: "bad record"}, false},
		{"loaded proxy", &net.OpError{Op: "remote error", Err: alertTest(80)}, false},
		{"malformed answer", errTest(`malformed HTTP status code "tls: certificate"`), false},
	} {
		if final := finalProxyError(proxyLegFailure(c.err)); final != c.final {
			t.Errorf("%s: final %v, want %v", c.name, final, c.final)
		}
	}
}

// A failure of the TLS connection to an https:// proxy after its handshake that
// crypto/tls and utls give without a type (a renegotiation that the proxy gets
// wrong): the proxy's TLS failure, final. It was a RequestError when forwarded, a
// retryable ProxyError while the tunnel opened. The end of the connection, a
// failure of the network, a cancellation and typed TLS failures stay as they are.
// On the connection that forwards http:// requests, every TLS failure is the
// proxy's, also while the body of a response is read (it was a TLSError, as if the
// server's), the others stay as they are for fhttp.
func TestALegFailureWithoutAType(t *testing.T) {
	identity := errors.New("tls: server's identity changed during renegotiation")
	for _, c := range []struct {
		name           string
		err            error
		wrapped, proxy bool
	}{
		{"identity", identity, true, true},
		{"extension", errors.New("tls: incorrect renegotiation extension contents"), true, true},
		{"end", io.EOF, false, false},
		{"cut", io.ErrUnexpectedEOF, false, false},
		{"closed", fmt.Errorf("read: %w", net.ErrClosed), false, false},
		{"reset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, false, false},
		{"deadline", &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}, false, false},
		{"cancelled", context.Canceled, false, false},
		{"context deadline", fmt.Errorf("read: %w", context.DeadlineExceeded), false, false},
		{"alert", &net.OpError{Op: "remote error", Err: alertTest(40)}, false, true},
		{"garbage", crandtls.RecordHeaderError{Msg: "bad record"}, false, true},
	} {
		conn := &legTLSConn{Conn: brokenConn{err: c.err}}
		forward := &forwardLegConn{legTLSConn: conn}
		for op, call := range map[string]func([]byte) (int, error){"read": conn.Read, "write": conn.Write} {
			_, err := call(make([]byte, 1))
			var leg *errLegTLS
			if errors.As(err, &leg) != c.wrapped || !errors.Is(err, c.err) && c.name != "garbage" {
				t.Errorf("%s %s: %#v", c.name, op, err)
			}
		}
		for op, call := range map[string]func([]byte) (int, error){"read": forward.Read, "write": forward.Write} {
			_, err := call(make([]byte, 1))
			var ps *proxyStreamError
			if errors.As(err, &ps) != c.proxy || !c.proxy && err != c.err {
				t.Errorf("forward %s %s: %#v", c.name, op, err)
			}
			if c.proxy && finalProxyError(err) != (c.name != "garbage") {
				t.Errorf("forward %s %s: %v final %v", c.name, op, err, finalProxyError(err))
			}
		}
	}
}

// legTest: a renegotiation that the proxy got wrong, as legTLSConn gives it
var legTest = &errLegTLS{errTest("tls: server's identity changed during renegotiation")}

type brokenConn struct {
	net.Conn
	err error
}

func (f brokenConn) Read([]byte) (int, error)  { return 0, f.err }
func (f brokenConn) Write([]byte) (int, error) { return 0, f.err }

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// alertTest: a TLS alert as crypto/tls and utls keep it, an unexported uint8.
type alertTest uint8

func (a alertTest) Error() string { return "tls: alert" }

type errTest string

func (e errTest) Error() string { return string(e) }
