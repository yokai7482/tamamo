package main

import (
	"context"
	crandtls "crypto/tls"
	"net"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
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
		{"damaged record", &net.OpError{Op: "local error", Err: alertTest(20)}, "connection_closed", "read", false},
		{"loaded proxy", &net.OpError{Op: "remote error", Err: alertTest(80)}, "connection_closed", "read", false},
		{"malformed answer", errTest(`malformed HTTP status code "certificate"`), "request", "read", false},
		{"malformed header", errTest(`malformed MIME header line: tls: x509: certificate`), "request", "read", false},
	} {
		f := &forwardProxyTransport{proxy: sp, forward: failingTransport{c.err}}
		_, err := f.send(&http.Request{Method: http.MethodPost})
		if kind, stage := classifyError(err, readingControl(t)); kind != c.kind || stage != c.stage {
			t.Errorf("%s: %v: %s at %s, want %s at %s", c.name, err, kind, stage, c.kind, c.stage)
		}
		if final := finalProxyError(err); final != c.final {
			t.Errorf("%s: %v final %v, want %v", c.name, err, final, c.final)
		}
	}
}

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// alertTest: a TLS alert as crypto/tls and utls keep it, an unexported uint8.
type alertTest uint8

func (a alertTest) Error() string { return "tls: alert" }

type errTest string

func (e errTest) Error() string { return string(e) }
