package main

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/fhttp/httptrace"
	tls "github.com/bogdanfinn/utls"
	xhttp2 "golang.org/x/net/http2"
)

// freshConnServer: an HTTP/2 server that ends its first `bad` connections right
// after the TLS handshake, as `end` says (a GOAWAY, a reset), and serves the rest;
// conns counts the connections.
func freshConnServer(t *testing.T, end string, bad int32) (addr string, conns *atomic.Int32) {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conns = new(atomic.Int32)
	srv := &xhttp2.Server{}
	ok := stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) { _, _ = io.WriteString(w, "ok") })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			i := conns.Add(1)
			go func() {
				tc := c.(*stdtls.Conn)
				if err := tc.Handshake(); err != nil || i > bad {
					if err == nil {
						srv.ServeConn(tc, &xhttp2.ServeConnOpts{Handler: ok})
					}
					_ = c.Close()
					return
				}
				switch end {
				case "goaway":
					fr := xhttp2.NewFramer(tc, tc)
					_ = fr.WriteSettings()
					_ = fr.WriteGoAway(0, xhttp2.ErrCodeNo, []byte("draining"))
					_ = tc.CloseWrite()
					_ = tc.SetReadDeadline(time.Now().Add(time.Second))
					_, _ = io.Copy(io.Discard, tc)
					_ = tc.Close()
				case "reset":
					_ = tc.NetConn().(*net.TCPConn).SetLinger(0)
					_ = tc.NetConn().Close()
				}
			}()
		}
	}()
	return ln.Addr().String(), conns
}

// freshConnPost: a POST over a new connection; the pause after GotConn lets the
// read loop see the server's end before the request goes out.
func freshConnPost(t *testing.T, addr string) (time.Duration, error) {
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
			raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			conn := tls.Client(raw, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { time.Sleep(100 * time.Millisecond) },
	})
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	return time.Since(start), err
}

// A server that drains (GOAWAY) a new connection gets the request on the next one.
func TestFreshConnGoAwayIsTriedOnceMore(t *testing.T) {
	addr, conns := freshConnServer(t, "goaway", 1)
	if took, err := freshConnPost(t, addr); err != nil {
		t.Fatalf("after %v: %v", took, err)
	}
	if n := conns.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// A server that drains every new connection: its GOAWAY after the second, at once
// (no backoff of 1, 2, 4... s), as not sent.
func TestFreshConnGoAwayTwiceFails(t *testing.T) {
	addr, conns := freshConnServer(t, "goaway", 1000)
	took, err := freshConnPost(t, addr)
	var notSent *http2.NotSentError
	var goAway http2.GoAwayError
	if !errors.As(err, &notSent) || !errors.As(err, &goAway) || goAway.DebugData != "draining" {
		t.Fatalf("%T: %v", err, err)
	}
	if n := conns.Load(); n != 2 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 2 at once", n, took)
	}
}

// A reset of a new connection (as by a TLS 1.3 server that refuses the client
// certificate): its error at once, as not sent.
func TestFreshConnResetFails(t *testing.T) {
	addr, conns := freshConnServer(t, "reset", 1000)
	took, err := freshConnPost(t, addr)
	var notSent *http2.NotSentError
	if !errors.As(err, &notSent) {
		t.Fatalf("%T: %v", err, err)
	}
	if kind, stage := classifyError(err, nil); kind != "connect" || stage != "connect" {
		t.Errorf("%v: %s at %s, want connect", err, kind, stage)
	}
	if n := conns.Load(); n != 1 || took > 900*time.Millisecond {
		t.Errorf("%d connections in %v, want 1 at once", n, took)
	}
}
