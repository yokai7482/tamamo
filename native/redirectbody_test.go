package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/klauspost/compress/zstd"
)

// the stall and capture limits of a redirect body close the transport body under
// the decompressor, also through tamamo's wrappers around it: closing a zstd decoder
// during its Read sends on a closed (panic) or nil (blocks for good) channel
func TestLimitTransportGoesUnderTheWrappers(t *testing.T) {
	for _, enc := range []string{"gzip", "br", "zstd", "deflate"} {
		t.Run(enc, func(t *testing.T) {
			decoder := http.DecompressBodyByType(io.NopCloser(strings.NewReader("")), enc)
			body := io.ReadCloser(&endOnClose{ReadCloser: decoder, end: func() {}})
			ctl := newReqControl("limit-transport", requestOptions{}, false)
			body = ctl.closeAtFinish(body)
			defer ctl.finish()
			transport, limited := limitTransport(body)
			if limited != body {
				t.Fatalf("the body read is %T, want the response's", limited)
			}
			var under io.ReadCloser
			http.ReplaceCompressedBody(decoder, func(b io.ReadCloser) io.ReadCloser { under = b; return b })
			if under != io.ReadCloser(transport) {
				t.Fatalf("the decompressor reads %T, want the limit's onceCloser", under)
			}
		})
	}
	if got := underWrappers(&endOnClose{ReadCloser: http.NoBody, end: func() {}}); got != http.NoBody {
		t.Fatalf("underWrappers: %T, want http.NoBody", got)
	}
}

func zstdPrefix(t *testing.T) []byte {
	t.Helper()
	data := make([]byte, 60000)
	_, _ = rand.New(rand.NewSource(1)).Read(data) // incompressible: frames of the full size
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(data)
	_ = w.Close()
	if buf.Len() < 4000 {
		t.Fatalf("zstd output of %d bytes", buf.Len())
	}
	return buf.Bytes()[:buf.Len()/3]
}

// a redirect over HTTP/1.1 or HTTP/2 whose zstd body stalls: the request follows it
// once the stall limit stops reading it, before the capture limit would, on the
// racer's path too, and never hangs (fhttp decodes HTTP/1.1 too, as every profile
// sends Accept-Encoding with gzip)
func TestStalledZstdRedirectBody(t *testing.T) {
	part := zstdPrefix(t)
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.URL.Path == "/stall" {
				w.Header().Set("Location", "/final")
				w.Header().Set("Content-Encoding", "zstd")
				w.WriteHeader(stdhttp.StatusFound)
				_, _ = w.Write(part)
				w.(stdhttp.Flusher).Flush()
				select { // longer than the request's timeouts: only the limits end it in time
				case <-time.After(30 * time.Second):
				case <-r.Context().Done():
				}
				return
			}
			_, _ = w.Write([]byte("final"))
		}))
		if proto == "HTTP/2.0" {
			srv.EnableHTTP2 = true
			srv.TLS = &tls.Config{NextProtos: []string{"h2"}}
		} else {
			srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		for _, racing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/racing=%v", proto, racing), func(t *testing.T) {
				for i := 0; i < 4; i++ {
					session := fmt.Sprintf("stalled-zstd-redirect-%s-%v-%d", proto, racing, i)
					t.Cleanup(func() { removePatchedSession(session) })
					payload, _ := json.Marshal(map[string]any{
						"requestMethod": "GET", "requestUrl": srv.URL + "/stall", "followRedirects": true,
						"tlsClientIdentifier": "chrome_160", "sessionId": session, "withProtocolRacing": racing,
						"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 15000,
						"readTimeoutMilliseconds": 10000, "insecureSkipVerify": true, "isByteResponse": true})
					done := make(chan map[string]any, 1)
					start := time.Now()
					go func() { done <- safeCall(func() map[string]any { return runCall(payload) }) }()
					select {
					case out := <-done:
						if out["status"] != 200 || out["usedProtocol"] != proto {
							t.Fatalf("got %v %v: %.200v", out["status"], out["usedProtocol"], out["body"])
						}
						// the stall limit (500 ms) ends it: it takes 0.5 s, 0.8 s racing, also with -race
						if took := time.Since(start); took >= historyCaptureLimit {
							t.Fatalf("took %v: the capture limit ended the body, not the stall limit", took)
						}
					case <-time.After(10 * time.Second):
						t.Fatal("the request hangs")
					}
				}
			})
		}
	}
}

// quietStderr sends safeDo's reports to the null device for the rest of the test.
func quietStderr(t *testing.T) {
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = devnull
	t.Cleanup(func() { os.Stderr = stderr; _ = devnull.Close() })
}

// releases run newest first; a panic in one is reported and the rest run
func TestReleasePanicRunsTheRest(t *testing.T) {
	quietStderr(t)
	ctl := newReqControl("release-panic", requestOptions{}, false)
	var ran []int
	ctl.addRelease(func() { ran = append(ran, 1) })
	ctl.addRelease(func() { panic("release") })
	ctl.addRelease(func() { ran = append(ran, 3) })
	ctl.finish()
	ctl.addRelease(func() { panic("after the finish") })
	ctl.addRelease(func() { ran = append(ran, 5) })
	if fmt.Sprint(ran) != "[3 1 5]" {
		t.Fatalf("releases ran %v, want [3 1 5]", ran)
	}
}

type closePanics struct{ http.RoundTripper }

func (p closePanics) CloseIdleConnections() {
	p.RoundTripper.(interface{ CloseIdleConnections() }).CloseIdleConnections()
}
func (p closePanics) Close() { panic("a bug in the session close") }

// a panic in the close of a session's transports leaves the rest of its close to run
func TestSessionClosePanicRunsTheRest(t *testing.T) {
	quietStderr(t)
	srv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	session := "session-close-panic"
	payload, _ := json.Marshal(map[string]any{
		"requestMethod": "GET", "requestUrl": srv.URL, "tlsClientIdentifier": "chrome_160",
		"sessionId": session, "headers": map[string]string{}, "headerOrder": []string{},
		"timeoutMilliseconds": 5000, "insecureSkipVerify": true, "isByteResponse": true})
	if out := safeCall(func() map[string]any { return runCall(payload) }); out["status"] != 200 {
		t.Fatalf("got %v: %.200v", out["status"], out["body"])
	}
	patchedSessions.Lock()
	client := patchedSessions.m[session]
	patchedSessions.Unlock()
	hop := clientTransport(client).(*hopTransport)
	inner := hop.inner
	defer func() { inner.(interface{ Close() }).Close() }()
	hop.inner = closePanics{inner}
	helloSinks.Store(client, &helloSink{}) // as a session that captures its hellos
	removePatchedSession(session)
	if _, left := helloSinks.Load(client); left {
		t.Fatal("the session's hello sink is left after a panic in its close")
	}
}
