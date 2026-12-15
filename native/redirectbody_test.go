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

// a redirect over HTTP/2 whose zstd body stalls: the request follows it after the
// stall limit, on the racer's path too, and never hangs
func TestStalledZstdRedirectBodyOverHTTP2(t *testing.T) {
	part := zstdPrefix(t)
	srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.URL.Path == "/stall" {
			w.Header().Set("Location", "/final")
			w.Header().Set("Content-Encoding", "zstd")
			w.WriteHeader(stdhttp.StatusFound)
			_, _ = w.Write(part)
			w.(stdhttp.Flusher).Flush()
			select {
			case <-time.After(8 * time.Second):
			case <-r.Context().Done():
			}
			return
		}
		_, _ = w.Write([]byte("final"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2"}}
	srv.StartTLS()
	defer srv.Close()
	for _, racing := range []bool{false, true} {
		for i := 0; i < 4; i++ {
			session := fmt.Sprintf("stalled-zstd-redirect-%v-%d", racing, i)
			payload, _ := json.Marshal(map[string]any{
				"requestMethod": "GET", "requestUrl": srv.URL + "/stall", "followRedirects": true,
				"tlsClientIdentifier": "chrome_160", "sessionId": session, "withProtocolRacing": racing,
				"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 15000,
				"readTimeoutMilliseconds": 10000, "insecureSkipVerify": true, "isByteResponse": true})
			done := make(chan map[string]any, 1)
			go func() { done <- safeCall(func() map[string]any { return runCall(payload) }) }()
			select {
			case out := <-done:
				if out["status"] != 200 || out["usedProtocol"] != "HTTP/2.0" {
					t.Fatalf("racing %v: got %v %v: %.200v", racing, out["status"], out["usedProtocol"], out["body"])
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("racing %v: the request hangs", racing)
			}
			removePatchedSession(session)
		}
	}
}
