package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	http "github.com/bogdanfinn/fhttp"
)

type panickyRoundTripper struct{}

func (panickyRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	panic("a bug in a round trip")
}

// a request that panics under the session's transport (a bug in vendored code, on
// the caller's goroutine, where safeCall recovers it) ends its use of the session:
// closing the session waited for it for good, and its transports leaked
func TestHopPanicEndsTheUse(t *testing.T) {
	h := &hopTransport{inner: panickyRoundTripper{}}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	out := safeCall(func() map[string]any {
		_, _ = h.RoundTrip(req)
		return nil
	})
	if !strings.Contains(fmt.Sprint(out["body"]), "internal error") {
		t.Fatalf("got %v, want an internal error", out)
	}
	closed := false
	h.use.whenIdle(func() { closed = true })
	if !closed {
		t.Fatal("the session's close waits for the request that panicked")
	}
}

type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return nil
}

type fixedAnswer struct{ resp *http.Response }

func (a fixedAnswer) RoundTrip(req *http.Request) (*http.Response, error) {
	a.resp.Request = req
	return a.resp, nil
}

// a panic in the hop after its round trip returned (the jar, the record of a
// redirect) leaves the response's body to the request's finish, which closes it
func TestHopPanicAfterTheRoundTripLeavesTheBodyToTheFinish(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("x")}
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {"a=b"}}, Body: body}
	h := &hopTransport{inner: fixedAnswer{resp}}
	ctl := newReqControl("panic-after-round-trip", requestOptions{}, false)
	ctl.jar = &requestJar{} // its maps are nil: SetCookies panics, after the round trip
	req, _ := http.NewRequestWithContext(withControl(context.Background(), ctl), http.MethodGet, "https://example.com/", nil)
	out := safeCall(func() map[string]any {
		_, _ = h.RoundTrip(req)
		return nil
	})
	if !strings.Contains(fmt.Sprint(out["body"]), "internal error") {
		t.Fatalf("got %v, want an internal error", out)
	}
	ctl.finish()
	if !body.closed.Load() {
		t.Fatal("the body of the round trip stays open after the request finished")
	}
	closed := false
	h.use.whenIdle(func() { closed = true })
	if !closed {
		t.Fatal("the session's close waits for the request that panicked")
	}
}

type panicBody struct {
	io.ReadCloser
	readPanic, closePanic bool
}

func (p *panicBody) Read(b []byte) (int, error) {
	if p.readPanic {
		panic("a bug in a body read (a decoder)")
	}
	return p.ReadCloser.Read(b)
}

func (p *panicBody) Close() error {
	if p.closePanic {
		_ = p.ReadCloser.Close()
		panic("a bug in a body close")
	}
	return p.ReadCloser.Close()
}

type bodyPanicRoundTripper struct {
	inner                 http.RoundTripper
	readPanic, closePanic bool
}

func (b *bodyPanicRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := b.inner.RoundTrip(req)
	if err == nil {
		resp.Body = &panicBody{ReadCloser: resp.Body, readPanic: b.readPanic, closePanic: b.closePanic}
	}
	return resp, err
}

// a panic while the response's body is read or closed (a decoder of the server's
// bytes, a body's Close), streamed or not, ends the request's use of its session:
// before, the session's close waited for it for good
func TestBodyPanicEndsTheUse(t *testing.T) {
	srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	defer srv.Close()
	for _, c := range []struct {
		name                          string
		stream, readPanic, closePanic bool
	}{
		{"read", false, true, false},
		{"close", false, false, true},
		{"stream read", true, true, false},
		{"stream close", true, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			reported := captureReports(t)
			session := "body-panic-" + strings.ReplaceAll(c.name, " ", "-")
			defer removePatchedSession(session)
			call := func() map[string]any {
				payload, _ := json.Marshal(map[string]any{
					"requestMethod": "GET", "requestUrl": srv.URL + "/",
					"tlsClientIdentifier": "chrome_160", "sessionId": session, "stream": c.stream,
					"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
					"insecureSkipVerify": true, "isByteResponse": true})
				return safeCall(func() map[string]any { return runCall(payload) })
			}
			if out := call(); out["status"] != 200 {
				t.Fatalf("the first request: %v", out)
			} else if id, ok := out["streamId"]; ok {
				closeStream(fmt.Sprint(id))
			}
			patchedSessions.Lock()
			client := patchedSessions.m[session]
			patchedSessions.Unlock()
			hop := clientTransport(client).(*hopTransport)
			hop.inner = &bodyPanicRoundTripper{inner: hop.inner, readPanic: c.readPanic, closePanic: c.closePanic}
			out := call()
			if id, ok := out["streamId"]; ok {
				buf := make([]byte, 16)
				out = safeCall(func() map[string]any { return readStream(fmt.Sprint(id), unsafe.Pointer(&buf[0]), len(buf)) })
				if c.closePanic {
					if out["status"] != 1 {
						t.Fatalf("the read: %v", out)
					}
					out = map[string]any{}
				}
				safeDo("stream close", func() { closeStream(fmt.Sprint(id)) })
			}
			if !c.stream && !strings.Contains(fmt.Sprint(out["body"]), "internal error") {
				t.Fatalf("got %v, want an internal error", out)
			}
			closed := false
			hop.use.whenIdle(func() { closed = true })
			if !closed {
				t.Fatal("the session's close waits for the request that panicked")
			}
			want := "" // the others return the panic as the call's internal error
			if c.stream && c.closePanic {
				want = "tamamo: stream close: internal error: a bug in a body close\n"
			}
			if got := reported.String(); got != want {
				t.Fatalf("reported %q, want %q", got, want)
			}
		})
	}
}

// a panic in the check of a redirect, before the client closes the body of the
// redirect response, ends the request's use of its session at its finish
func TestRedirectCheckPanicEndsTheUse(t *testing.T) {
	srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.URL.Path == "/redirect" {
			stdhttp.Redirect(w, r, "/", stdhttp.StatusFound)
			return
		}
		_, _ = w.Write([]byte("hello"))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	defer srv.Close()
	const session = "redirect-check-panic"
	defer removePatchedSession(session)
	call := func(path string) map[string]any {
		payload, _ := json.Marshal(map[string]any{
			"requestMethod": "GET", "requestUrl": srv.URL + path, "followRedirects": true,
			"tlsClientIdentifier": "chrome_160", "sessionId": session,
			"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
			"insecureSkipVerify": true, "isByteResponse": true})
		return safeCall(func() map[string]any { return runCall(payload) })
	}
	if out := call("/"); out["status"] != 200 {
		t.Fatalf("the first request: %v", out)
	}
	patchedSessions.Lock()
	client := patchedSessions.m[session]
	patchedSessions.Unlock()
	reflect.ValueOf(client).Elem().FieldByName("Client").FieldByName("CheckRedirect").Set(reflect.ValueOf(
		func(*http.Request, []*http.Request) error { panic("a bug in a redirect check") }))
	if out := call("/redirect"); !strings.Contains(fmt.Sprint(out["body"]), "internal error") {
		t.Fatalf("got %v, want an internal error", out)
	}
	hop := clientTransport(client).(*hopTransport)
	closed := false
	hop.use.whenIdle(func() { closed = true })
	if !closed {
		t.Fatal("the session's close waits for the request that panicked")
	}
}
