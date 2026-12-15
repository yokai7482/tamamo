package main

import (
	"fmt"
	"strings"
	"testing"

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
