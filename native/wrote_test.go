package main

import (
	"errors"
	"testing"
	"time"

	"github.com/bogdanfinn/fhttp/httptrace"
)

// WroteRequest moves a request whose write ended to the read stage - a write
// that failed keeps its own stage, and an answer that came during the write keeps
// the response's stage, with the write counted up to that answer. A 100 Continue
// puts the body under the write stage.
func TestWroteRequestStages(t *testing.T) {
	step := func(c *reqControl) { time.Sleep(2 * time.Millisecond) }
	for _, tc := range []struct {
		name      string
		run       func(c *reqControl, tr *httptrace.ClientTrace)
		stage     string
		wrote     bool
		writeUpTo string // "": a write time of its own
	}{
		{"written", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}, "read", true, ""},
		{"failed", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("reset")})
		}, "write", false, ""},
		{"after 100 Continue", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			tr.Got100Continue()
			if stage := c.currentStage(); stage != "write" {
				t.Errorf("after 100 Continue: stage %s, want write", stage)
			}
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}, "read", true, ""},
		{"the body failed after 100 Continue", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			tr.Got100Continue()
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("reset")})
		}, "write", false, ""},
		{"a 1xx after the write", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			step(c)
			tr.GotFirstResponseByte()
			tr.Got100Continue()
		}, "headers", true, ""},
		{"answered early", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			step(c)
			c.headersDone(false)
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}, "body", true, "first byte"},
		{"answered early, the body stopped", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			step(c)
			c.headersDone(false)
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("http2: aborting request body write")})
		}, "body", true, "first byte"},
		// HTTP/2 stops the body and waits for it before it returns the response
		{"answered early, the body stopped first", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("http2: aborting request body write")})
			step(c)
			c.headersDone(false)
		}, "body", true, "first byte"},
		// HTTP/1 can return the response before WroteRequest comes
		{"answered early, written later", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			step(c)
			c.headersDone(false)
		}, "body", true, "first byte"},
		{"a write of the hop before", func(c *reqControl, tr *httptrace.ClientTrace) {
			next := c.trace(c.hopBegin())
			next.GotConn(httptrace.GotConnInfo{})
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			tr.GotFirstResponseByte()
		}, "write", false, ""},
	} {
		c := newReqControl("t", requestOptions{ReadMs: 60000, WriteMs: 60000}, false)
		tr := c.trace(c.hopBegin())
		step(c)
		tr.GotConn(httptrace.GotConnInfo{})
		step(c)
		tc.run(c, tr)
		if stage := c.currentStage(); stage != tc.stage {
			t.Errorf("%s: stage %s, want %s", tc.name, stage, tc.stage)
		}
		c.mu.Lock()
		wrote, firstByte := c.wrote, c.firstByte
		c.mu.Unlock()
		if wrote.IsZero() == tc.wrote {
			t.Errorf("%s: wrote %v", tc.name, wrote)
		}
		if tc.writeUpTo == "first byte" && !wrote.Equal(firstByte) {
			t.Errorf("%s: wrote %v, want the first byte's %v", tc.name, wrote, firstByte)
		}
		if tc.stage == "body" {
			c.bodyDone = time.Now()
			timings := c.timings()
			sum := 0.0
			for _, k := range []string{"redirects", "connect", "write", "wait", "body"} {
				if v, ok := timings[k].(float64); ok {
					sum += v
				} else if k != "redirects" {
					t.Errorf("%s: %s is %v", tc.name, k, timings[k])
				}
			}
			if total := timings["total"].(float64); total-sum > 0.001 || sum-total > 0.001 {
				t.Errorf("%s: phases %v, total %v", tc.name, sum, total)
			}
		}
		c.finish()
	}
}
