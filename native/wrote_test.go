package native

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/httptrace"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
)

// WroteRequest moves a request whose write ended to the read stage - a write
// that failed keeps its own stage, and an answer that came during the write keeps
// the response's stage, with the write counted up to that answer. A 1xx that
// comes during the write puts the rest under the write stage.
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
			_ = tr.Got1xxResponse(100, nil)
			if stage := c.currentStage(); stage != "write" {
				t.Errorf("after 100 Continue: stage %s, want write", stage)
			}
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}, "read", true, ""},
		{"the body failed after 100 Continue", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(100, nil)
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("reset")})
		}, "write", false, ""},
		{"the body failed after 103 Early Hints", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(103, nil)
			step(c)
			tr.WroteRequest(httptrace.WroteRequestInfo{Err: errors.New("reset")})
		}, "write", false, ""},
		{"a 1xx after the write", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			step(c)
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(100, nil)
		}, "headers", true, ""},
		{"answered early after a 1xx", func(c *reqControl, tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(100, nil)
			step(c)
			c.headersDone(false)
		}, "body", true, "headers"},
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
		if c.mu.Lock(); tc.writeUpTo == "headers" && !wrote.Equal(c.hopEnd) {
			t.Errorf("%s: wrote %v, want the headers' %v", tc.name, wrote, c.hopEnd)
		}
		c.mu.Unlock()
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

// A 1xx during the write leaves the write timeout what is left of it: the limit
// covers the head and the body.
func TestA1xxKeepsTheWriteTimeLeft(t *testing.T) {
	c := newReqControl("t", requestOptions{WriteMs: 300}, false)
	defer c.finish()
	tr := c.trace(c.hopBegin())
	tr.GotConn(httptrace.GotConnInfo{})
	time.Sleep(200 * time.Millisecond)
	tr.GotFirstResponseByte()
	_ = tr.Got1xxResponse(100, nil)
	select {
	case <-c.ctx.Done():
		var timeout *stageTimeout
		if !errors.As(context.Cause(c.ctx), &timeout) || timeout.stage != "write" {
			t.Fatalf("%v", context.Cause(c.ctx))
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("the write timeout started over")
	}
}

// The proxy leg of a dial reports nothing to the request's trace, and a dial
// that outlasts the hop's wait (the hop took an idle connection) leaves the
// hop's events alone.
func TestProxyDialLeavesTheTraceAlone(t *testing.T) {
	c := newReqControl("t", requestOptions{}, false)
	defer c.finish()
	tr := c.trace(c.hopBegin())
	ctx := httptrace.WithClientTrace(context.WithValue(c.ctx, controlKey{}, c), tr)
	release := make(chan struct{})
	traced := make(chan bool, 1)
	d := &captureDialer{proxied: true, sink: &helloSink{}, inner: dialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		traced <- httptrace.ContextClientTrace(ctx) != nil
		<-release
		return nil, errors.New("no proxy")
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = d.DialContext(ctx, "tcp", "example.test:443")
	}()
	if <-traced {
		t.Error("the proxy dial got the request's trace")
	}
	tr.GotConn(httptrace.GotConnInfo{}) // the hop took an idle connection
	if stage := c.currentStage(); stage != "write" {
		t.Errorf("stage %s while the proxy dial runs, want write", stage)
	}
	close(release)
	<-done
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// The wait for the response headers is under the read limit, also after their
// first byte, and so are the final headers after a 1xx that came once the
// request was written: a 103 and then nothing is a read timeout.
func TestTheHeadersAreUnderTheReadLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events func(tr *httptrace.ClientTrace)
	}{
		{"the first byte", func(tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			tr.GotFirstResponseByte()
		}},
		{"the first byte during the write", func(tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
		}},
		{"a 1xx after the write", func(tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(103, nil)
		}},
		{"a 1xx after a 100 Continue", func(tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(100, nil)
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			_ = tr.Got1xxResponse(103, nil)
		}},
	} {
		c := newReqControl("t", requestOptions{ReadMs: 100}, false)
		tr := c.trace(c.hopBegin())
		tr.GotConn(httptrace.GotConnInfo{})
		tc.events(tr)
		select {
		case <-c.ctx.Done():
			if kind, stage := classifyError(context.Cause(c.ctx), c); kind != "read_timeout" || stage != "read" {
				t.Errorf("%s: %s at %s, want read_timeout at read", tc.name, kind, stage)
			}
		case <-time.After(time.Second):
			t.Errorf("%s: no read limit", tc.name)
		}
		c.finish()
	}
}

// The first byte of the response does not start the read limit over: it counts
// from the end of the write up to the whole headers.
func TestTheFirstByteKeepsTheReadWait(t *testing.T) {
	c := newReqControl("t", requestOptions{ReadMs: 600}, false)
	defer c.finish()
	tr := c.trace(c.hopBegin())
	tr.GotConn(httptrace.GotConnInfo{})
	tr.WroteRequest(httptrace.WroteRequestInfo{})
	time.Sleep(300 * time.Millisecond)
	if c.ctx.Err() != nil {
		t.Skip("the runner slept past the read limit")
	}
	tr.GotFirstResponseByte()
	select {
	case <-c.ctx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the first byte started the read limit over")
	}
}

// A 1xx after the write starts the wait for the final headers over (a server
// can send 102 Processing to show a long request is alive), also after the
// 100 Continue that let the body go.
func TestA1xxStartsTheReadWaitOver(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(tr *httptrace.ClientTrace)
	}{
		{"after the write", func(tr *httptrace.ClientTrace) {
			tr.WroteRequest(httptrace.WroteRequestInfo{})
			tr.GotFirstResponseByte()
		}},
		{"after a 100 Continue", func(tr *httptrace.ClientTrace) {
			tr.GotFirstResponseByte()
			_ = tr.Got1xxResponse(100, nil)
			tr.WroteRequest(httptrace.WroteRequestInfo{})
		}},
	} {
		c := newReqControl("t", requestOptions{ReadMs: 500}, false)
		tr := c.trace(c.hopBegin())
		tr.GotConn(httptrace.GotConnInfo{})
		tc.before(tr)
		time.Sleep(250 * time.Millisecond)
		_ = tr.Got1xxResponse(102, nil)
		select {
		case <-c.ctx.Done():
			t.Errorf("%s: the read limit was not started over: %v", tc.name, context.Cause(c.ctx))
		case <-time.After(300 * time.Millisecond):
		}
		c.finish()
	}
}

// Once the hop has its headers, the wait for them is over: a redirect's body is
// read under the capture's own limits, not the read limit of the headers.
func TestTheHeadersEndTheReadWait(t *testing.T) {
	c := newReqControl("t", requestOptions{ReadMs: 100}, false)
	defer c.finish()
	tr := c.trace(c.hopBegin())
	tr.GotConn(httptrace.GotConnInfo{})
	tr.WroteRequest(httptrace.WroteRequestInfo{})
	tr.GotFirstResponseByte()
	c.hopReturned()
	select {
	case <-c.ctx.Done():
		t.Fatalf("the hop's headers came, but: %v", context.Cause(c.ctx))
	case <-time.After(300 * time.Millisecond):
	}
}

// An upload answered early (HTTP/1 writes the rest of the body after the
// response) ends its write once the hop has its headers: the write's end starts
// no read wait (a redirect's body is being captured), and the write counts up
// to the response.
func TestAWriteThatEndsAfterTheResponseStartsNoReadWait(t *testing.T) {
	c := newReqControl("t", requestOptions{ReadMs: 100}, true)
	defer c.finish()
	tr := c.trace(c.hopBegin())
	tr.GotConn(httptrace.GotConnInfo{})
	tr.GotFirstResponseByte()
	c.hopReturned()
	tr.WroteRequest(httptrace.WroteRequestInfo{})
	select {
	case <-c.ctx.Done():
		t.Fatalf("the late end of the write started a wait: %v", context.Cause(c.ctx))
	case <-time.After(300 * time.Millisecond):
	}
	c.headersDone(false)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.wrote.Equal(c.firstByte) {
		t.Errorf("the write counts up to %v, want the response at %v", c.wrote, c.firstByte)
	}
}

// A retry of the request on another connection starts its exchange over: a
// 100 Continue to the retry lets its body go under the write limit, though the
// failed attempt had written its request.
func TestARetryStartsTheExchangeOver(t *testing.T) {
	c := newReqControl("t", requestOptions{ReadMs: 300, WriteMs: 5000}, false)
	defer c.finish()
	tr := c.trace(c.hopBegin())
	tr.GotConn(httptrace.GotConnInfo{})
	tr.WroteRequest(httptrace.WroteRequestInfo{})
	tr.GotConn(httptrace.GotConnInfo{}) // the retry
	tr.GotFirstResponseByte()
	_ = tr.Got1xxResponse(100, nil)
	select {
	case <-c.ctx.Done():
		t.Fatalf("the retry's upload is under the read limit: %v", context.Cause(c.ctx))
	case <-time.After(600 * time.Millisecond):
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stage != "write" || !c.wrote.IsZero() {
		t.Errorf("stage %q, wrote %v; want the write stage, not written", c.stage, c.wrote)
	}
}

// Upstream's CONNECT dialer (used when tls-client keeps the proxy URL) sends
// its CONNECT without the request's trace.
func TestUpstreamConnectLeavesTheTraceAlone(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = http.ReadRequest(bufio.NewReader(conn))
				_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()
	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(),
		tls_client.WithProxyUrl("http://"+ln.Addr().String()), tls_client.WithTimeoutSeconds(5))
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	var mu sync.Mutex
	note := func(event string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		WroteHeaderField: func(key string, _ []string) { note("header " + key) },
		WroteHeaders:     func() { note("headers") },
		WroteRequest:     func(httptrace.WroteRequestInfo) { note("request") },
	})
	req, err := http.NewRequestWithContext(ctx, "GET", "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(req); err == nil {
		t.Fatal("the proxy refused the tunnel, but the request went through")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) > 0 {
		t.Errorf("the CONNECT reported to the request's trace: %v", events)
	}
}
