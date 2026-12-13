package main

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"errors"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	tls "github.com/bogdanfinn/utls"
	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// slowReader reads at most rate bytes a second.
type slowReader struct {
	r    io.Reader
	rate int
}

func (s slowReader) Read(p []byte) (int, error) {
	if len(p) > 4096 {
		p = p[:4096]
	}
	n, err := s.r.Read(p)
	time.Sleep(time.Duration(n) * time.Second / time.Duration(s.rate))
	return n, err
}

// slowH2Server: an HTTP/2 server over TLS that reads rate bytes a second through
// small socket buffers, and allows frames of 1 MB and windows of 1 GB. It answers
// "ok" to a request once it is read; on /stream it sends a byte every 50 ms, in a
// padded DATA frame if pad; and if ping, it sends a PING every 50 ms.
func slowH2Server(t *testing.T, rate int, pad, ping bool) string {
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &stdtls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*net.TCPConn).SetReadBuffer(32 << 10)
			go serveSlowH2(stdtls.Server(c, cfg), rate, pad, ping)
		}
	}()
	return ln.Addr().String()
}

func serveSlowH2(c net.Conn, rate int, pad, ping bool) {
	defer c.Close()
	if _, err := io.ReadFull(c, make([]byte, 24)); err != nil {
		return
	}
	fr := xhttp2.NewFramer(c, slowReader{c, rate})
	fr.SetMaxReadFrameSize(1 << 24)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var wmu sync.Mutex
	write := func(f func() error) error { wmu.Lock(); defer wmu.Unlock(); return f() }
	done := make(chan struct{})
	defer close(done)
	every := func(f func() error) {
		for {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
			}
			if write(f) != nil {
				return
			}
		}
	}
	_ = write(func() error {
		_ = fr.WriteSettings(xhttp2.Setting{ID: xhttp2.SettingMaxFrameSize, Val: 1 << 20},
			xhttp2.Setting{ID: xhttp2.SettingInitialWindowSize, Val: 1 << 30})
		return fr.WriteWindowUpdate(0, 1<<30)
	})
	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	respond := func(id uint32, body string) {
		_ = write(func() error {
			hbuf.Reset()
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			if err := fr.WriteHeaders(xhttp2.HeadersFrameParam{StreamID: id, BlockFragment: hbuf.Bytes(), EndHeaders: true}); err != nil {
				return err
			}
			if body != "" {
				return fr.WriteData(id, true, []byte(body))
			}
			return nil
		})
	}
	if ping {
		go every(func() error { return fr.WritePing(false, [8]byte{1}) })
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *xhttp2.SettingsFrame:
			if !f.IsAck() {
				_ = write(fr.WriteSettingsAck)
			}
		case *xhttp2.PingFrame:
			if !f.IsAck() {
				_ = write(func() error { return fr.WritePing(true, f.Data) })
			}
		case *xhttp2.MetaHeadersFrame:
			id := f.StreamID
			switch {
			case f.PseudoValue("path") == "/stream":
				respond(id, "")
				go every(func() error {
					if pad {
						return fr.WriteDataPadded(id, false, []byte("x"), make([]byte, 8))
					}
					return fr.WriteData(id, false, []byte("x"))
				})
			case f.StreamEnded():
				respond(id, "ok")
			}
		case *xhttp2.DataFrame:
			if f.StreamEnded() {
				respond(f.StreamID, "ok")
			}
		}
	}
}

// The read loop waits for no write: a request body written to a server that reads
// slowly holds the connection's writes for as long as a DATA frame takes, while
// the server sends what has to be answered (the padding of DATA frames, which is
// given back at once, and PINGs) and a request starts. The connection stays read,
// its PINGs are answered, and nothing fails or goes out again, as in Chrome.
func TestH2ReadLoopWaitsForNoWrite(t *testing.T) {
	for _, v := range []struct {
		name      string
		pad, ping bool
	}{{"padded DATA", true, false}, {"server PINGs", false, true}} {
		t.Run(v.name, func(t *testing.T) {
			addr := slowH2Server(t, 1<<20, v.pad, v.ping)
			tr := pingTransport(http2.PingPolicy{PrefaceAfter: 300 * time.Millisecond, PrefaceTimeout: 300 * time.Millisecond, Resends: 2})
			var dials atomic.Int32
			tr.DialTLSContext = func(ctx context.Context, network, address string, cfg *tls.Config) (net.Conn, error) {
				dials.Add(1)
				raw, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				_ = raw.(*net.TCPConn).SetWriteBuffer(32 << 10)
				conn := tls.Client(raw, cfg)
				if err := conn.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				return conn, nil
			}
			defer tr.CloseIdleConnections()
			base := "https://" + addr
			if err := pingGet(t, tr, base+"/"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			sreq, _ := http.NewRequestWithContext(ctx, "GET", base+"/stream", nil)
			sresp, err := tr.RoundTrip(sreq)
			if err != nil {
				t.Fatal(err)
			}
			serr := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, sresp.Body)
				serr <- err
			}()
			post := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(make([]byte, 2<<20)))
				resp, err := tr.RoundTrip(req)
				if err == nil {
					_, err = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
				}
				post <- err
			}()
			time.Sleep(500 * time.Millisecond)
			if err := pingGet(t, tr, base+"/"); err != nil { // its HEADERS wait for the body's DATA
				t.Errorf("a GET during the upload: %v", err)
			}
			if err := <-post; err != nil {
				t.Errorf("the upload: %v", err)
			}
			select {
			case err := <-serr:
				t.Errorf("the streamed response ended: %v", err)
			default:
				_ = sresp.Body.Close()
				<-serr
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("%d connections, want 1: a PING failed and a request went out again", n)
			}
		})
	}
}

// A request ends by its context when its connection's writes are stuck behind
// a server that stopped reading: the HEADERS of a DELETE wait behind the body of
// a POST, whose write holds the connection's write lock, and the body's writer
// stays blocked in that write. Both requests end at their deadlines, as Chrome's
// end with their frames still queued, and the DELETE, whose HEADERS did not go
// out, is never sent, also once the server reads again: as in Chrome, a stream
// takes its ID and the HPACK state as its HEADERS go out, and a request that
// ended drops them. The connection, whose write has blocked for long, takes no
// new request: a GET goes out at once on a new connection, rather than waiting
// behind the write until its own timeout, and the stuck one closes once its last
// stream ends.
func TestH2RequestEndsByItsContextBehindAStuckWrite(t *testing.T) {
	var deletes atomic.Int32
	addr, conns := stallServerH(t, stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		if r.Method == "DELETE" {
			deletes.Add(1)
		}
		stallHandler(w, r)
	}))
	tr := pingTransport(http2.PingPolicy{})
	defer tr.CloseIdleConnections()
	base := "https://" + addr
	if err := pingGet(t, tr, base+"/"); err != nil {
		t.Fatal(err)
	}
	conns()[0].stall.Store(true)

	type end struct {
		err  error
		late time.Duration // past the deadline
	}
	ends := func(method, path string, body []byte, d time.Duration) <-chan end {
		done := make(chan end, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), d)
			defer cancel()
			var r io.Reader
			if body != nil {
				r = bytes.NewReader(body)
			}
			req, _ := http.NewRequestWithContext(ctx, method, base+path, r)
			start := time.Now()
			resp, err := tr.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			done <- end{err, time.Since(start) - d}
		}()
		return done
	}
	wantDeadline := func(name string, ch <-chan end) {
		t.Helper()
		select {
		case e := <-ch:
			if !errors.Is(e.err, context.DeadlineExceeded) {
				t.Errorf("%s: %v, want context.DeadlineExceeded", name, e.err)
			}
			if e.late > time.Second {
				t.Errorf("%s ended %v after its deadline", name, e.late)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s still running 10 s after its deadline", name)
		}
	}
	post := ends("POST", "/", make([]byte, 64<<20), 4*time.Second)
	time.Sleep(500 * time.Millisecond)
	wantDeadline("DELETE", ends("DELETE", "/probe", nil, time.Second))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/probe", nil)
	req.Header.Set("X-Probe", "on a new connection")
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("GET behind the stuck connection: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(got) != "on a new connection" {
		t.Errorf("GET behind the stuck connection: %q, %v", got, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("GET behind the stuck connection took %v", took)
	}
	if n := len(conns()); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}

	wantDeadline("POST", post)
	conns()[0].resume()
	select {
	case <-conns()[0].served:
	case <-time.After(10 * time.Second):
		t.Error("the stuck connection is still open once its last stream ended")
	}
	time.Sleep(200 * time.Millisecond)
	if n := deletes.Load(); n != 0 {
		t.Errorf("the DELETE that ended before its HEADERS went out was sent %d times", n)
	}
}
