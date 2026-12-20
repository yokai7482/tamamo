package native

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
)

// A connection that the server resets during an upload: the error keeps its
// number, so it is recognized in every language of Windows - on every path
// (the write of the body, the read loop's end, the flush of the head).
func TestUploadResetKeepsTheErrorNumber(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				_, _ = br.Read(make([]byte, 100<<10))
				time.Sleep(20 * time.Millisecond)
				_ = c.(*net.TCPConn).SetLinger(0)
				_ = c.Close()
			}(c)
		}
	}()
	body := bytes.Repeat([]byte("x"), 32<<20)
	for i := 0; i < 20; i++ {
		req, err := http.NewRequest("POST", "http://"+ln.Addr().String()+"/", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{}
		_, err = tr.RoundTrip(req)
		tr.CloseIdleConnections()
		// Linux reports a reset once: when the write takes it, the read loop then sees
		// an end of file, which is the error when it comes first
		var errno syscall.Errno
		if !errors.As(err, &errno) && (runtime.GOOS == "windows" || !errors.Is(err, io.EOF)) {
			t.Fatalf("%T: %v", err, err)
		}
		if kind, _ := classifyError(err, nil); kind != "connection_closed" {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

// A body that breaks its Content-Length or whose source fails: the error sticks (no
// negative count on a later read) and cancels the request, so that a server that
// answered without reading it (HTTP/3) cannot make it a success.
func TestUploadBodyFailureCancelsTheRequest(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared int64
		write    func(pw *io.PipeWriter)
		want     string
	}{
		{"longer", 2, func(pw *io.PipeWriter) { _, _ = pw.Write([]byte("abc")); _, _ = pw.Write([]byte("d")); pw.Close() }, "longer than its Content-Length 2"},
		{"shorter", 5, func(pw *io.PipeWriter) { _, _ = pw.Write([]byte("abc")); pw.Close() }, "shorter than its Content-Length 5"},
		{"source", -1, func(pw *io.PipeWriter) { _ = pw.CloseWithError(&uploadSourceError{msg: "ValueError: boom"}) }, "ValueError: boom"},
	} {
		pr, pw := io.Pipe()
		go tc.write(pw)
		ctl := newReqControl("upload-"+tc.name, requestOptions{}, false)
		b := &uploadBody{pr: pr, declared: tc.declared, ctl: ctl}
		got := 0
		buf := make([]byte, 16)
		var err error
		for i := 0; i < 4 && err == nil; i++ {
			var n int
			n, err = b.Read(buf)
			if n < 0 {
				t.Fatalf("%s: n %d", tc.name, n)
			}
			got += n
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.declared >= 0 && int64(got) > tc.declared {
			t.Fatalf("%s: %d bytes past the declared %d", tc.name, got, tc.declared)
		}
		if n, again := b.Read(buf); n != 0 || again != err {
			t.Fatalf("%s: a later read: %d %v", tc.name, n, again)
		}
		if kind, _ := classifyError(errors.New("context canceled"), ctl); kind != "invalid_request" {
			t.Fatalf("%s: kind %q", tc.name, kind)
		}
		if body := errorPayload(errors.New("context canceled"), ctl)["body"]; !strings.Contains(body.(string), tc.want) {
			t.Fatalf("%s: message %q", tc.name, body)
		}
		_ = pr.Close()
	}
}
