package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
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
