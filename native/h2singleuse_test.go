package native

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// A single-use connection (a request with "Connection: close") closes once the
// server resets its stream: the request, woken by the reset, looked for streams
// before the read loop removed it, and the connection stayed open.
func TestH2SingleUseConnectionClosesAfterItsReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close(); closed <- struct{}{} }()
				pre := make([]byte, 24)
				if _, err := io.ReadFull(c, pre); err != nil {
					return
				}
				_, _ = c.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
				for {
					h := make([]byte, 9)
					if _, err := io.ReadFull(c, h); err != nil {
						return
					}
					n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
					p := make([]byte, n)
					if _, err := io.ReadFull(c, p); err != nil {
						return
					}
					switch h[3] {
					case 4:
						if h[4]&1 == 0 {
							_, _ = c.Write([]byte{0, 0, 0, 4, 1, 0, 0, 0, 0})
						}
					case 1: // RST_STREAM HTTP_1_1_REQUIRED
						f := []byte{0, 0, 4, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0xD}
						copy(f[5:9], h[5:9])
						_, _ = c.Write(f)
					case 7:
						return
					}
				}
			}()
		}
	}()
	fails := 0
	for i := 0; i < 500; i++ {
		tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
		req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/", nil)
		req.Close = true
		req.Header.Set("Connection", "close")
		_, err := tr.RoundTrip(req)
		if err == nil {
			t.Fatal("no error")
		}
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			fails++
			t.Logf("%d: not closed (err %v)", i, err)
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatalf("%d: never closed", i)
			}
		}
	}
	if fails > 0 {
		t.Fatalf("%d not closed", fails)
	}
}
