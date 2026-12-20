package native

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
)

// closeBlockedConn: a connection whose Close waits for release, as a TLS close
// whose close_notify waits for a peer that stopped reading.
type closeBlockedConn struct {
	closing, release chan struct{}
	once             sync.Once
}

func (c *closeBlockedConn) Read([]byte) (int, error)         { <-c.release; return 0, io.EOF }
func (c *closeBlockedConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *closeBlockedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *closeBlockedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *closeBlockedConn) SetDeadline(time.Time) error      { return nil }
func (c *closeBlockedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *closeBlockedConn) SetWriteDeadline(time.Time) error { return nil }
func (c *closeBlockedConn) Close() error {
	c.once.Do(func() { close(c.closing) })
	<-c.release
	return nil
}

// A connection closed for an error is closed without cc.mu held, as x/net does:
// a close that waits (a TLS close_notify, up to 5 s) does not hold up the
// connection's other users. Before, they waited for cc.mu as long.
func TestH2CloseDoesNotHoldTheConnLock(t *testing.T) {
	c := &closeBlockedConn{closing: make(chan struct{}), release: make(chan struct{})}
	defer close(c.release)
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	go cc.Close()
	select {
	case <-c.closing:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection was not closed")
	}
	done := make(chan bool)
	go func() { done <- cc.CanTakeNewRequest() }()
	select {
	case ok := <-done:
		if ok {
			t.Error("a closed connection takes new requests")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cc.mu is held while the connection closes")
	}
}
