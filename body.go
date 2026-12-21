package tamamo

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/yokai7482/tamamo/native"
)

// errBodyClosed is the error of a Read after Close, as net/http's.
var errBodyClosed = errors.New("http: read on closed response body")

// streamBody is a response body read from the engine's stream (StreamRead). Reading
// it to the end or closing it ends the request; Close may be called while a Read
// waits, which then fails.
type streamBody struct {
	session  *Session
	streamID string
	method   string
	url      string
	ctx      context.Context
	stop     func() bool // stops the context's cancel hook
	info     *ResponseInfo
	// endUpload ends a streamed request body's upload (nil without one)
	endUpload func()

	closed  atomic.Bool
	eof     atomic.Bool
	aborted atomic.Bool // Session.Close ended the stream
	release sync.Once
}

// abort ends the stream for Session.Close. A Read in progress may then see the end of
// the body (the engine's HTTP/1.1 body reports a cancelled read as its end), which Read
// turns into the stream_closed error, as a later Read gets from the engine.
func (b *streamBody) abort() {
	b.aborted.Store(true)
	native.StreamClose(b.streamID)
	if b.endUpload != nil {
		b.endUpload() // the caller may never read or close the body
	}
}

func (b *streamBody) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, errBodyClosed
	}
	if b.eof.Load() {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	res := native.StreamRead(b.streamID, p)
	n := intOf(res["n"])
	if _, failed := res["errorKind"]; failed {
		if b.closed.Load() {
			return n, errBodyClosed
		}
		err := b.session.errorFrom(res, b.method, b.url, b.ctx)
		b.end()
		return n, err
	}
	if eof, _ := res["eof"].(bool); eof {
		if b.aborted.Load() {
			err := b.session.errorFrom(map[string]any{"errorKind": "stream_closed", "errorStage": "request",
				"body": "stream is closed"}, b.method, b.url, b.ctx)
			b.end()
			return n, err
		}
		b.eof.Store(true)
		b.end()
		return n, io.EOF
	}
	return n, nil
}

// Close ends the request; the rest of the body is not read.
func (b *streamBody) Close() error {
	b.closed.Store(true)
	b.end()
	return nil
}

// end releases the engine's stream and the context hook once.
func (b *streamBody) end() {
	b.release.Do(func() {
		native.StreamClose(b.streamID)
		b.session.streams.Delete(b.streamID)
		if b.stop != nil {
			b.stop()
		}
	})
}

func intOf(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}
