package native

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// ---------------------------------------------------------------------------
// streamed request bodies: Python opens an upload (tamamo_upload_open) and passes
// its id as "uploadId" (with "uploadLength", -1 when unknown) to tamamo_call_raw;
// another Python thread writes the body with tamamo_upload_write and ends it with
// tamamo_upload_close (an error message: the source failed). The request reads it
// through a pipe, so at most one chunk is held. tamamo_upload_release, after the
// call, ends a write that the request no longer reads.
// ---------------------------------------------------------------------------

// errUploadDone: the request ended without reading the whole body (an error, an
// early response, a redirect that drops it)
var errUploadDone = errors.New("the request no longer reads its body")

// uploadSourceError: the Python source of the body raised; the request fails with it
type uploadSourceError struct{ msg string }

func (e *uploadSourceError) Error() string { return "request body: " + e.msg }

type upload struct {
	pr *io.PipeReader
	pw *io.PipeWriter
}

var uploads = struct {
	sync.Mutex
	m map[string]*upload
}{m: map[string]*upload{}}

func lookupUpload(id string) *upload {
	uploads.Lock()
	defer uploads.Unlock()
	return uploads.m[id]
}

func releaseUpload(key string) {
	uploads.Lock()
	u := uploads.m[key]
	delete(uploads.m, key)
	uploads.Unlock()
	if u != nil {
		_ = u.pr.CloseWithError(errUploadDone)
	}
}

// uploadBody is the request body of an upload: closing it (the transport does
// when the request ends) ends the writer's wait. With a declared length (not -1)
// a longer or a shorter body fails the request on every protocol: HTTP/2 and
// HTTP/3 would otherwise end the stream where the body ends. Such a body, and a
// source that fails, also cancel the request (ctl): a server that answers without
// reading the whole body (HTTP/3 lets the response come first) must not turn it
// into a success.
type uploadBody struct {
	pr          *io.PipeReader
	declared, n int64
	ctl         *reqControl
	err         error // sticky: the body's own failure
	ended       bool  // the source ended with the declared length's last byte
}

// uploadBodyError: the body broke its Content-Length or its source failed.
type uploadBodyError struct{ err error }

func (e *uploadBodyError) Error() string { return e.err.Error() }
func (e *uploadBodyError) Unwrap() error { return e.err }

func (b *uploadBody) fail(err error) error {
	b.err = err
	if b.ctl != nil {
		b.ctl.cancel(&uploadBodyError{err})
	}
	return err
}

func (b *uploadBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.ended {
		return 0, io.EOF
	}
	n, err := b.pr.Read(p)
	b.n += int64(n)
	var source *uploadSourceError
	if errors.As(err, &source) {
		return n, b.fail(err)
	}
	if b.declared < 0 {
		return n, err
	}
	if b.n > b.declared {
		return n - int(b.n-b.declared), b.fail(fmt.Errorf("request body: longer than its Content-Length %d", b.declared))
	}
	if err == io.EOF && b.n < b.declared {
		return n, b.fail(fmt.Errorf("request body: %d bytes, shorter than its Content-Length %d", b.n, b.declared))
	}
	if err == nil && n > 0 && b.n == b.declared {
		// the declared length's last byte goes once the source is seen to end:
		// HTTP/1.1 writes the body straight to the connection and looks for more
		// after it, so a server that answers at that byte would turn a longer body
		// into a success
		var one [1]byte
		m, more := b.pr.Read(one[:])
		b.n += int64(m)
		switch {
		case m > 0:
			return 0, b.fail(fmt.Errorf("request body: longer than its Content-Length %d", b.declared))
		case errors.As(more, &source):
			return 0, b.fail(more)
		case more != io.EOF:
			return 0, more // the request ended (errUploadDone)
		}
		b.ended = true
	}
	return n, err
}

func (b *uploadBody) Close() error { return b.pr.CloseWithError(errUploadDone) }
