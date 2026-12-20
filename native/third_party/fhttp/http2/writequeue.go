package http2

// tamamo: the frames that go out without the read loop, or a holder of cc.mu,
// waiting for a write.

import (
	"sync"
	"time"
)

// maxQueuedWrites bounds the queue: past it the read loop reads no more until
// the queue is written (waitQueueRoom), as x/net's server takes no more control
// frames past its maxQueuedControlFrames, 10000.
const maxQueuedWrites = 10000

// frameQueue (tamamo) holds the frames that the read loop sends, the
// acknowledgements of SETTINGS and PING, WINDOW_UPDATEs and RST_STREAMs, and the
// frames decided under cc.mu: a request's HEADERS, whose stream ID and HPACK
// state are taken as they go out (openStream), a response body's WINDOW_UPDATE
// and RST_STREAM, the GOAWAY of Shutdown. A write can take long: a request body written to a server
// that reads slowly holds cc.wmu for as long as a DATA frame takes, and one that
// stopped reading holds it until the connection is closed. A read loop waiting
// for it reads nothing meanwhile, and a PING of the PingPolicy fails on a
// connection that works; a holder of cc.mu waiting for it holds the read loop as
// well. So these frames are queued, in the order of cc.mu where they are decided
// under it, and written by a goroutine of their own, or by the next writer ahead
// of its frames: Chrome's reads never wait for writes, and its write queue sends
// such frames ahead of the requests' DATA (SpdyWriteQueue).
//
// Lock order: cc.wmu, cc.mu, mu: a queued write may take cc.mu (openStream),
// and nothing holds cc.mu while it waits for cc.wmu. Nothing waits for another
// lock, or writes, while it holds mu.
type frameQueue struct {
	mu      sync.Mutex
	taken   sync.Cond // on mu: writes were taken from the queue
	writes  []*queuedWrite
	writing bool // writeQueued runs, and writes the queue until it is empty
}

// queuedWrite is a write of frames on the queue.
type queuedWrite struct {
	write func() error
	err   error         // its result, once written; cc.wmu guards it, or done once closed
	done  chan struct{} // closed once written (queueWaited)
}

// queueWrite puts a write of frames at the end of the queue and returns it.
// Unless await, the queue is written on a goroutine of its own (writeQueued, one
// at a time); with await, the caller writes it (awaitWrite). It waits for no lock
// but the queue's.
func (cc *ClientConn) queueWrite(write func() error, await bool) *queuedWrite {
	w := &queuedWrite{write: write}
	cc.enqueue(w, await)
	return w
}

// queueWaited puts a write of frames at the end of the queue, has it written on
// a goroutine of its own (writeQueued), and returns it: its done is closed once
// it is written. Its caller waits for it, or for the end of its request: a
// request's HEADERS wait for a frame being written to a server that stopped
// reading, which ends only with the connection, and the request ends by its
// context or timeout meanwhile (roundTrip), as Chrome's requests end with their
// frames still queued. It waits for no lock but the queue's.
func (cc *ClientConn) queueWaited(write func() error) *queuedWrite {
	w := &queuedWrite{write: write, done: make(chan struct{})}
	cc.enqueue(w, false)
	return w
}

func (cc *ClientConn) enqueue(w *queuedWrite, await bool) {
	q := &cc.wq
	q.mu.Lock()
	q.writes = append(q.writes, w)
	start := !await && !q.writing
	if start {
		q.writing = true
	}
	q.mu.Unlock()
	if start {
		go cc.writeQueued()
	}
}

// writeQueued writes the queue until it is empty. A connection whose writes
// failed is closed, and its read loop ends (cleanup), as it did when it wrote an
// acknowledgement itself and its write failed.
func (cc *ClientConn) writeQueued() {
	cc.wmu.Lock()
	cc.writeQueueLocked(true)
	cc.wmu.Unlock()
	if cc.wfailed.Load() {
		cc.closeConn()
	}
}

// lockWrite takes cc.wmu and writes what the queue holds: a frame queued before
// a write goes out before it.
func (cc *ClientConn) lockWrite() {
	cc.wmu.Lock()
	cc.writeQueueLocked(false)
}

// awaitWrite writes w, queued with await, and the queue up to it, and returns
// its result.
func (cc *ClientConn) awaitWrite(w *queuedWrite) error {
	cc.lockWrite()
	defer cc.wmu.Unlock()
	return w.err
}

// writeQueueLocked writes what the queue holds; if last, until the queue is
// empty, and writeQueued ends. cc.wmu is held.
func (cc *ClientConn) writeQueueLocked(last bool) {
	if cc.werr != nil && !cc.wfailed.Load() {
		// werr set other than by a write (tests)
		werr := cc.werr
		cc.wfailErr.Store(&werr)
		cc.wfailed.Store(true)
	}
	q := &cc.wq
	for {
		q.mu.Lock()
		ws := q.writes
		q.writes = nil
		if len(ws) == 0 {
			if last {
				q.writing = false
			}
			q.mu.Unlock()
			return
		}
		q.taken.Broadcast()
		q.mu.Unlock()
		for _, w := range ws {
			w.err = w.write()
		}
		cc.bw.Flush()
		for _, w := range ws {
			if w.done != nil {
				close(w.done)
			}
		}
		if !last {
			return
		}
	}
}

// waitQueueRoom: the read loop, before it reads a frame, waits while the queue
// is full.
func (cc *ClientConn) waitQueueRoom() {
	q := &cc.wq
	q.mu.Lock()
	for len(q.writes) >= maxQueuedWrites {
		if q.taken.L == nil {
			q.taken.L = &q.mu
		}
		q.taken.Wait()
	}
	q.mu.Unlock()
}

// failedWriter notes the first write error of a connection where it is read
// without cc.wmu (cc.wfailed, writeErr), and when the write in progress began
// or last moved on (cc.writingSince, noteStuck): it writes at most
// progressChunk bytes at a time, so that a slow uplink moving a large write on
// is told from a server that stopped reading.
type failedWriter struct {
	stickyErrWriter
	cc *ClientConn
}

// progressChunk: the largest TLS record's data, so that the pieces go out in
// the records of the whole write (full ones from the start, without Go's
// dynamic record sizing, as tamamo's connections). An uplink slower than
// progressChunk per stuckWriteAfter (16 KiB/s) looks like a server that stopped
// reading: smaller pieces would cut the records short.
const progressChunk = 16 << 10

func (w failedWriter) Write(p []byte) (n int, err error) {
	cc := w.cc
	for len(p) > 0 && err == nil {
		cc.writingSince.Store(monoNow())
		chunk := p
		if len(chunk) > progressChunk {
			chunk = chunk[:progressChunk]
		}
		var m int
		m, err = w.stickyErrWriter.Write(chunk)
		n += m
		p = p[m:]
	}
	cc.writingSince.Store(0)
	if err != nil && !cc.wfailed.Load() {
		cc.wfailErr.Store(&err)
		cc.wfailed.Store(true)
	}
	return n, err
}

// writeErr: the error of the connection's failed write (cc.wfailed), read
// without cc.wmu.
func (cc *ClientConn) writeErr() error {
	if p := cc.wfailErr.Load(); p != nil {
		return *p
	}
	return errClientConnUnusable
}

// monoBase is the origin of monoNow.
var monoBase = time.Now()

// monoNow is the monotonic time in nanoseconds since monoBase, never 0.
func monoNow() int64 {
	return int64(time.Since(monoBase)) + 1
}
