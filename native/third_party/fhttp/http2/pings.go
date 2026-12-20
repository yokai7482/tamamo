package http2

// tamamo: the PINGs that a browser sends on its own (PingPolicy).

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// PingPolicy (tamamo) is when a connection sends PINGs of its own, as a browser
// does. The zero value sends none.
type PingPolicy struct {
	// PrefaceAfter (Chrome's preface PING): a HEADERS frame of a request, or a
	// DATA frame that carries data, written when nothing was read for longer
	// than PrefaceAfter is followed by a PING whose payload counts the PINGs of
	// the connection from 1, unless the last one is still being checked. The
	// connection is lost when nothing is read within PrefaceTimeout of the PING,
	// or, before its acknowledgement, within PrefaceTimeout of the last read.
	PrefaceAfter, PrefaceTimeout time.Duration
	// IdleAfter (Firefox): when nothing was read for IdleAfter, with requests or
	// without, a PING with a payload of zeros. The connection is lost when
	// nothing is read within IdleTimeout of it.
	IdleAfter, IdleTimeout time.Duration
	// Resends: a request that a failed PING ended before its response, or that
	// the server refused (a REFUSED_STREAM reset, a GOAWAY without an error that
	// left it unprocessed), goes out again at once, on another connection, at
	// most Resends times for all of these together, as the browsers do: Chrome
	// twice (HttpNetworkTransaction::HandleIOError, kMaxRetryAttempts), Firefox up
	// to 9 times (nsHttpTransaction::Close, Restart and
	// network.http.request.max-attempts 10), whatever its method. A body that
	// cannot be read again (no GetBody) once it started to go out is not resent.
	// Without it (0), a refused request goes out again twice, and one that a
	// failed PING ended, never.
	Resends int
}

// ErrPingFailed (tamamo): the connection was closed because the server did not
// answer a PING of the Transport's PingPolicy in time. The requests that wait
// on it fail with this error.
var ErrPingFailed = errors.New("http2: connection lost: the server did not answer a PING")

// pingState is a connection's side of the PingPolicy. Lock order: cc.wmu, cc.mu,
// mu; nothing waits for cc.mu, cc.wmu or a write while it holds mu.
type pingState struct {
	born     time.Time    // the base of the times below (monotonic)
	lastRead atomic.Int64 // the last read from the socket (pingReader)
	lost     atomic.Bool  // the connection was closed by a failed PING

	mu      sync.Mutex
	stopped bool // the read loop ended
	// Chrome: a PING waits for its acknowledgement, a check of it is planned, the
	// payload of the last one
	prefaceInFlight, checking bool
	prefaceID                 uint64
	prefaceTimer              *time.Timer
	// Firefox: a PING waits for its acknowledgement, since sentAt
	idleInFlight bool
	sentAt       time.Duration
	idleTimer    *time.Timer
}

func (p *pingState) now() time.Duration { return time.Since(p.born) }

func (p *pingState) read() time.Duration { return time.Duration(p.lastRead.Load()) }

// startPings: the connection is up, its read loop starts.
func (cc *ClientConn) startPings() {
	cc.ping.born = time.Now()
	if after := cc.t.Pings.IdleAfter; after > 0 {
		cc.ping.mu.Lock()
		cc.ping.idleTimer = time.AfterFunc(after, cc.idlePingTick)
		cc.ping.mu.Unlock()
	}
}

// noteRead: bytes were read from the socket.
func (cc *ClientConn) noteRead() { cc.ping.lastRead.Store(int64(cc.ping.now())) }

// pingReader notes each read from the socket of a connection with a PingPolicy:
// the browsers take any bytes read for a sign of life, a frame still arriving
// too (Chrome's SpdySession::DoReadComplete, Firefox's Http2Session::OnWriteSegment).
type pingReader struct {
	r  io.Reader
	cc *ClientConn
}

func (r pingReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if n > 0 {
		r.cc.noteRead()
	}
	return n, err
}

// stopPings: the read loop ended.
func (cc *ClientConn) stopPings() {
	p := &cc.ping
	p.mu.Lock()
	p.stopped = true
	for _, t := range []*time.Timer{p.prefaceTimer, p.idleTimer} {
		if t != nil {
			t.Stop()
		}
	}
	p.mu.Unlock()
}

// pingAcked: a PING acknowledgement that answers no Ping call. As in the
// browsers, any acknowledgement answers the PING in flight. One with no PING in
// flight is Chrome's connection error (SpdySession::OnPing, "Unexpected PING
// ACK."); Firefox ignores it (Http2Session::RecvPing). cc.mu is held.
func (cc *ClientConn) pingAcked() error {
	p := &cc.ping
	p.mu.Lock()
	defer p.mu.Unlock()
	if cc.t.Pings.PrefaceAfter > 0 && !p.prefaceInFlight {
		return goAwayConnError{ErrCodeProtocol, "Unexpected PING ACK."}
	}
	p.prefaceInFlight, p.idleInFlight = false, false
	return nil
}

// goAwayConnError (tamamo) is a connection error whose GOAWAY carries a reason,
// as Chrome's do (SpdySession::DoDrainSession).
type goAwayConnError struct {
	code   ErrCode
	reason string
}

func (e goAwayConnError) Error() string {
	return "http2: connection error: " + e.code.String() + ": " + e.reason
}

// maybePrefacePing (Chrome's SpdySession::MaybeSendPrefacePing): after a HEADERS
// frame of a request or a DATA frame with data went out. cc.wmu is held.
func (cc *ClientConn) maybePrefacePing() {
	after := cc.t.Pings.PrefaceAfter
	if after <= 0 || cc.werr != nil {
		return
	}
	p := &cc.ping
	p.mu.Lock()
	now := p.now()
	if p.prefaceInFlight || p.checking || p.stopped || now <= p.read()+after {
		p.mu.Unlock()
		return
	}
	p.prefaceID++
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], p.prefaceID)
	// in flight before it goes out: its acknowledgement may come at once; its
	// check is planned when it is queued, as Chrome's WritePingFrame does
	// (PlanToCheckPingStatus): a write that blocks (a server that stopped reading)
	// fails the PING too
	p.prefaceInFlight, p.checking = true, true
	timer := time.AfterFunc(cc.t.Pings.PrefaceTimeout, func() { cc.checkPrefacePing(now) })
	p.prefaceTimer = timer
	p.mu.Unlock()
	// written outside p.mu: its acknowledgement is taken (pingAcked) and its check
	// runs while the write blocks
	if cc.fr.WritePing(false, data) != nil || cc.bw.Flush() != nil {
		// the connection is broken, its read loop ends
		p.mu.Lock()
		if timer.Stop() {
			p.prefaceInFlight, p.checking = false, false
		}
		p.mu.Unlock()
	}
}

// checkPrefacePing (Chrome's SpdySession::CheckPingStatus): planned is when the
// check was planned.
func (cc *ClientConn) checkPrefacePing(planned time.Duration) {
	p := &cc.ping
	p.mu.Lock()
	if !p.prefaceInFlight || p.stopped {
		p.checking = false
		p.mu.Unlock()
		return
	}
	now, last, timeout := p.now(), p.read(), cc.t.Pings.PrefaceTimeout
	if now > last+timeout || last < planned {
		p.checking = false
		p.mu.Unlock()
		// Chrome: DoDrainSession(ERR_HTTP2_PING_FAILED, "Failed ping."), whose
		// GOAWAY carries PROTOCOL_ERROR (MapNetErrorToGoAwayStatus)
		cc.pingFailed(ErrCodeProtocol, []byte("Failed ping."))
		return
	}
	p.prefaceTimer = time.AfterFunc(last+timeout-now, func() { cc.checkPrefacePing(now) })
	p.mu.Unlock()
}

// idlePingTick (Firefox's Http2Session::ReadTimeoutTick).
func (cc *ClientConn) idlePingTick() {
	p := &cc.ping
	pol := cc.t.Pings
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	now := p.now()
	if idle := now - p.read(); idle < pol.IdleAfter {
		// a read since: the PING in flight, if any, is answered
		p.idleInFlight = false
		p.idleTimer = time.AfterFunc(pol.IdleAfter-idle, cc.idlePingTick)
		p.mu.Unlock()
		return
	}
	if p.idleInFlight {
		if waited := now - p.sentAt; waited < pol.IdleTimeout {
			p.idleTimer = time.AfterFunc(pol.IdleTimeout-waited, cc.idlePingTick)
			p.mu.Unlock()
			return
		}
		p.idleInFlight = false
		p.mu.Unlock()
		// Firefox: Close(NS_ERROR_NET_TIMEOUT), whose GOAWAY carries INTERNAL_ERROR
		cc.pingFailed(ErrCodeInternal, nil)
		return
	}
	p.idleInFlight, p.sentAt = true, now
	p.idleTimer = time.AfterFunc(pol.IdleTimeout, cc.idlePingTick)
	p.mu.Unlock()
	// written outside p.mu: a write that blocks does not hold the check back
	cc.lockWrite()
	if cc.werr == nil {
		cc.fr.WritePing(false, [8]byte{})
		cc.bw.Flush()
	}
	cc.wmu.Unlock()
}

// pingFailed closes the connection, with the browser's GOAWAY unless a write
// holds the connection for 250 ms. The read loop ends, and the requests with no
// response yet fail with ErrPingFailed (cleanup, RoundTripOpt). It waits for no
// lock but the PING's: a write stuck on a server that stopped reading holds
// cc.wmu, and only the close ends it.
func (cc *ClientConn) pingFailed(code ErrCode, debug []byte) {
	cc.ping.lost.Store(true)
	cc.goAwayBeforeClose(code, debug, ErrPingFailed)
	cc.closeConn()
}

// goAwayBeforeClose (tamamo) writes the GOAWAY of a connection about to close
// for err, unless a write holds the connection for 250 ms. The connection takes
// no new request from then on, as the browsers' draining one, and the HEADERS
// still queued do not go out before the GOAWAY: their requests fail with err
// (openStream). It takes no cc.mu (see pingFailed).
func (cc *ClientConn) goAwayBeforeClose(code ErrCode, debug []byte, err error) {
	cc.drainErr.CompareAndSwap(nil, &err)
	// no new request (idleStateLocked), no other GOAWAY (sendGoAway)
	if !cc.goingAway.CompareAndSwap(false, true) {
		return // one went out already (Shutdown) or goes out
	}
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		cc.lockWrite()
		defer cc.wmu.Unlock()
		if cc.werr == nil {
			cc.fr.WriteGoAway(0, code, debug)
			cc.bw.Flush()
		}
	}()
	select {
	case <-wrote:
	case <-time.After(250 * time.Millisecond):
	}
}

// DataFramePolicy (tamamo) is how a browser cuts a request body into DATA
// frames: it reads the body Read bytes at a time, sends each read at once, and
// puts at most Max bytes in a frame, whatever SETTINGS_MAX_FRAME_SIZE the server
// allows. Chrome 89 and later read 16375 bytes and send them in one frame
// (kRequestBodyBufferSize = kMaxSpdyFrameChunkSize, 16 KiB less a frame header);
// Chrome 88 and earlier read 16384 bytes and send them in frames of 2852
// (kMaxSpdyFrameChunkSize = 2 * kMss - 8); Firefox's frames carry 16000 bytes
// at most (network.http.http2.chunk-size). Read 0: Max, or the scratch buffer
// (the server's maximum frame size, 512 KB at most) when Max is 0 too; Max 0:
// the server's maximum frame size, as Go's.
type DataFramePolicy struct {
	Read, Max int
}

// readSize: how much of the body is read at a time, 0 for the scratch buffer.
func (p DataFramePolicy) readSize() int {
	if p.Read > 0 {
		return p.Read
	}
	return p.Max
}

// StreamPolicy (tamamo) is what a browser does with the server's
// SETTINGS_MAX_CONCURRENT_STREAMS. Queue: a request that finds the connection at
// the limit waits on it for a stream, first come first served, as Chrome's
// (SpdySession::TryCreateStream, pending_create_stream_queues_) and Firefox's
// (Http2Session::TryToActivate, QueueStream) do, rather than going on another
// connection, as Go's and OkHttp's do (StrictMaxConcurrentStreams queues too).
// Before is the limit until the server's SETTINGS set one (Chrome
// kInitialMaxConcurrentStreams 100, Firefox network.http.http2.default-concurrent
// 100); 0: Go's 1000. Max caps the server's limit (Chrome
// kMaxConcurrentStreamLimit 256); 0: none. ResendAnyGoAway: a request that the
// server's GOAWAY did not process (its stream above the last stream ID, or it had
// not gone out) goes again on a new connection whatever the GOAWAY's error code,
// as Firefox's (Http2Session::RecvGoAway closes it with NS_ERROR_NET_RESET, which
// nsHttpTransaction restarts within network.http.request.max-attempts); false:
// only after a GOAWAY without an error, as Chrome's (ERR_HTTP2_SERVER_REFUSED_STREAM;
// with an error, ERR_HTTP2_PROTOCOL_ERROR fails it).
type StreamPolicy struct {
	Queue           bool
	Before, Max     uint32
	ResendAnyGoAway bool
}
