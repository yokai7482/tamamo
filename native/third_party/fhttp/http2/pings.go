package http2

// tamamo: the PINGs that a browser sends on its own (PingPolicy).

import (
	"encoding/binary"
	"errors"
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
}

// ErrPingFailed (tamamo): the connection was closed because the server did not
// answer a PING of the Transport's PingPolicy in time. The requests that wait
// on it fail with this error.
var ErrPingFailed = errors.New("http2: connection lost: the server did not answer a PING")

// pingState is a connection's side of the PingPolicy. Lock order: cc.mu, cc.wmu,
// mu; a timer never waits for cc.wmu while it holds mu.
type pingState struct {
	born     time.Time    // the base of the times below (monotonic)
	lastRead atomic.Int64 // the last frame read, set by the read loop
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

// noteRead: the read loop read a frame.
func (cc *ClientConn) noteRead() { cc.ping.lastRead.Store(int64(cc.ping.now())) }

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
// browsers, any acknowledgement answers the PING in flight.
func (cc *ClientConn) pingAcked() {
	p := &cc.ping
	p.mu.Lock()
	p.prefaceInFlight, p.idleInFlight = false, false
	p.mu.Unlock()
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
	defer p.mu.Unlock()
	now := p.now()
	if p.prefaceInFlight || p.checking || p.stopped || now <= p.read()+after {
		return
	}
	p.prefaceID++
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], p.prefaceID)
	if cc.fr.WritePing(false, data) != nil || cc.bw.Flush() != nil {
		return
	}
	p.prefaceInFlight, p.checking = true, true
	p.prefaceTimer = time.AfterFunc(cc.t.Pings.PrefaceTimeout, func() { cc.checkPrefacePing(now) })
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
	cc.wmu.Lock()
	if cc.werr == nil {
		cc.fr.WritePing(false, [8]byte{})
		cc.bw.Flush()
	}
	cc.wmu.Unlock()
}

// pingFailed closes the connection, with the browser's GOAWAY unless a write
// holds the connection for 250 ms. The read loop ends, and its requests fail
// with ErrPingFailed (cleanup).
func (cc *ClientConn) pingFailed(code ErrCode, debug []byte) {
	cc.ping.lost.Store(true)
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		cc.wmu.Lock()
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
	cc.closeConn()
}
