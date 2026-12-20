package http3

import (
	"context"
	"crypto/rand"
	"math/big"
	mrand "math/rand/v2"

	"github.com/yokai7482/tamamo/native/third_party/quic-go-utls"
	"github.com/yokai7482/tamamo/native/third_party/quic-go-utls/quicvarint"
)

// ClientFingerprint makes a client's HTTP/3 control stream look like a particular
// browser's. With it, the legacy PriorityParam / SendGreaseFrames behaviour is off.
type ClientFingerprint struct {
	// GreaseFrame sends a reserved frame type right after SETTINGS, with a random
	// payload of up to GreaseFrameMaxLen bytes.
	GreaseFrame       bool
	GreaseFrameMaxLen int
	// PriorityUpdates sends a PRIORITY_UPDATE frame for every request stream, with
	// the request's priority header value, or DefaultPriority without one (Chrome).
	PriorityUpdates bool
	DefaultPriority string
	// PriorityHeader adds "priority: DefaultPriority" to requests without one.
	PriorityHeader bool
	// PriorityAfter puts the priority header right after this (lowercase) header
	// when the request's header order names it (CFNetwork: after accept on HTTP/3,
	// after user-agent on HTTP/2). (tamamo)
	PriorityAfter string
	// SendMaxPushID sends a MAX_PUSH_ID frame with MaxPushID right after SETTINGS
	// (Apple's stack before iOS 26). Pushes it allows are refused: their streams
	// are cancelled, their PUSH_PROMISE frames skipped. (tamamo)
	SendMaxPushID bool
	MaxPushID     uint64
	// HeaderOrders: the header orders a client sends, when they depend on the set
	// of headers (Apple's stack before iOS 17 iterates a hash table). A request
	// takes the order whose names are exactly its own, else the shortest one that
	// has them all (their order in it); unlisted headers follow in the request's
	// order. Requests with their own order (WithOwnHeaderOrder) keep it. (tamamo)
	HeaderOrders [][]string
}

// pickHeaderOrder returns the order for a request with these (lowercase) header
// names, nil if none of the orders has them all. (tamamo)
func pickHeaderOrder(orders [][]string, names []string) []string {
	known := map[string]bool{}
	for _, o := range orders {
		for _, n := range o {
			known[n] = true
		}
	}
	have := map[string]bool{}
	for _, n := range names {
		if known[n] {
			have[n] = true
		}
	}
	var best []string
	for _, o := range orders {
		hits := 0
		for _, n := range o {
			if have[n] {
				hits++
			}
		}
		if hits != len(have) {
			continue
		}
		if len(o) == len(have) {
			return o
		}
		if best == nil || len(o) < len(best) {
			best = o
		}
	}
	return best
}

const framePriorityUpdate = 0xf0700

func appendFingerprintGreaseFrame(b []byte, maxLen int) []byte {
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<32))
	b = quicvarint.Append(b, 0x1f*n.Uint64()+0x21)
	l := 0
	if maxLen > 0 {
		l = mrand.IntN(maxLen + 1)
	}
	payload := make([]byte, l)
	rand.Read(payload)
	b = quicvarint.Append(b, uint64(l))
	return append(b, payload...)
}

// sendPriorityUpdate writes a PRIORITY_UPDATE for a request stream on the control
// stream (RFC 9218, 7.1).
// The frame is queued (tamamo): a peer withholding the control stream's credit
// held every request here, past its timeout.
func (c *ClientConn) sendPriorityUpdate(ctx context.Context, id quic.StreamID, value string) {
	<-c.controlReady // already closed: roundTrip waits for it with fingerprints
	c.controlMu.Lock()
	if c.controlStr == nil {
		c.controlMu.Unlock()
		return
	}
	if c.controlW == nil {
		conn := c.conn
		c.controlW = newQueuedWriter(c.controlStr, func() {
			go conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeExcessiveLoad), "control stream blocked")
		})
	}
	w := c.controlW
	c.controlMu.Unlock()
	payload := quicvarint.Append(nil, uint64(id))
	payload = append(payload, value...)
	b := quicvarint.Append(nil, framePriorityUpdate)
	b = quicvarint.Append(b, uint64(len(payload)))
	b = append(b, payload...)
	// the PRIORITY_UPDATE goes out before the request's HEADERS, as Chromium sends it
	w.awaitOrder(ctx, w.enqueue(b))
}
