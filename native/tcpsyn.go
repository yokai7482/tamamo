package native

// tcp_syn: the TCP SYN of a session's direct connections sent as the OS that the
// profile claims sends it. The kernel opens the connection; a packet filter driver
// (WinDivert on Windows, tcpsyn_windows.go) takes its SYN and sends it again with the
// option layout, window, window scale, TTL and IP ID of that OS. This file holds the
// signatures, the rewrite of one SYN and the dial wrapper; none of it needs the driver.
//
// The rewrite changes only what the kernel cannot be told apart from: the option
// order, the SYN's own window (the peer uses the window of the third packet of the
// handshake from then on) and the IP ID. What the connection depends on stays the
// kernel's own or is set on the socket before the SYN: the MSS, TCP timestamps
// (TCP_TIMESTAMPS), the TTL of every packet (IP_TTL). The window scale is only
// lowered: the peer then reads every window the kernel sends as smaller than it is,
// which is safe; a higher one would make it send more than the kernel can take.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"

	proxy "golang.org/x/net/proxy"
)

// synWindow: how a target's SYN window is set.
type synWindow int

const (
	synWindowKept    synWindow = iota // the kernel's own (Windows on a Windows host)
	synWindowMSS                      // the largest multiple of the MSS up to 65535 (Linux)
	synWindowMaximum                  // 65535 (macOS, iOS, Android 13)
)

// synTarget: the SYN of one OS family, as tamamo/_tcpfp.py TCP_SIGNATURES describes it.
type synTarget struct {
	os         string
	ttl        uint8
	timestamps bool
	layout     []byte // TCP option kinds in order: 1 NOP, 0 EOL
	wscale     uint8  // the kernel's must be at least this
	window     synWindow
	ipIDZero   bool // IP ID 0 (macOS, iOS); otherwise a non-zero one
	keepECN    bool // the kernel's ECN setup (ECE, CWR) stays; otherwise it is removed
}

var synTargets = map[string]synTarget{
	// stock Windows 10 and 11: 64240_2-1-3-1-1-4_1460_8, no timestamps
	"windows": {os: "windows", ttl: 128, layout: []byte{2, 1, 3, 1, 1, 4}, wscale: 8, window: synWindowKept},
	// macOS and iOS: 65535_2-1-3-1-1-8-4-0-0_1460_6, IP ID 0
	"macos": {os: "macos", ttl: 64, timestamps: true, layout: []byte{2, 1, 3, 1, 1, 8, 4, 0, 0}, wscale: 6,
		window: synWindowMaximum, ipIDZero: true, keepECN: true},
	"ios": {os: "ios", ttl: 64, timestamps: true, layout: []byte{2, 1, 3, 1, 1, 8, 4, 0, 0}, wscale: 6,
		window: synWindowMaximum, ipIDZero: true, keepECN: true},
	// Linux up to 6.15: 64240_2-4-8-1-3_1460_7
	"linux": {os: "linux", ttl: 64, timestamps: true, layout: []byte{2, 4, 8, 1, 3}, wscale: 7, window: synWindowMSS},
	// Android: Linux's layout; 65535 as Android 13, window scale 8 (Android sets it per
	// network, 7 to 12; above the 8 of Windows it cannot be sent, see above)
	"android": {os: "android", ttl: 64, timestamps: true, layout: []byte{2, 4, 8, 1, 3}, wscale: 8,
		window: synWindowMaximum},
}

// synTargetFrom: the payload's tcpSyn (an OS family); nil when it has none.
func synTargetFrom(rawPayload []byte) (*synTarget, error) {
	var env struct {
		TcpSyn string `json:"tcpSyn"`
	}
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		return nil, fmt.Errorf("tcp_syn: %w", err)
	}
	if env.TcpSyn == "" {
		return nil, nil
	}
	t, ok := synTargets[asciiLower(env.TcpSyn)]
	if !ok {
		return nil, fmt.Errorf("tcp_syn: unknown OS %q; expected one of: android, ios, linux, macos, windows", env.TcpSyn)
	}
	return &t, nil
}

// asciiLower: s with A-Z lowered and every other byte kept, as tamamo._tcpSyn and the
// Node.js tcpSyn lower a value: a non-ASCII letter (U+0130 "İ" among them, which
// strings.ToLower makes "i") never turns into an OS name.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// synError: a SYN that cannot be sent as the target's; the connection is not made.
type synError struct{ msg string }

func (e *synError) Error() string { return "tcp_syn: " + e.msg }

func synErrorf(format string, args ...any) error { return &synError{fmt.Sprintf(format, args...)} }

// synOptions: the options of a SYN that a rewrite keeps (raw bytes by kind).
type synOptions struct {
	mss, ts []byte // the option as sent: kind, length, value
	wscale  int    // -1: none
	sack    bool
}

func parseSynOptions(raw []byte) (synOptions, error) {
	o := synOptions{wscale: -1}
	for i := 0; i < len(raw); {
		kind := raw[i]
		if kind == 0 { // end of the list; only padding follows
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(raw) || raw[i+1] < 2 || i+int(raw[i+1]) > len(raw) {
			return o, synErrorf("the kernel's SYN has a malformed option %d", kind)
		}
		opt := raw[i : i+int(raw[i+1])]
		switch {
		case kind == 2 && len(opt) == 4:
			o.mss = opt
		case kind == 3 && len(opt) == 3:
			o.wscale = int(opt[2])
		case kind == 4 && len(opt) == 2:
			o.sack = true
		case kind == 8 && len(opt) == 10:
			o.ts = opt
		default:
			return o, synErrorf("the kernel's SYN has option %d (length %d), which the rewrite does not keep", kind, len(opt))
		}
		i += len(opt)
	}
	return o, nil
}

// rewriteSyn: pkt (an IPv4 or IPv6 packet with a TCP SYN and nothing after it) as t's
// OS sends it, checksums included. id gives the IP ID of a target with a non-zero one
// when the kernel's is 0.
func rewriteSyn(pkt []byte, t synTarget, id func() uint16) ([]byte, error) {
	if len(pkt) < 20 {
		return nil, synErrorf("a packet of %d bytes is not a SYN", len(pkt))
	}
	var ipLen int
	v6 := false
	switch pkt[0] >> 4 {
	case 4:
		if pkt[0]&0x0f != 5 {
			return nil, synErrorf("the kernel's SYN has IPv4 options")
		}
		if total := int(binary.BigEndian.Uint16(pkt[2:4])); total < 20 || total > len(pkt) {
			return nil, synErrorf("an IPv4 packet of %d bytes says %d", len(pkt), total)
		} else {
			pkt = pkt[:total]
		}
		if pkt[9] != 6 {
			return nil, synErrorf("not a TCP packet (protocol %d)", pkt[9])
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return nil, synErrorf("the kernel's SYN is a fragment")
		}
		ipLen = 20
	case 6:
		if len(pkt) < 40 {
			return nil, synErrorf("an IPv6 packet of %d bytes", len(pkt))
		}
		if pkt[6] != 6 {
			return nil, synErrorf("the kernel's SYN has IPv6 extension headers (next header %d)", pkt[6])
		}
		if payload := int(binary.BigEndian.Uint16(pkt[4:6])); 40+payload > len(pkt) {
			return nil, synErrorf("an IPv6 packet of %d bytes says %d", len(pkt), 40+payload)
		} else {
			pkt = pkt[:40+payload]
		}
		ipLen, v6 = 40, true
	default:
		return nil, synErrorf("IP version %d", pkt[0]>>4)
	}
	tcp := pkt[ipLen:]
	if len(tcp) < 20 {
		return nil, synErrorf("a TCP header of %d bytes", len(tcp))
	}
	off := int(tcp[12]>>4) * 4
	if off < 20 || off > len(tcp) {
		return nil, synErrorf("a TCP data offset of %d bytes", off)
	}
	if len(tcp) != off {
		return nil, synErrorf("the kernel's SYN carries %d bytes of data", len(tcp)-off)
	}
	if tcp[13]&0x12 != 0x02 {
		return nil, synErrorf("not a SYN (flags %#02x)", tcp[13])
	}
	opts, err := parseSynOptions(tcp[20:off])
	if err != nil {
		return nil, err
	}
	switch {
	case opts.mss == nil:
		return nil, synErrorf("the kernel's SYN has no MSS")
	case !opts.sack:
		return nil, synErrorf("the kernel's SYN does not permit SACK; turn SACK on (netsh int tcp set global sack=enabled)")
	case opts.wscale < 0:
		return nil, synErrorf("the kernel's SYN has no window scale; receive window auto-tuning is off " +
			"(netsh int tcp set global autotuninglevel=normal)")
	case opts.wscale < int(t.wscale):
		return nil, synErrorf("the kernel's window scale %d is below the %d of %s; receive window auto-tuning "+
			"is restricted (netsh int tcp set global autotuninglevel=normal)", opts.wscale, t.wscale, t.os)
	case t.timestamps && opts.ts == nil:
		return nil, synErrorf("the kernel sent no TCP timestamps, which %s sends; TCP_TIMESTAMPS needs "+
			"Windows 10 1607 or later", t.os)
	case !t.timestamps && opts.ts != nil:
		return nil, synErrorf("the kernel sent TCP timestamps, which %s does not send", t.os)
	}
	var options []byte
	for _, kind := range t.layout {
		switch kind {
		case 0, 1:
			options = append(options, kind)
		case 2:
			options = append(options, opts.mss...)
		case 3:
			options = append(options, 3, 3, t.wscale)
		case 4:
			options = append(options, 4, 2)
		case 8:
			options = append(options, opts.ts...)
		}
	}
	if len(options)%4 != 0 || len(options) > 40 {
		return nil, synErrorf("the layout of %s is %d bytes", t.os, len(options))
	}
	out := make([]byte, ipLen+20+len(options))
	copy(out, pkt[:ipLen])
	copy(out[ipLen:], tcp[:20])
	copy(out[ipLen+20:], options)
	h := out[ipLen:]
	h[12] = byte((20+len(options))/4)<<4 | tcp[12]&0x0f
	if !t.keepECN {
		h[12] &^= 0x01 // AE (accurate ECN)
		h[13] &^= 0xc0 // CWR, ECE
	}
	switch t.window {
	case synWindowMSS:
		mss := int(binary.BigEndian.Uint16(opts.mss[2:4]))
		if mss == 0 {
			return nil, synErrorf("the kernel's SYN has an MSS of 0")
		}
		binary.BigEndian.PutUint16(h[14:16], uint16(65535/mss*mss))
	case synWindowMaximum:
		binary.BigEndian.PutUint16(h[14:16], 65535)
	}
	binary.BigEndian.PutUint16(h[18:20], 0) // the urgent pointer of a SYN without URG
	if v6 {
		binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
		out[7] = t.ttl
	} else {
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = t.ttl
		binary.BigEndian.PutUint16(out[6:8], 0x4000) // DF, no fragment offset
		switch {
		case t.ipIDZero:
			binary.BigEndian.PutUint16(out[4:6], 0)
		case binary.BigEndian.Uint16(out[4:6]) == 0:
			binary.BigEndian.PutUint16(out[4:6], id())
		}
		out[10], out[11] = 0, 0
		binary.BigEndian.PutUint16(out[10:12], ^checksumFold(checksumSum(out[:20], 0)))
	}
	binary.BigEndian.PutUint16(h[16:18], 0)
	binary.BigEndian.PutUint16(h[16:18], ^checksumFold(checksumSum(h, pseudoHeaderSum(out, v6, len(h)))))
	return out, nil
}

// synIPID: a non-zero IP ID.
func synIPID() uint16 { return uint16(rand.IntN(0xffff)) + 1 }

func checksumSum(b []byte, sum uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func checksumFold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}

// pseudoHeaderSum: the sum of the TCP pseudo-header of pkt's addresses.
func pseudoHeaderSum(pkt []byte, v6 bool, tcpLen int) uint32 {
	if v6 {
		return checksumSum(pkt[8:40], 6+uint32(tcpLen))
	}
	return checksumSum(pkt[12:20], 6+uint32(tcpLen))
}

// tcpSyn: a session's tcp_syn; nil when it has none.
type tcpSyn struct {
	target synTarget
}

// synAttempt: one connection attempt whose SYN the driver rewrites.
type synAttempt interface {
	// release: the driver stops waiting for this attempt's SYN
	release()
	// localPort: the attempt's local port (0: not known)
	localPort() int
	// remote: the address it dials (an IPv4 one unmapped, without a zone)
	remote() netip.AddrPort
	// rewritten: its SYN went out as the target's (true from just before the send: the
	// SYN-ACK can come first; a send that fails fails the dial, which finish reads first)
	rewritten() bool
}

// synDial: the attempts of one DialContext (Happy Eyeballs makes several); the
// dialer's ControlContext finds it in the context.
//
// Locks: mu, then synDiverts (add holds mu while divert waits for a handle, up to
// synSettleWait and more). errMu is taken with no other lock held and holds none: fail
// runs on a handle's run goroutine, which must never wait for mu, since every SYN to its
// address waits in the driver meanwhile.
type synDial struct {
	mu       sync.Mutex
	finished bool
	attempts []synAttempt

	errMu sync.Mutex
	err   error // the first SYN that could not be sent as the target's
}

type synDialKey struct{}

func (sd *synDial) fail(err error) {
	sd.errMu.Lock()
	if sd.err == nil {
		sd.err = err
	}
	sd.errMu.Unlock()
}

// failure: the error of fail, if any.
func (sd *synDial) failure() error {
	sd.errMu.Lock()
	defer sd.errMu.Unlock()
	return sd.err
}

// add: a, unless the dial has returned (a late Happy Eyeballs attempt: refused).
func (sd *synDial) add(start func() (synAttempt, error)) error {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	if sd.finished {
		return synErrorf("an attempt after its dial ended")
	}
	a, err := start()
	if err != nil {
		return err
	}
	sd.attempts = append(sd.attempts, a)
	return nil
}

// finish: every attempt released; conn, if its SYN went out as the target's, or the error.
// conn is the attempt's with its local port and its remote address: the attempts to
// another address (Happy Eyeballs) can have the same local port.
func (sd *synDial) finish(conn net.Conn, err error, network, address string) (net.Conn, error) {
	sd.mu.Lock()
	sd.finished = true
	attempts := sd.attempts
	sd.mu.Unlock()
	synErr := sd.failure()
	for _, a := range attempts {
		a.release()
	}
	if synErr == nil && conn != nil {
		rewritten := false
		local, okLocal := conn.LocalAddr().(*net.TCPAddr)
		peer, okPeer := conn.RemoteAddr().(*net.TCPAddr)
		if okLocal && okPeer {
			dst := peer.AddrPort()
			dst = netip.AddrPortFrom(dst.Addr().Unmap().WithZone(""), dst.Port())
			for _, a := range attempts {
				if a.localPort() == local.Port && a.remote() == dst && a.rewritten() {
					rewritten = true
				}
			}
		}
		if !rewritten {
			synErr = synErrorf("the SYN of the connection to %s did not pass through the filter driver", address)
		}
	}
	if synErr != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, &net.OpError{Op: "dial", Net: network, Err: synErr}
	}
	return conn, err
}

// synDialer: a dialer whose connections send the target's SYN.
type synDialer struct {
	inner bothDialer
}

func (d synDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d synDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	sd := &synDial{}
	conn, err := d.inner.DialContext(context.WithValue(ctx, synDialKey{}, sd), network, address)
	return sd.finish(conn, err, network, address)
}

// contextDialer: hr.contextDialer(nd), its connections sending s's SYN (nil s: as it is).
func (s *tcpSyn) contextDialer(hr *hostResolver, nd *net.Dialer) bothDialer {
	if s == nil {
		return hr.contextDialer(nd)
	}
	nd.ControlContext = s.control
	return synDialer{inner: hr.contextDialer(nd)}
}

var _ proxy.ContextDialer = synDialer{}

// errSynProxy: tcp_syn with a proxy, which opens the connection the target sees.
var errSynProxy = errors.New("tcp_syn: the target sees the SYN of the proxy, not this host's; tcp_syn needs a direct connection")

// sessionSynFrom: the payload's tcp_syn, checked (nil: none); an error with a proxy.
func sessionSynFrom(rawPayload []byte, proxyUrl *string) (*tcpSyn, error) {
	t, err := synTargetFrom(rawPayload)
	if err != nil || t == nil {
		return nil, err
	}
	if proxyUrl != nil && *proxyUrl != "" {
		return nil, errSynProxy
	}
	return newTcpSyn(*t)
}
