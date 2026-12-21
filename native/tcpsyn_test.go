package native

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// testSyn: a SYN as a Windows kernel sends it: IPv4 (or IPv6) from 192.0.2.1:50000 to
// 198.51.100.7:443 (2001:db8::1 to 2001:db8::7), the given options and flags.
func testSyn(v6 bool, flags byte, options ...byte) []byte {
	ipLen := 20
	if v6 {
		ipLen = 40
	}
	pkt := make([]byte, ipLen+20+len(options))
	if v6 {
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(20+len(options)))
		pkt[6], pkt[7] = 6, 128
		copy(pkt[8:24], []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
		copy(pkt[24:40], []byte{0x20, 0x01, 0x0d, 0xb8, 15: 7})
	} else {
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
		pkt[6] = 0x40
		pkt[8], pkt[9] = 128, 6
		copy(pkt[12:16], []byte{192, 0, 2, 1})
		copy(pkt[16:20], []byte{198, 51, 100, 7})
	}
	tcp := pkt[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:2], 50000)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	binary.BigEndian.PutUint32(tcp[4:8], 0xdeadbeef)
	tcp[12] = byte((20+len(options))/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	copy(tcp[20:], options)
	return pkt
}

var (
	optMSS    = []byte{2, 4, 0x05, 0xb4} // 1460
	optWS8    = []byte{3, 3, 8}
	optSACK   = []byte{4, 2}
	optTS     = []byte{8, 10, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0}
	winNoTS   = cat(optMSS, []byte{1}, optWS8, []byte{1, 1}, optSACK)                      // 2-1-3-1-1-4
	winWithTS = cat(optMSS, []byte{1}, optWS8, []byte{1, 1}, optSACK, optTS, []byte{1, 1}) // timestamps turned on
)

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// synJA4T: the JA4T of a SYN, and its TTL, IP ID and flags (FoxIO: window_options_mss_wscale).
func synJA4T(t *testing.T, pkt []byte) (ja4t string, ttl int, id int, flags byte) {
	t.Helper()
	ipLen, v6 := 20, pkt[0]>>4 == 6
	if v6 {
		ipLen, ttl, id = 40, int(pkt[7]), -1
	} else {
		ttl, id = int(pkt[8]), int(binary.BigEndian.Uint16(pkt[4:6]))
	}
	tcp := pkt[ipLen:]
	off := int(tcp[12]>>4) * 4
	var kinds []string
	mss, ws := 0, 0
	for i := 20; i < off; {
		kind := tcp[i]
		kinds = append(kinds, fmt.Sprint(kind))
		if kind <= 1 {
			i++
			continue
		}
		switch kind {
		case 2:
			mss = int(binary.BigEndian.Uint16(tcp[i+2 : i+4]))
		case 3:
			ws = int(tcp[i+2])
		}
		i += int(tcp[i+1])
	}
	return fmt.Sprintf("%d_%s_%d_%d", binary.BigEndian.Uint16(tcp[14:16]), strings.Join(kinds, "-"), mss, ws), ttl, id, tcp[13]
}

// checkSums: the packet's IPv4 header and TCP checksums are valid.
func checkSums(t *testing.T, pkt []byte) {
	t.Helper()
	ipLen, v6 := 20, pkt[0]>>4 == 6
	if v6 {
		ipLen = 40
	} else if got := checksumFold(checksumSum(pkt[:20], 0)); got != 0xffff {
		t.Errorf("IPv4 header checksum: sum %#04x", got)
	}
	tcp := pkt[ipLen:]
	if got := checksumFold(checksumSum(tcp, pseudoHeaderSum(pkt, v6, len(tcp)))); got != 0xffff {
		t.Errorf("TCP checksum: sum %#04x", got)
	}
}

func TestRewriteSynTargets(t *testing.T) {
	id := func() uint16 { return 0x0bad }
	for _, tc := range []struct {
		os, ja4t string
		in       []byte
		ttl, id  int
	}{
		{"windows", "64240_2-1-3-1-1-4_1460_8", winNoTS, 128, 0x1234},
		{"linux", "64240_2-4-8-1-3_1460_7", winWithTS, 64, 0x1234},
		{"macos", "65535_2-1-3-1-1-8-4-0-0_1460_6", winWithTS, 64, 0},
		{"ios", "65535_2-1-3-1-1-8-4-0-0_1460_6", winWithTS, 64, 0},
		{"android", "65535_2-4-8-1-3_1460_8", winWithTS, 64, 0x1234},
	} {
		t.Run(tc.os, func(t *testing.T) {
			in := testSyn(false, 0x02, tc.in...)
			out, err := rewriteSyn(in, synTargets[tc.os], id)
			if err != nil {
				t.Fatal(err)
			}
			ja4t, ttl, gotID, flags := synJA4T(t, out)
			if ja4t != tc.ja4t || ttl != tc.ttl || gotID != tc.id || flags != 0x02 {
				t.Errorf("got %s TTL %d ID %#x flags %#x, want %s TTL %d ID %#x", ja4t, ttl, gotID, flags, tc.ja4t, tc.ttl, tc.id)
			}
			if out[6] != 0x40 || out[7] != 0 {
				t.Errorf("flags and fragment offset %#x %#x, want DF only", out[6], out[7])
			}
			checkSums(t, out)
			if tc.os != "windows" {
				opts, _ := parseSynOptions(out[40:])
				if string(opts.ts) != string(optTS) {
					t.Errorf("timestamps %x, want the kernel's %x", opts.ts, optTS)
				}
			}
			// the ports, sequence and addresses are the kernel's (the data offset follows the options)
			if string(out[20:32]) != string(in[20:32]) || string(out[12:20]) != string(in[12:20]) {
				t.Errorf("ports, sequence or addresses changed")
			}
		})
	}
}

func TestRewriteSynZeroIPID(t *testing.T) {
	in := testSyn(false, 0x02, winWithTS...)
	binary.BigEndian.PutUint16(in[4:6], 0)
	out, err := rewriteSyn(in, synTargets["linux"], func() uint16 { return 0x0bad })
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(out[4:6]); got != 0x0bad {
		t.Errorf("IP ID %#x, want a non-zero one for Linux", got)
	}
	checkSums(t, out)
	for i := 0; i < 1000; i++ {
		if synIPID() == 0 {
			t.Fatal("synIPID gave 0")
		}
	}
}

func TestRewriteSynIPv6(t *testing.T) {
	out, err := rewriteSyn(testSyn(true, 0x02, winWithTS...), synTargets["linux"], synIPID)
	if err != nil {
		t.Fatal(err)
	}
	ja4t, ttl, _, _ := synJA4T(t, out)
	if ja4t != "64240_2-4-8-1-3_1460_7" || ttl != 64 {
		t.Errorf("got %s hop limit %d", ja4t, ttl)
	}
	if got := int(binary.BigEndian.Uint16(out[4:6])); got != len(out)-40 {
		t.Errorf("payload length %d, packet %d", got, len(out))
	}
	checkSums(t, out)
}

func TestRewriteSynECN(t *testing.T) {
	in := testSyn(false, 0xc2, winWithTS...) // ECE, CWR
	in[20+12] |= 0x01                        // AE
	out, err := rewriteSyn(in, synTargets["linux"], synIPID)
	if err != nil {
		t.Fatal(err)
	}
	if out[20+13] != 0x02 || out[20+12]&0x0f != 0 {
		t.Errorf("Linux: flags %#x, AE %#x; want the ECN setup removed", out[20+13], out[20+12]&0x0f)
	}
	out, err = rewriteSyn(in, synTargets["macos"], synIPID)
	if err != nil {
		t.Fatal(err)
	}
	if out[20+13] != 0xc2 {
		t.Errorf("macOS: flags %#x; want the kernel's ECN setup kept", out[20+13])
	}
	checkSums(t, out)
}

func TestRewriteSynLoopbackMSS(t *testing.T) {
	opts := cat([]byte{2, 4, 0xff, 0xd7}, []byte{1}, optWS8, []byte{1, 1}, optSACK, optTS, []byte{1, 1}) // MSS 65495
	out, err := rewriteSyn(testSyn(false, 0x02, opts...), synTargets["linux"], synIPID)
	if err != nil {
		t.Fatal(err)
	}
	if ja4t, _, _, _ := synJA4T(t, out); ja4t != "65495_2-4-8-1-3_65495_7" {
		t.Errorf("got %s, want the largest multiple of the MSS", ja4t)
	}
}

func TestRewriteSynRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, os, want string
		pkt            []byte
	}{
		{"timestamps missing", "linux", "no TCP timestamps", testSyn(false, 0x02, winNoTS...)},
		{"timestamps present", "windows", "sent TCP timestamps", testSyn(false, 0x02, winWithTS...)},
		{"window scale low", "macos", "window scale 4 is below the 6",
			testSyn(false, 0x02, cat(optMSS, []byte{1, 3, 3, 4, 1, 1}, optSACK, optTS, []byte{1, 1})...)},
		{"no window scale", "windows", "no window scale", testSyn(false, 0x02, cat(optMSS, []byte{1, 1}, optSACK)...)},
		{"no SACK", "windows", "does not permit SACK", testSyn(false, 0x02, cat(optMSS, []byte{1}, optWS8)...)},
		{"no MSS", "windows", "no MSS", testSyn(false, 0x02, cat([]byte{1, 1, 1, 1}, optWS8, []byte{1}, optSACK, []byte{1, 1})...)},
		{"unknown option", "windows", "option 30", testSyn(false, 0x02, cat(winNoTS, []byte{30, 4, 0, 0})...)},
		{"malformed option", "windows", "malformed option", testSyn(false, 0x02, cat(winNoTS, []byte{1, 1, 8, 12})...)},
		{"SYN-ACK", "windows", "not a SYN", testSyn(false, 0x12, winNoTS...)},
		{"data", "windows", "carries 4 bytes", append(testSyn(false, 0x02, winNoTS...), 1, 2, 3, 4)},
		{"not TCP", "windows", "protocol 17", func() []byte { p := testSyn(false, 0x02, winNoTS...); p[9] = 17; return p }()},
		{"IPv6 extension", "windows", "extension headers", func() []byte { p := testSyn(true, 0x02, winNoTS...); p[6] = 0; return p }()},
		{"short", "windows", "is not a SYN", []byte{0x45, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := tc.pkt
			if tc.name == "data" { // the total length says the 4 bytes are there
				binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
			}
			_, err := rewriteSyn(pkt, synTargets[tc.os], synIPID)
			var se *synError
			if !errors.As(err, &se) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a synError with %q", err, tc.want)
			}
		})
	}
}

func TestSynTargetFrom(t *testing.T) {
	if got, err := synTargetFrom([]byte(`{}`)); got != nil || err != nil {
		t.Errorf("no tcpSyn: %v %v", got, err)
	}
	if got, err := synTargetFrom([]byte(`{"tcpSyn":"macOS"}`)); err != nil || got.os != "macos" {
		t.Errorf("macOS: %v %v", got, err)
	}
	if _, err := synTargetFrom([]byte(`{"tcpSyn":"bsd"}`)); err == nil || !strings.Contains(err.Error(), "unknown OS") {
		t.Errorf("bsd: %v", err)
	}
	// only A-Z are lowered, as in Python and Node.js: strings.ToLower makes U+0130 an "i"
	if _, err := synTargetFrom([]byte(`{"tcpSyn":"WİNDOWS"}`)); err == nil || !strings.Contains(err.Error(), "unknown OS") {
		t.Errorf("WİNDOWS: %v", err)
	}
}

// the layouts are those of tamamo/_tcpfp.py TCP_SIGNATURES, and fit in the TCP header
func TestSynTargetLayouts(t *testing.T) {
	want := map[string]string{"windows": "2-1-3-1-1-4", "macos": "2-1-3-1-1-8-4-0-0", "ios": "2-1-3-1-1-8-4-0-0",
		"linux": "2-4-8-1-3", "android": "2-4-8-1-3"}
	for name, target := range synTargets {
		var kinds []string
		for _, k := range target.layout {
			kinds = append(kinds, fmt.Sprint(k))
		}
		if got := strings.Join(kinds, "-"); got != want[name] || target.os != name {
			t.Errorf("%s: layout %s, want %s", name, got, want[name])
		}
		if target.wscale > 8 {
			t.Errorf("%s: window scale %d is above the 8 of Windows", name, target.wscale)
		}
	}
}

func TestSessionSynFrom(t *testing.T) {
	if s, err := sessionSynFrom([]byte(`{}`), nil); s != nil || err != nil {
		t.Errorf("no tcpSyn: %v %v", s, err)
	}
	proxyUrl := "http://127.0.0.1:1"
	if _, err := sessionSynFrom([]byte(`{"tcpSyn":"linux"}`), &proxyUrl); !errors.Is(err, errSynProxy) {
		t.Errorf("with a proxy: %v", err)
	}
	if _, _, err := transportDialOptions(proxyUrl, nil, 1000, nil, false, &helloSink{}, nil, &tcpSyn{target: synTargets["linux"]}); !errors.Is(err, errSynProxy) {
		t.Errorf("transportDialOptions with a proxy: %v", err)
	}
}

// fakeAttempt: a synAttempt without a driver.
type fakeAttempt struct {
	port     int
	dst      netip.AddrPort
	sent     bool
	released bool
}

func (a *fakeAttempt) release()               { a.released = true }
func (a *fakeAttempt) localPort() int         { return a.port }
func (a *fakeAttempt) remote() netip.AddrPort { return a.dst }
func (a *fakeAttempt) rewritten() bool        { return a.sent }

// connAddrs: conn's local port and remote address, as an attempt has them.
func connAddrs(conn net.Conn) (int, netip.AddrPort) {
	dst := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	return conn.LocalAddr().(*net.TCPAddr).Port, netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
}

// loopbackConn: a connection to a listener that accepts and holds it.
func loopbackConn(t *testing.T) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			t.Cleanup(func() { c.Close() })
		}
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestSynDialFinish(t *testing.T) {
	start := func(a *fakeAttempt) func() (synAttempt, error) { return func() (synAttempt, error) { return a, nil } }

	conn := loopbackConn(t)
	port, dst := connAddrs(conn)
	sd := &synDial{}
	other, mine := &fakeAttempt{port: port + 1, dst: dst, sent: true}, &fakeAttempt{port: port, dst: dst, sent: true}
	sd.add(start(other))
	sd.add(start(mine))
	if got, err := sd.finish(conn, nil, "tcp4", "a.test:443"); got != conn || err != nil {
		t.Errorf("rewritten: %v %v", got, err)
	}
	if !other.released || !mine.released {
		t.Error("attempts not released")
	}
	if err := sd.add(start(&fakeAttempt{})); err == nil || !strings.Contains(err.Error(), "after its dial ended") {
		t.Errorf("a late attempt: %v", err)
	}

	// the connection's own SYN was not rewritten (another attempt's was): refused, closed
	conn = loopbackConn(t)
	port, dst = connAddrs(conn)
	sd = &synDial{}
	sd.add(start(&fakeAttempt{port: port, dst: dst}))
	sd.add(start(&fakeAttempt{port: port + 1, dst: dst, sent: true}))
	_, err := sd.finish(conn, nil, "tcp4", "a.test:443")
	var se *synError
	if !errors.As(err, &se) || !strings.Contains(err.Error(), "did not pass through the filter driver") {
		t.Errorf("not rewritten: %v", err)
	}
	if _, werr := conn.Write([]byte("x")); werr == nil {
		t.Error("the refused connection is still open")
	}

	// an attempt to another address (Happy Eyeballs) from the same local port whose SYN
	// was rewritten is not the connection's: refused
	conn = loopbackConn(t)
	port, dst = connAddrs(conn)
	elsewhere := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), dst.Port())
	sd = &synDial{}
	sd.add(start(&fakeAttempt{port: port, dst: dst}))
	sd.add(start(&fakeAttempt{port: port, dst: elsewhere, sent: true}))
	if _, err := sd.finish(conn, nil, "tcp4", "a.test:443"); !errors.As(err, &se) ||
		!strings.Contains(err.Error(), "did not pass through the filter driver") {
		t.Errorf("another address's attempt from the same port: %v", err)
	}

	// a rewrite failure wins over the dial's own error
	sd = &synDial{}
	sd.add(start(&fakeAttempt{}))
	sd.fail(synErrorf("WinDivertSend: test"))
	sd.fail(synErrorf("a second failure"))
	if _, err := sd.finish(nil, errors.New("operation aborted"), "tcp4", "a.test:443"); err == nil || !strings.Contains(err.Error(), "WinDivertSend: test") {
		t.Errorf("failed rewrite: %v", err)
	}

	// a dial error without a rewrite failure is the dial's
	sd = &synDial{}
	dialErr := errors.New("connection refused")
	if _, err := sd.finish(nil, dialErr, "tcp4", "a.test:443"); err != dialErr {
		t.Errorf("dial error: %v", err)
	}
}

// fail does not wait for mu, which add holds while divert waits for a handle: fail runs
// on a handle's run goroutine, and every SYN to its address waits meanwhile.
func TestSynDialFailWithoutMu(t *testing.T) {
	sd := &synDial{}
	sd.mu.Lock()
	done := make(chan struct{})
	go func() {
		sd.fail(synErrorf("WinDivertSend: test"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		sd.mu.Unlock()
		<-done
		t.Fatal("fail waited for mu")
	}
	sd.mu.Unlock()
	if err := sd.failure(); err == nil || !strings.Contains(err.Error(), "WinDivertSend: test") {
		t.Errorf("failure: %v", err)
	}
}
