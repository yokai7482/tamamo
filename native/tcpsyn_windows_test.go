//go:build windows

package native

// The driver tests need WinDivert 2.2 (TAMAMO_WINDIVERT) and a process that runs as
// administrator; without them they are skipped. A sniffing handle below tcp_syn's
// priority sees each SYN as it leaves, after the rewrite.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestTcpSynSetupErrors(t *testing.T) {
	winDivertLoad.Lock()
	loaded := winDivertLoad.api != nil
	winDivertLoad.Unlock()
	if loaded {
		t.Skip("WinDivert is already loaded in this process")
	}
	for _, tc := range []struct{ env, want string }{
		{"", "set TAMAMO_WINDIVERT"},
		{"WinDivert.dll", "must be an absolute path"},
		{filepath.Join(t.TempDir(), "missing.dll"), "TAMAMO_WINDIVERT: "},
	} {
		t.Setenv("TAMAMO_WINDIVERT", tc.env)
		if _, err := newTcpSyn(synTargets["linux"]); err == nil || !strings.Contains(err.Error(), wantLoadError(tc.want)) {
			t.Errorf("TAMAMO_WINDIVERT=%q: %v, want %q", tc.env, err, wantLoadError(tc.want))
		}
	}
}

func synTestAPI(t *testing.T) *winDivertAPI {
	t.Helper()
	if os.Getenv("TAMAMO_WINDIVERT") == "" {
		t.Skip("TAMAMO_WINDIVERT is not set")
	}
	if strconv.IntSize < 64 {
		t.Skip("tcp_syn refuses a 32-bit program (TestLoadWinDivertRefuses32Bit)")
	}
	api, err := loadWinDivert()
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func skipUnlessAdmin(t *testing.T, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), "access denied") {
		t.Skipf("tcp_syn needs a process that runs as administrator: %v", err)
	}
}

// synSniffer: the SYNs to one port as they leave.
type synSniffer struct {
	pkts  chan []byte
	stale atomic.Int64 // the age of a SYN whose timestamp was a second old or more as it came
}

func sniffSyns(t *testing.T, api *winDivertAPI, port int) *synSniffer {
	t.Helper()
	h, err := api.openHandle(fmt.Sprintf("tcp.Syn and !tcp.Ack and tcp.DstPort == %d", port), -1000, winDivertFlagSniff)
	skipUnlessAdmin(t, err)
	if err != nil {
		t.Fatal(err)
	}
	s := &synSniffer{pkts: make(chan []byte, 1024)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		addr := new([winDivertAddressSize]byte)
		for {
			n, err := api.recvPacket(h, buf, addr)
			if err != nil {
				return
			}
			if synStamp(addr) > qpcNow() {
				s.stale.Store(-1)
			} else if age := synAge(addr); age >= time.Second {
				s.stale.Store(int64(age))
			}
			select {
			case s.pkts <- append([]byte(nil), buf[:n]...):
			default:
			}
		}
	}()
	t.Cleanup(func() {
		api.shutdown.Call(h, winDivertShutdownRecv)
		<-done
		api.close.Call(h)
		// forward judges SYNs by these timestamps: they must be QueryPerformanceCounter readings
		if age := s.stale.Load(); age < 0 {
			t.Error("a SYN came before its timestamp: not the clock of synAge")
		} else if age > 0 {
			t.Errorf("a SYN came %v after its timestamp: not the clock of synAge", time.Duration(age))
		}
	})
	return s
}

// The driver's timestamp is when it took a SYN, not when WinDivertRecv reads it: a SYN
// left in a handle's queue for about 200 ms is at least 150 ms old as it is read, and
// younger than the queue time, after which the driver would have dropped it. 50 ms on
// each side for a coarse clock and a busy host.
func TestSynAgeOfQueuedSyn(t *testing.T) {
	api := synTestAPI(t)
	ln := echoListener(t, "tcp4", "127.0.0.1:0")
	dst := netip.MustParseAddrPort(ln.Addr().String())
	h, err := synOpen(api, dst)
	skipUnlessAdmin(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close.Call(h)
	// a SYN that does not come leaves the read with an error, not waiting
	stop := time.AfterFunc(10*time.Second, func() { api.shutdown.Call(h, winDivertShutdownRecv) })
	defer stop.Stop()
	connecting := make(chan struct{})
	dialed := make(chan error, 1)
	go func() {
		// Control runs just before the connect that sends the SYN
		d := &net.Dialer{Timeout: 5 * time.Second, Control: func(string, string, syscall.RawConn) error {
			close(connecting)
			return nil
		}}
		conn, err := d.Dial("tcp4", dst.String())
		if err == nil {
			conn.Close()
		}
		dialed <- err
	}()
	select {
	case <-connecting:
	case err := <-dialed:
		t.Fatalf("the dial ended before its connect: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	buf := make([]byte, 65535)
	addr := new([winDivertAddressSize]byte)
	n, err := api.recvPacket(h, buf, addr)
	if err != nil {
		t.Fatalf("no SYN read: %v", err)
	}
	if age := synAge(addr); age < 150*time.Millisecond || age >= synQueueTime {
		t.Errorf("a SYN left in the queue for about 200 ms: %v old as it was read", age)
	}
	if err := api.sendPacket(h, buf[:n], addr); err != nil {
		t.Fatal(err)
	}
	if err := <-dialed; err != nil {
		t.Errorf("the dial of the SYN sent on: %v", err)
	}
}

func (s *synSniffer) next(t *testing.T) []byte {
	t.Helper()
	select {
	case p := <-s.pkts:
		return p
	case <-time.After(5 * time.Second):
		t.Fatal("no SYN left")
		return nil
	}
}

// echoListener: a listener that sends back what it reads.
func echoListener(t *testing.T, network, address string) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		t.Skipf("%s %s: %v", network, address, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	return ln
}

// checkSyn: pkt is the SYN of target t from port.
func checkSyn(t *testing.T, pkt []byte, target synTarget, port int) {
	t.Helper()
	ja4t, ttl, id, flags := synJA4T(t, pkt)
	parts := strings.Split(ja4t, "_")
	ipLen := 20
	if pkt[0]>>4 == 6 {
		ipLen = 40
	}
	if got := int(pkt[ipLen])<<8 | int(pkt[ipLen+1]); got != port {
		t.Errorf("SYN from port %d, the connection's is %d", got, port)
	}
	var kinds []string
	for _, k := range target.layout {
		kinds = append(kinds, strconv.Itoa(int(k)))
	}
	if parts[1] != strings.Join(kinds, "-") || parts[3] != strconv.Itoa(int(target.wscale)) || ttl != int(target.ttl) {
		t.Errorf("%s: JA4T %s TTL %d, want layout %s, window scale %d, TTL %d", target.os, ja4t, ttl, strings.Join(kinds, "-"), target.wscale, target.ttl)
	}
	window, _ := strconv.Atoi(parts[0])
	mss, _ := strconv.Atoi(parts[2])
	switch target.window {
	case synWindowMSS:
		if mss == 0 || window%mss != 0 || window+mss <= 65535 {
			t.Errorf("%s: window %d is not the largest multiple of the MSS %d", target.os, window, mss)
		}
	case synWindowMaximum:
		if window != 65535 {
			t.Errorf("%s: window %d", target.os, window)
		}
	}
	if id >= 0 && (id == 0) != target.ipIDZero {
		t.Errorf("%s: IP ID %#x", target.os, id)
	}
	if !target.keepECN && flags != 0x02 {
		t.Errorf("%s: flags %#x", target.os, flags)
	}
	checkSums(t, pkt)
}

// roundTrip: 1 MB through conn and back.
func roundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	data := make([]byte, 1<<20)
	rand.Read(data)
	errs := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		errs <- err
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("the data came back changed")
	}
}

func TestTcpSynLoopback(t *testing.T) {
	api := synTestAPI(t)
	for _, network := range []struct{ name, address string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		ln := echoListener(t, network.name, network.address)
		sniffer := sniffSyns(t, api, ln.Addr().(*net.TCPAddr).Port)
		for _, osName := range []string{"windows", "linux", "android", "macos", "ios"} {
			t.Run(network.name+"/"+osName, func(t *testing.T) {
				target := synTargets[osName]
				s, err := newTcpSyn(target)
				skipUnlessAdmin(t, err)
				if err != nil {
					t.Fatal(err)
				}
				conn, err := s.contextDialer(nil, &net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), network.name, ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				// the self-test of newTcpSyn connects to a listener of its own, on another port
				checkSyn(t, sniffer.next(t), target, conn.LocalAddr().(*net.TCPAddr).Port)
				roundTrip(t, conn)
			})
		}
	}
}

// Many dials to one address at once share its handle, and each SYN goes to its own.
func TestTcpSynConcurrent(t *testing.T) {
	api := synTestAPI(t)
	ln := echoListener(t, "tcp4", "127.0.0.1:0")
	sniffer := sniffSyns(t, api, ln.Addr().(*net.TCPAddr).Port)
	s, err := newTcpSyn(synTargets["linux"])
	skipUnlessAdmin(t, err)
	if err != nil {
		t.Fatal(err)
	}
	const dials = 32
	var wg sync.WaitGroup
	ports := make(chan int, dials)
	for i := 0; i < dials; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := s.contextDialer(nil, &net.Dialer{Timeout: 10 * time.Second}).DialContext(context.Background(), "tcp4", ln.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			ports <- conn.LocalAddr().(*net.TCPAddr).Port
			conn.Write([]byte("ping"))
			buf := make([]byte, 4)
			io.ReadFull(conn, buf)
			conn.Close()
		}()
	}
	wg.Wait()
	close(ports)
	want := map[int]bool{}
	for p := range ports {
		want[p] = true
	}
	for len(want) > 0 {
		pkt := sniffer.next(t)
		port := int(pkt[20])<<8 | int(pkt[21])
		if !want[port] {
			t.Fatalf("a SYN from port %d, which no dial has", port)
		}
		delete(want, port)
		checkSyn(t, pkt, synTargets["linux"], port)
	}
	synDiverts.Lock()
	open := len(synDiverts.m)
	synDiverts.Unlock()
	if open != 0 {
		t.Errorf("%d handles still open", open)
	}
}

// A SYN to the address from a connection outside tcp_syn, while its handle is open,
// leaves as the kernel sent it.
func TestTcpSynOtherConnections(t *testing.T) {
	api := synTestAPI(t)
	// the handle is held open by an attempt without a socket, as divert() opens it
	ln := echoListener(t, "tcp4", "127.0.0.1:0")
	sniffer := sniffSyns(t, api, ln.Addr().(*net.TCPAddr).Port)
	held := &winSynAttempt{api: api, target: synTargets["macos"], dial: &synDial{}}
	err := held.divert(context.Background(), netip.MustParseAddrPort(ln.Addr().String()))
	skipUnlessAdmin(t, err)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pkt := sniffer.next(t)
	if _, ttl, _, _ := synJA4T(t, pkt); ttl != 128 {
		t.Errorf("the other connection's SYN has TTL %d, not the kernel's 128", ttl)
	}
	roundTrip(t, conn)
}
