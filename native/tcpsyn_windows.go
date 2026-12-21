//go:build windows

package native

// tcp_syn on Windows: WinDivert 2.2 (https://reqrypt.org/windivert.html, LGPL-3.0) takes
// the SYN of a connection that tcp_syn dials and sends it again as the target's. tamamo
// does not ship WinDivert: TAMAMO_WINDIVERT names its WinDivert.dll (or the directory
// with it and WinDivert64.sys), and the process must run as administrator, which the
// driver needs. Windows loads the driver on first use and keeps it until the next
// restart (or "sc stop WinDivert").
//
// A WinDivert handle diverts only the outbound SYNs to one address (ip:port), and only
// while a dial to it runs: the dials to one address share it, and each SYN goes to the
// attempt whose socket has its source port. A SYN of another program to that address
// is sent on unchanged.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	winDivertLayerNetwork  = 0
	winDivertFlagSniff     = 0x1
	winDivertShutdownRecv  = 0x1
	winDivertParamMajor    = 3
	winDivertAddressSize   = 80
	winDivertPriority      = 1000 // before a lower one (WinDivert: -30000 to 30000)
	winDivertInvalidHandle = ^uintptr(0)

	sockIPProtoIP       = 0
	sockIPTTL           = 4
	sockIPProtoIPv6     = 41
	sockIPv6UnicastHops = 4
	sockIPProtoTCP      = 6
	sockTCPTimestamps   = 10 // Windows 10 1607 and later

	errWinDivertNoData = syscall.Errno(232) // ERROR_NO_DATA: shut down, queue empty
)

// winDivertAPI: the functions of a loaded WinDivert.dll.
type winDivertAPI struct {
	open, recv, send, shutdown, close, checksums, getParam *syscall.Proc
}

var winDivertLoad struct {
	sync.Mutex
	api *winDivertAPI
}

// loadWinDivert: the WinDivert.dll of TAMAMO_WINDIVERT, loaded once (a failure is retried).
func loadWinDivert() (*winDivertAPI, error) {
	winDivertLoad.Lock()
	defer winDivertLoad.Unlock()
	if winDivertLoad.api != nil {
		return winDivertLoad.api, nil
	}
	path := os.Getenv("TAMAMO_WINDIVERT")
	if path == "" {
		return nil, synErrorf("set TAMAMO_WINDIVERT to the WinDivert.dll of WinDivert 2.2 (WinDivert64.sys next to it); " +
			"see docs/tcp-syn.md")
	}
	if !filepath.IsAbs(path) {
		return nil, synErrorf("TAMAMO_WINDIVERT must be an absolute path, not %q", path)
	}
	if info, err := os.Stat(path); err != nil {
		return nil, synErrorf("TAMAMO_WINDIVERT: %v", err)
	} else if info.IsDir() {
		path = filepath.Join(path, "WinDivert.dll")
	}
	dll, err := syscall.LoadDLL(path)
	if err != nil {
		return nil, synErrorf("loading %s: %v", path, err)
	}
	api := &winDivertAPI{}
	for name, proc := range map[string]**syscall.Proc{
		"WinDivertOpen": &api.open, "WinDivertRecv": &api.recv, "WinDivertSend": &api.send,
		"WinDivertShutdown": &api.shutdown, "WinDivertClose": &api.close,
		"WinDivertHelperCalcChecksums": &api.checksums, "WinDivertGetParam": &api.getParam,
	} {
		if *proc, err = dll.FindProc(name); err != nil {
			dll.Release()
			return nil, synErrorf("%s is not WinDivert 2: %v", path, err)
		}
	}
	winDivertLoad.api = api
	return api, nil
}

// openHandle: a handle for filter at the network layer.
func (w *winDivertAPI) openHandle(filter string, priority int16, flags uint64) (uintptr, error) {
	f, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	h, _, callErr := w.open.Call(uintptr(unsafe.Pointer(f)), winDivertLayerNetwork, uintptr(uint16(priority)), uintptr(flags))
	runtime.KeepAlive(f)
	if h == winDivertInvalidHandle {
		return 0, winDivertOpenError(callErr)
	}
	var major uint64
	if ok, _, _ := w.getParam.Call(h, winDivertParamMajor, uintptr(unsafe.Pointer(&major))); ok == 0 || major != 2 {
		w.close.Call(h)
		return 0, synErrorf("the loaded WinDivert driver is version %d, not 2", major)
	}
	return h, nil
}

func winDivertOpenError(err error) error {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return synErrorf("WinDivertOpen: %v", err)
	}
	switch errno {
	case 2:
		return synErrorf("WinDivertOpen: WinDivert64.sys is not next to WinDivert.dll")
	case 5:
		return synErrorf("WinDivertOpen: access denied; the driver needs a process that runs as administrator")
	case 87:
		return synErrorf("WinDivertOpen: the filter was refused (%v)", errno)
	case 577:
		return synErrorf("WinDivertOpen: WinDivert64.sys has no valid signature")
	case 654:
		return synErrorf("WinDivertOpen: another version of the WinDivert driver is loaded; stop it (sc stop WinDivert) or use that version")
	case 1275:
		return synErrorf("WinDivertOpen: the driver is blocked, by security software or the vulnerable driver blocklist")
	case 1753:
		return synErrorf("WinDivertOpen: the Base Filtering Engine service is not running")
	}
	return synErrorf("WinDivertOpen: %v", errno)
}

func (w *winDivertAPI) recvPacket(h uintptr, buf []byte, addr *[winDivertAddressSize]byte) (int, error) {
	var n uint32
	ok, _, err := w.recv.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return 0, err
	}
	return int(n), nil
}

func (w *winDivertAPI) sendPacket(h uintptr, pkt []byte, addr *[winDivertAddressSize]byte) error {
	ok, _, err := w.send.Call(h, uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), 0, uintptr(unsafe.Pointer(addr)))
	if ok == 0 {
		return synErrorf("WinDivertSend: %v", err)
	}
	return nil
}

// checksum: pkt's checksums, and the address's flags that say they are valid.
func (w *winDivertAPI) checksum(pkt []byte, addr *[winDivertAddressSize]byte) error {
	ok, _, err := w.checksums.Call(uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)), uintptr(unsafe.Pointer(addr)), 0)
	if ok == 0 {
		return synErrorf("WinDivertHelperCalcChecksums: %v", err)
	}
	return nil
}

// synDivert: one handle, the SYNs to one address, shared by the attempts that dial it.
type synDivert struct {
	key      string
	h        uintptr
	attempts map[*winSynAttempt]struct{} // under synDiverts
	done     chan struct{}
}

var synDiverts = struct {
	sync.Mutex
	m map[string]*synDivert
}{m: map[string]*synDivert{}}

// winSynAttempt: one socket that tcp_syn dials.
type winSynAttempt struct {
	api    *winDivertAPI
	sock   syscall.Handle
	target synTarget
	dial   *synDial
	div    *synDivert
	port   atomic.Int32
	sent   atomic.Bool
}

func synFilter(dst netip.AddrPort) string {
	ip := "ip"
	if dst.Addr().Is6() {
		ip = "ipv6"
	}
	return fmt.Sprintf("outbound and tcp.Syn and !tcp.Ack and %s.DstAddr == %s and tcp.DstPort == %d", ip, dst.Addr(), dst.Port())
}

// divert: a's SYN taken by the handle of dst (opened by the first attempt to dst).
func (a *winSynAttempt) divert(dst netip.AddrPort) error {
	key := dst.String()
	synDiverts.Lock()
	defer synDiverts.Unlock()
	d := synDiverts.m[key]
	if d == nil {
		h, err := a.api.openHandle(synFilter(dst), winDivertPriority, 0)
		if err != nil {
			return err
		}
		d = &synDivert{key: key, h: h, attempts: map[*winSynAttempt]struct{}{}, done: make(chan struct{})}
		synDiverts.m[key] = d
		go d.run(a.api)
	}
	d.attempts[a] = struct{}{}
	a.div = d
	return nil
}

// release: a's dial has ended; the last attempt to an address closes its handle.
func (a *winSynAttempt) release() {
	synDiverts.Lock()
	d := a.div
	if d == nil {
		synDiverts.Unlock()
		return
	}
	a.div = nil
	delete(d.attempts, a)
	last := len(d.attempts) == 0 && synDiverts.m[d.key] == d
	if last {
		delete(synDiverts.m, d.key)
	}
	synDiverts.Unlock()
	if last {
		// the SYNs already queued are still received (and sent on unchanged); then
		// WinDivertRecv says ERROR_NO_DATA
		a.api.shutdown.Call(d.h, winDivertShutdownRecv)
		<-d.done
		a.api.close.Call(d.h)
	}
}

// localPort: the socket's port, kept once known. The first SYN of the address asks
// every attempt, so the port is read while the socket is open (a closed socket's
// handle could be another socket's by now).
func (a *winSynAttempt) localPort() int {
	if p := a.port.Load(); p != 0 {
		return int(p)
	}
	sa, err := syscall.Getsockname(a.sock)
	if err != nil {
		return 0
	}
	port := 0
	switch s := sa.(type) {
	case *syscall.SockaddrInet4:
		port = s.Port
	case *syscall.SockaddrInet6:
		port = s.Port
	}
	if port != 0 {
		a.port.Store(int32(port))
	}
	return port
}

func (a *winSynAttempt) rewritten() bool { return a.sent.Load() }

// fail: a's SYN cannot go out as the target's: the dial reports err, and its connect
// is cancelled rather than left to time out.
func (a *winSynAttempt) fail(err error) {
	a.dial.fail(err)
	syscall.CancelIoEx(a.sock, nil)
}

func (d *synDivert) run(api *winDivertAPI) {
	defer close(d.done)
	buf := make([]byte, 65535)
	addr := new([winDivertAddressSize]byte)
	for {
		n, err := api.recvPacket(d.h, buf, addr)
		if err != nil {
			if !errors.Is(err, errWinDivertNoData) {
				// the handle broke: no SYN of these attempts would go out
				synDiverts.Lock()
				for a := range d.attempts {
					go a.fail(synErrorf("WinDivertRecv: %v", err))
				}
				synDiverts.Unlock()
			}
			return
		}
		pkt := buf[:n]
		a := d.owner(pkt)
		if a == nil {
			api.sendPacket(d.h, pkt, addr) // another program's SYN, or a closed attempt's
			continue
		}
		out, err := rewriteSyn(pkt, a.target, synIPID)
		if err == nil {
			err = api.checksum(out, addr)
		}
		if err == nil {
			err = api.sendPacket(d.h, out, addr)
		}
		if err != nil {
			a.fail(err) // the SYN is dropped
			continue
		}
		a.sent.Store(true)
	}
}

// owner: the attempt whose socket sent pkt (nil: none).
func (d *synDivert) owner(pkt []byte) *winSynAttempt {
	ipLen := 40
	if pkt[0]>>4 == 4 {
		ipLen = int(pkt[0]&0x0f) * 4
	}
	if len(pkt) < ipLen+20 {
		return nil
	}
	port := int(binary.BigEndian.Uint16(pkt[ipLen : ipLen+2]))
	synDiverts.Lock()
	defer synDiverts.Unlock()
	var found *winSynAttempt
	for a := range d.attempts {
		if a.localPort() == port && found == nil {
			found = a
		}
	}
	return found
}

// setSynSockopts: the TTL of every packet of sock and its TCP timestamps, as t's.
func setSynSockopts(sock syscall.Handle, t synTarget, v4 bool) error {
	if v4 {
		if err := syscall.SetsockoptInt(sock, sockIPProtoIP, sockIPTTL, int(t.ttl)); err != nil {
			return synErrorf("IP_TTL: %v", err)
		}
	} else if err := syscall.SetsockoptInt(sock, sockIPProtoIPv6, sockIPv6UnicastHops, int(t.ttl)); err != nil {
		return synErrorf("IPV6_UNICAST_HOPS: %v", err)
	}
	ts := 0
	if t.timestamps {
		ts = 1
	}
	if err := syscall.SetsockoptInt(sock, sockIPProtoTCP, sockTCPTimestamps, ts); err != nil {
		return synErrorf("TCP_TIMESTAMPS (Windows 10 1607 or later): %v", err)
	}
	return nil
}

// control: net.Dialer.ControlContext of a tcp_syn dial, for each socket it connects.
func (s *tcpSyn) control(ctx context.Context, network, address string, c syscall.RawConn) error {
	sd, _ := ctx.Value(synDialKey{}).(*synDial)
	if sd == nil {
		return synErrorf("a connection outside the session's dialer")
	}
	api, err := loadWinDivert()
	if err != nil {
		return err
	}
	dst, err := netip.ParseAddrPort(address)
	if err != nil {
		return synErrorf("the address %q: %v", address, err)
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap().WithZone(""), dst.Port())
	var sock syscall.Handle
	var optErr error
	if err := c.Control(func(fd uintptr) {
		sock = syscall.Handle(fd)
		optErr = setSynSockopts(sock, s.target, dst.Addr().Is4())
	}); err != nil {
		return err
	}
	if optErr != nil {
		return optErr
	}
	return sd.add(func() (synAttempt, error) {
		a := &winSynAttempt{api: api, sock: sock, target: s.target, dial: sd}
		if err := a.divert(dst); err != nil {
			return nil, err
		}
		return a, nil
	})
}

// synChecked: the targets whose SYN a loopback connection has sent, once per process.
var synChecked sync.Map

// newTcpSyn: tcp_syn for t, after one loopback connection has sent t's SYN (which needs
// the driver, administrator rights and a kernel that sends what t needs).
func newTcpSyn(t synTarget) (*tcpSyn, error) {
	if _, err := loadWinDivert(); err != nil {
		return nil, err
	}
	s := &tcpSyn{target: t}
	if _, ok := synChecked.Load(t.os); ok {
		return s, nil
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	synChecked.Store(t.os, true)
	return s, nil
}

// check: one connection to a loopback listener with s's SYN.
func (s *tcpSyn) check() error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return synErrorf("the loopback check: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	conn, err := s.contextDialer(nil, &net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp4", ln.Addr().String())
	if err != nil {
		var se *synError
		if errors.As(err, &se) {
			return se
		}
		return synErrorf("the loopback check: %v", err)
	}
	conn.Close()
	return nil
}
