//go:build windows

package native

// tcp_syn on Windows: WinDivert 2.2 (https://reqrypt.org/windivert.html, LGPL-3.0) takes
// the SYN of a connection that tcp_syn dials and sends it again as the target's. tamamo
// does not ship WinDivert: TAMAMO_WINDIVERT names its WinDivert.dll (or the directory
// with it and WinDivert64.sys), and the process must run as administrator, which the
// driver needs. Windows loads the driver on first use and keeps it until the next
// restart (or "sc stop WinDivert").
//
// A process that runs as administrator loads these two files, so only administrators
// may be able to change them, their directory or a directory above it; and they stay
// open, sharing neither writes nor deletes, while the process runs.
//
// A WinDivert handle diverts only the outbound SYNs to one address (ip:port), and only
// while a dial to it runs: the dials to one address share it, and each SYN goes to the
// attempt whose socket has its source port (and then its sequence number). A SYN of
// another program to that address is sent on unchanged; a SYN of an attempt whose dial
// has ended is dropped, never sent as this host's.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winDivertLayerNetwork  = 0
	winDivertFlagSniff     = 0x1
	winDivertShutdownRecv  = 0x1
	winDivertParamMajor    = 3
	winDivertAddressSize   = 80
	winDivertPriority      = 1000 // the first process's; the next take 1001, 1002... (WinDivert: -30000 to 30000, higher first)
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
	api   *winDivertAPI
	files [2]windows.Handle // WinDivert.dll and WinDivert64.sys, open until the process ends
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
	if strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, `//`) {
		// a share would get this host's credentials and give the code to load
		return nil, synErrorf(`TAMAMO_WINDIVERT must be on a local drive, not a network or device path (\\...)`)
	}
	if info, err := os.Stat(path); err != nil {
		return nil, synErrorf("TAMAMO_WINDIVERT: %v", withoutPath(err))
	} else if info.IsDir() {
		path = filepath.Join(path, "WinDivert.dll")
	}
	dll, final, err := openPinned(path)
	if err != nil {
		return nil, synErrorf("WinDivert.dll: %v", err)
	}
	sys, _, err := openPinned(filepath.Join(filepath.Dir(final), "WinDivert64.sys"))
	if err != nil {
		windows.CloseHandle(dll)
		return nil, synErrorf("WinDivert64.sys, next to WinDivert.dll: %v", err)
	}
	fail := func(err error) (*winDivertAPI, error) {
		windows.CloseHandle(dll)
		windows.CloseHandle(sys)
		return nil, err
	}
	if err := adminOnly(dll, sys, final); err != nil {
		return fail(err)
	}
	lib, err := syscall.LoadDLL(final)
	if err != nil {
		return fail(synErrorf("loading WinDivert.dll: %v", err))
	}
	api := &winDivertAPI{}
	for name, proc := range map[string]**syscall.Proc{
		"WinDivertOpen": &api.open, "WinDivertRecv": &api.recv, "WinDivertSend": &api.send,
		"WinDivertShutdown": &api.shutdown, "WinDivertClose": &api.close,
		"WinDivertHelperCalcChecksums": &api.checksums, "WinDivertGetParam": &api.getParam,
	} {
		if *proc, err = lib.FindProc(name); err != nil {
			lib.Release()
			return fail(synErrorf("WinDivert.dll is not WinDivert 2: %v", err))
		}
	}
	winDivertLoad.api = api
	winDivertLoad.files = [2]windows.Handle{dll, sys}
	return api, nil
}

// withoutPath: err without the path that os puts in it (a path can hold the user name).
func withoutPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// openPinned: the file at path, open for reading while nobody can write, delete or
// rename it (FILE_SHARE_READ only), and its own path (links and 8.3 names resolved).
func openPinned(path string) (windows.Handle, string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, "", err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0, "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // normalized, with a drive letter
	if err == nil && n >= uint32(len(buf)) {
		err = windows.ERROR_INSUFFICIENT_BUFFER
	}
	if err != nil {
		windows.CloseHandle(h)
		return 0, "", err
	}
	final := windows.UTF16ToString(buf[:n])
	if strings.HasPrefix(final, `\\?\UNC\`) {
		windows.CloseHandle(h)
		return 0, "", errors.New("it is on a network share; use a local drive")
	}
	return h, strings.TrimPrefix(final, `\\?\`), nil
}

// Access rights that an account other than SYSTEM, Administrators and TrustedInstaller
// must not have: on WinDivert's files, to write, delete or rename them; on their
// directory, also to add to it; on a directory above, to rename it or what it holds.
const (
	accessDelete       = 0x00010000
	accessWriteDAC     = 0x00040000
	accessWriteOwner   = 0x00080000
	accessMaximum      = 0x02000000
	accessGenericAll   = 0x10000000
	accessGenericWrite = 0x40000000
	fileWriteData      = 0x0002 // of a directory: add a file
	fileAppendData     = 0x0004 // of a directory: add a directory
	fileDeleteChild    = 0x0040

	unsafeAccess      = accessDelete | accessWriteDAC | accessWriteOwner | accessMaximum | accessGenericAll
	unsafeFileAccess  = unsafeAccess | accessGenericWrite | fileWriteData | fileAppendData
	unsafeDirAccess   = unsafeFileAccess | fileDeleteChild
	unsafeAboveAccess = unsafeAccess | fileDeleteChild

	aceAllowedCompound       = 4
	aceAllowedObject         = 5
	aceDeniedObject          = 6
	aceAllowedCallback       = 9
	aceDeniedCallback        = 10
	aceAllowedCallbackObject = 11
	aceDeniedCallbackObject  = 12
)

const adminOnlyFix = `put WinDivert in a directory that only administrators can change, such as C:\Program Files\WinDivert (see docs/tcp-syn.md)`

// adminOnly: nil when only administrators can change WinDivert.dll (dll, at path),
// WinDivert64.sys (sys), their directory, and each directory above it.
func adminOnly(dll, sys windows.Handle, path string) error {
	const info = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	for _, f := range []struct {
		h    windows.Handle
		name string
	}{{dll, "WinDivert.dll"}, {sys, "WinDivert64.sys"}} {
		sd, err := windows.GetSecurityInfo(f.h, windows.SE_FILE_OBJECT, info)
		if err != nil {
			return synErrorf("the permissions of %s: %v", f.name, err)
		}
		if who := changedBy(sd, unsafeFileAccess); who != "" {
			return synErrorf("%s can be changed by %s; %s", f.name, who, adminOnlyFix)
		}
	}
	dir, mask := filepath.Dir(path), uint32(unsafeDirAccess)
	for up := 0; ; up++ {
		what := "the directory of WinDivert.dll"
		if up > 0 {
			what = fmt.Sprintf("the directory %d level(s) above WinDivert.dll", up)
		}
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info)
		if err != nil {
			return synErrorf("the permissions of %s: %v", what, err)
		}
		if who := changedBy(sd, mask); who != "" {
			return synErrorf("%s can be changed by %s; %s", what, who, adminOnlyFix)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir, mask = parent, unsafeAboveAccess
	}
}

// changedBy: who other than SYSTEM, Administrators and TrustedInstaller owns the object
// of sd or has an access of mask to it ("": nobody).
func changedBy(sd *windows.SECURITY_DESCRIPTOR, mask uint32) string {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "its owner (unknown)"
	}
	if !adminSID(owner) {
		return "its owner, " + accountName(owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return "everyone (it has no access list)"
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Sprintf("an access list entry that cannot be read (%v)", err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue // for what is created in a directory, not the directory
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, aceAllowedCallback:
		case aceAllowedCompound, aceAllowedObject, aceAllowedCallbackObject:
			return fmt.Sprintf("an access list entry of type %d, which tamamo does not read", ace.Header.AceType)
		default:
			continue // denies (only ever less access) and entries that grant nothing
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		// OWNER RIGHTS: what the owner, checked above, may do
		if uint32(ace.Mask)&mask != 0 && !adminSID(sid) && sid.String() != "S-1-3-4" {
			return accountName(sid)
		}
	}
	return ""
}

// adminSID: SYSTEM, Administrators or TrustedInstaller.
func adminSID(sid *windows.SID) bool {
	switch sid.String() {
	case "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
		return true
	}
	return false
}

// accountName: a well-known account by its name; any other one without its name.
func accountName(sid *windows.SID) string {
	if strings.HasPrefix(sid.String(), "S-1-5-21-") {
		return "an account of this computer or its domain that is not Administrators"
	}
	if name, domain, _, err := sid.LookupAccount(""); err == nil && name != "" {
		if domain != "" {
			return domain + `\` + name
		}
		return name
	}
	return sid.String()
}

// winDivertPriorityClaim: the priority of this process's handles, once claimed.
var winDivertPriorityClaim struct {
	sync.Mutex
	priority int16
	mutex    windows.Handle
}

// processPriority: the WinDivert priority of this process's handles. Handles of one
// priority see a packet once between them (WinDivert), so a process takes its own while
// another one with tcp_syn runs: the first free Global\tamamo-windivert-N, a named mutex
// held until the process ends. A SYN that a handle sends on unchanged goes on to the
// handles of lower priority, those of the process that dialed it among them.
func processPriority() (int16, error) {
	c := &winDivertPriorityClaim
	c.Lock()
	defer c.Unlock()
	if c.mutex != 0 {
		return c.priority, nil
	}
	for n := 0; n < 1000; n++ {
		name, err := windows.UTF16PtrFromString(fmt.Sprintf(`Global\tamamo-windivert-%d`, n))
		if err != nil {
			return 0, err
		}
		h, err := windows.CreateMutex(nil, false, name)
		if err == nil {
			c.mutex, c.priority = h, int16(winDivertPriority+n)
			return c.priority, nil
		}
		if h != 0 {
			windows.CloseHandle(h)
		}
		// held by another process (of another account: access denied)
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, synErrorf("the WinDivert priority of this process: %v", err)
		}
	}
	return 0, synErrorf("no free WinDivert priority: 1000 processes use tcp_syn")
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
// An attempt stays in attempts after its dial has ended (released) until the handle
// closes, so that a SYN of it that the handle takes late is dropped.
type synDivert struct {
	key      string
	h        uintptr
	api      *winDivertAPI
	attempts map[*winSynAttempt]struct{} // under synDiverts
	live     int                         // attempts not released, under synDiverts
	closing  bool                        // under synDiverts: no new attempts; they wait for closed
	done     chan struct{}               // run has returned
	closed   chan struct{}               // the handle is closed and out of synDiverts
}

var synDiverts = struct {
	sync.Mutex
	m map[string]*synDivert
}{m: map[string]*synDivert{}}

// winSynAttempt: one socket that tcp_syn dials.
type winSynAttempt struct {
	api      *winDivertAPI
	conn     syscall.RawConn // the socket, through Control: only while it is open
	target   synTarget
	dial     *synDial
	div      *synDivert
	released atomic.Bool // its dial has ended
	port     atomic.Int32
	seq      uint32 // the sequence number of its SYN, once seqKnown (under synDiverts)
	seqKnown bool
	sent     atomic.Bool
}

func synFilter(dst netip.AddrPort) string {
	ip := "ip"
	if dst.Addr().Is6() {
		ip = "ipv6"
	}
	return fmt.Sprintf("outbound and tcp.Syn and !tcp.Ack and %s.DstAddr == %s and tcp.DstPort == %d", ip, dst.Addr(), dst.Port())
}

// divert: a's SYN taken by the handle of dst, opened by the first attempt to dst. While
// the last handle of dst closes, a waits for it: two handles of one priority and one
// filter would take each other's SYNs.
func (a *winSynAttempt) divert(dst netip.AddrPort) error {
	key := dst.String()
	synDiverts.Lock()
	defer synDiverts.Unlock()
	for {
		d := synDiverts.m[key]
		if d == nil {
			break
		}
		if !d.closing {
			d.attempts[a] = struct{}{}
			d.live++
			a.div = d
			return nil
		}
		closed := d.closed
		synDiverts.Unlock()
		<-closed
		synDiverts.Lock()
	}
	priority, err := processPriority()
	if err != nil {
		return err
	}
	h, err := a.api.openHandle(synFilter(dst), priority, 0)
	if err != nil {
		return err
	}
	d := &synDivert{key: key, h: h, api: a.api, attempts: map[*winSynAttempt]struct{}{a: {}}, live: 1,
		done: make(chan struct{}), closed: make(chan struct{})}
	synDiverts.m[key] = d
	a.div = d
	go d.run()
	return nil
}

// release: a's dial has ended; the last attempt to an address closes its handle.
func (a *winSynAttempt) release() {
	a.localPort() // the port of a socket still open (the dial's connection), for finish
	synDiverts.Lock()
	d := a.div
	if d == nil || a.released.Load() {
		synDiverts.Unlock()
		return
	}
	a.released.Store(true)
	d.live--
	last := d.live == 0 && !d.closing
	if last {
		d.closing = true
	}
	synDiverts.Unlock()
	if last {
		d.close()
	}
}

// close: the handle, once run has taken the SYNs already queued (after WinDivertShutdown
// WinDivertRecv says ERROR_NO_DATA); then the attempts waiting for it go on.
func (d *synDivert) close() {
	if ok, _, _ := d.api.shutdown.Call(d.h, winDivertShutdownRecv); ok != 0 {
		<-d.done
	} else {
		// it fails only for a handle that is not valid, whose WinDivertRecv fails too
		select {
		case <-d.done:
		case <-time.After(5 * time.Second):
		}
	}
	d.api.close.Call(d.h)
	synDiverts.Lock()
	if synDiverts.m[d.key] == d {
		delete(synDiverts.m, d.key)
	}
	synDiverts.Unlock()
	close(d.closed)
}

// broke: WinDivertRecv failed on its own (not after WinDivertShutdown). No SYN of the
// attempts would go out, and every SYN to the address would wait in the handle: the
// attempts fail and the handle closes now.
func (d *synDivert) broke(err error) {
	synDiverts.Lock()
	defer synDiverts.Unlock()
	if d.closing {
		return
	}
	d.closing = true
	for a := range d.attempts {
		if !a.released.Load() {
			go a.fail(synErrorf("WinDivertRecv: %v", err))
		}
	}
	go d.close()
}

// localPort: the socket's port, kept once known (0: not known, and the socket closed).
func (a *winSynAttempt) localPort() int {
	if p := a.port.Load(); p != 0 {
		return int(p)
	}
	if a.conn == nil {
		return 0
	}
	port := 0
	// Control runs only while the socket is open, and keeps it open meanwhile: never
	// on a handle number that another socket has by now
	a.conn.Control(func(fd uintptr) {
		sa, err := syscall.Getsockname(syscall.Handle(fd))
		if err != nil {
			return
		}
		switch s := sa.(type) {
		case *syscall.SockaddrInet4:
			port = s.Port
		case *syscall.SockaddrInet6:
			port = s.Port
		}
	})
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
	if a.conn != nil {
		a.conn.Control(func(fd uintptr) { syscall.CancelIoEx(syscall.Handle(fd), nil) })
	}
}

func (d *synDivert) run() {
	defer close(d.done)
	buf := make([]byte, 65535)
	addr := new([winDivertAddressSize]byte)
	for {
		n, err := d.api.recvPacket(d.h, buf, addr)
		if err != nil {
			if !errors.Is(err, errWinDivertNoData) {
				d.broke(err)
			}
			return
		}
		pkt := buf[:n]
		a := d.owner(pkt)
		if a == nil {
			d.api.sendPacket(d.h, pkt, addr) // another program's SYN
			continue
		}
		if a.released.Load() {
			continue // a SYN of a dial that has ended: dropped
		}
		out, err := rewriteSyn(pkt, a.target, synIPID)
		if err == nil {
			err = d.api.checksum(out, addr)
		}
		if err == nil {
			err = d.api.sendPacket(d.h, out, addr)
		}
		if err != nil {
			a.fail(err) // the SYN is dropped
			continue
		}
		a.sent.Store(true)
	}
}

// owner: the attempt that sent pkt (nil: none). A SYN is its attempt's by the source
// port, and after the first one also by the sequence number, which a retransmission
// keeps and a new connection from the same port does not. Each SYN reads the port of
// every attempt not known yet, while their sockets are open.
func (d *synDivert) owner(pkt []byte) *winSynAttempt {
	if len(pkt) < 1 {
		return nil
	}
	ipLen := 40
	if pkt[0]>>4 == 4 {
		ipLen = int(pkt[0]&0x0f) * 4
	}
	if len(pkt) < ipLen+20 {
		return nil
	}
	port := int(binary.BigEndian.Uint16(pkt[ipLen : ipLen+2]))
	seq := binary.BigEndian.Uint32(pkt[ipLen+4 : ipLen+8])
	synDiverts.Lock()
	defer synDiverts.Unlock()
	var found *winSynAttempt
	for a := range d.attempts {
		if a.localPort() != port || (a.seqKnown && a.seq != seq) {
			continue
		}
		// an attempt that still dials before one that has ended
		if found == nil || (found.released.Load() && !a.released.Load()) {
			found = a
		}
	}
	if found != nil && !found.seqKnown {
		found.seq, found.seqKnown = seq, true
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
	var optErr error
	if err := c.Control(func(fd uintptr) {
		optErr = setSynSockopts(syscall.Handle(fd), s.target, dst.Addr().Is4())
	}); err != nil {
		return err
	}
	if optErr != nil {
		return optErr
	}
	return sd.add(func() (synAttempt, error) {
		a := &winSynAttempt{api: api, conn: c, target: s.target, dial: sd}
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
