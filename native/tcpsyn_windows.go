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
// open, sharing neither writes nor deletes, while the process runs. WinDivertOpen uses a
// WinDivert driver that is already running, or the WinDivert service that another
// program has installed, rather than this WinDivert64.sys; such a driver was loaded by
// an administrator too, and Windows loads only signed drivers.
//
// A WinDivert handle diverts only the outbound SYNs to one address (ip:port), and only
// while a dial to it runs: the dials to one address share it, and each SYN goes to the
// attempt whose socket has its source port (and then its sequence number). A SYN of
// another program to that address is sent on unchanged. A SYN of an attempt whose dial
// has ended is dropped, not sent as this host's, while the handle is open: it stays open
// while an attempt to the address dials, and after the last one until the sockets of the
// ended attempts are connected or closed (synSettleWait at most) and the SYNs already
// taken are handled. Meanwhile an ended attempt whose SYN the handle has not seen takes
// the first SYN from its port (synRetransmitWindow at most), so a SYN that another
// program sends from that port to that address then is dropped once (and sent again by
// its kernel). An attempt whose socket closed before its port was read may have left
// its SYN in the handle: for synSettleWait after the close is seen (and through the close
// of the handle, if that began before then), every SYN to the address that no attempt
// sent is dropped, another program's too. A SYN is judged by when the driver took it
// (its timestamp), and one that no attempt sent goes on only while it is fresh
// (synQueueTime), so that a process paused or starved sends no SYN of this host late.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/bits"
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
	winDivertLayerNetwork   = 0
	winDivertFlagSniff      = 0x1
	winDivertShutdownRecv   = 0x1
	winDivertParamQueueTime = 1 // milliseconds, 100 to 16000 (2000 by default)
	winDivertParamMajor     = 3
	winDivertAddressSize    = 80
	winDivertPriority       = 1000 // the first process's; the next take 1001, 1002... (WinDivert: -30000 to 30000, higher first)
	winDivertInvalidHandle  = ^uintptr(0)

	sockIPProtoIP       = 0
	sockIPTTL           = 4
	sockIPProtoIPv6     = 41
	sockIPv6UnicastHops = 4
	sockIPProtoTCP      = 6
	sockTCPTimestamps   = 10 // Windows 10 1607 and later

	errWinDivertNoData = syscall.Errno(232) // ERROR_NO_DATA: shut down, queue empty
)

const (
	// synRetransmitWindow: how long Windows retransmits a SYN with its default settings; an
	// attempt whose SYN the handle has not seen is kept for it after its dial has ended
	synRetransmitWindow = 21 * time.Second
	// synSettleWait: how long the last attempt of a handle waits for the sockets of the
	// attempts whose dial has ended to connect or close, before the handle closes
	synSettleWait = time.Second
	// synQueueWait: how long an ended attempt whose socket can send no more SYNs stays,
	// for a retransmission that the driver has taken already (owner judges a SYN by when
	// the driver took it, however late run reads it; Windows sends a SYN again after one
	// second at the soonest, by default)
	synQueueWait = 500 * time.Millisecond
	// synQueueTime: a SYN that no attempt sent goes on unchanged only when the driver took
	// it less than this ago (synAge). One taken earlier, read late while the process was
	// paused or starved, may be the SYN of an attempt that has left attempts since, or one
	// that a handle of higher priority held and sends on late; its socket sends it again.
	// The driver also drops a SYN that waits in the queue of a handle longer than this (at
	// the soonest: WinDivert says the time can be exceeded).
	synQueueTime = 250 * time.Millisecond
	// synClockSkew: how far a timestamp may be ahead of qpcNow() and still count as taken
	// now. QueryPerformanceCounter is one clock for all processors on Windows 10, which
	// tcp_syn needs, and the driver reads it before WinDivertRecv returns: its timestamp
	// is not ahead of a later reading. 1 ms is thousands of ticks of slack and far below
	// synQueueTime; a timestamp further ahead is of another clock, and synAge makes it old.
	synClockSkew = time.Millisecond
	// synCheckTimeout: how long the loopback check may take to connect. The dial fails
	// when it takes longer, so the SYN of a check that connects was taken and sent on
	// within that time however busy the host is: a timestamp of that SYN that is older is
	// not a QueryPerformanceCounter reading (synClockError). A bound of a second could
	// refuse a host that is only slow; one of seconds still tells another clock, whose
	// readings are off by far more.
	synCheckTimeout = 5 * time.Second
)

// winDivertAPI: the functions of a loaded WinDivert.dll.
type winDivertAPI struct {
	open, recv, send, shutdown, close, checksums, getParam, setParam *syscall.Proc
}

var winDivertLoad struct {
	sync.Mutex
	api   *winDivertAPI
	files [2]windows.Handle // WinDivert.dll and WinDivert64.sys, open until the process ends
}

// synWordBits: the size of a word of this program, in which a call to WinDivert passes
// each value (a variable for the tests).
var synWordBits = int(unsafe.Sizeof(uintptr(0))) * 8

// loadWinDivert: the WinDivert.dll of TAMAMO_WINDIVERT, loaded once (a failure is retried).
func loadWinDivert() (*winDivertAPI, error) {
	winDivertLoad.Lock()
	defer winDivertLoad.Unlock()
	if winDivertLoad.api != nil {
		return winDivertLoad.api, nil
	}
	if synWordBits < 64 {
		// WinDivertOpen, WinDivertSetParam and WinDivertHelperCalcChecksums take 64-bit
		// values (flags, a parameter's value), which a call here passes in one word
		return nil, synErrorf("only in a 64-bit program; this one is %d-bit", synWordBits)
	}
	path := os.Getenv("TAMAMO_WINDIVERT")
	if path == "" {
		return nil, synErrorf("set TAMAMO_WINDIVERT to the WinDivert.dll of WinDivert 2.2 (WinDivert64.sys next to it); " +
			"see docs/tcp-syn.md")
	}
	if !filepath.IsAbs(path) {
		return nil, synErrorf("TAMAMO_WINDIVERT must be an absolute path, not %q", path)
	}
	// before any I/O: a share would get this host's credentials and give the code to load
	drive := localDrive(path)
	if drive == "" {
		return nil, synErrorf(`TAMAMO_WINDIVERT must be on a local drive (C:\...), not a network share or a device path (\\...)`)
	}
	if err := fixedDrive(drive); err != nil {
		return nil, err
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
	sys, sysFinal, err := openPinned(filepath.Join(filepath.Dir(final), "WinDivert64.sys"))
	if err != nil {
		windows.CloseHandle(dll)
		return nil, synErrorf("WinDivert64.sys, next to WinDivert.dll: %v", err)
	}
	fail := func(err error) (*winDivertAPI, error) {
		windows.CloseHandle(dll)
		windows.CloseHandle(sys)
		return nil, err
	}
	// the files themselves, past links and junctions: a junction on C: can lead to a USB stick
	for _, f := range [...]struct{ name, path string }{{"WinDivert.dll", final}, {"WinDivert64.sys", sysFinal}} {
		if err := fixedVolume(f.name, f.path); err != nil {
			return fail(err)
		}
	}
	// adminOnly checks the directories of WinDivert.dll, so they must be the driver's too
	if !strings.EqualFold(filepath.Dir(sysFinal), filepath.Dir(final)) {
		return fail(synErrorf("WinDivert64.sys is a link to another directory; put the file itself next to WinDivert.dll"))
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
		"WinDivertSetParam": &api.setParam,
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

// localDrive: the drive of path ("C:") when path starts with a drive letter, not with a
// share or a \\?\, \\.\ or \??\ prefix; "" otherwise. It reads nothing from the disk.
func localDrive(path string) string {
	v := filepath.VolumeName(path)
	if len(v) != 2 || v[1] != ':' {
		return ""
	}
	if c := v[0] | 0x20; c < 'a' || c > 'z' {
		return ""
	}
	return v
}

// fixedDrive: nil when drive ("C:") is a fixed local drive, not a mapped network drive.
func fixedDrive(drive string) error {
	if kind := driveKind(drive + `\`); kind != "" {
		return synErrorf("TAMAMO_WINDIVERT must be on a local drive; %s is %s", drive, kind)
	}
	return nil
}

// driveKind: "" when root ("C:\", or a folder that a volume is mounted on) is a fixed
// drive as Windows reports it (a USB disk can report one too); what it is otherwise.
func driveKind(root string) string {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "not a drive"
	}
	switch windows.GetDriveType(p) {
	case windows.DRIVE_FIXED:
		return ""
	case windows.DRIVE_REMOTE:
		return "a network drive"
	case windows.DRIVE_REMOVABLE:
		return "a removable drive"
	}
	return "not a fixed drive"
}

// volumeRoot: the root of the volume of path ("C:\", or the folder it is mounted on); a
// variable for the tests.
var volumeRoot = func(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	if err := windows.GetVolumePathName(p, &buf[0], uint32(len(buf))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

// fixedVolume: nil when the file name, at its own path (links resolved, from
// openPinned), is on a fixed local drive. The error names neither path: a folder that a
// volume is mounted on can hold the user name.
func fixedVolume(name, path string) error {
	if localDrive(path) == "" {
		return synErrorf("TAMAMO_WINDIVERT must be on a local drive; %s, past links, is on a volume without a drive letter", name)
	}
	root, err := volumeRoot(path)
	if err != nil {
		return synErrorf("the drive of %s: %v", name, err)
	}
	if kind := driveKind(root); kind != "" {
		return synErrorf("TAMAMO_WINDIVERT must be on a local drive; the drive of %s, past links, is %s", name, kind)
	}
	return nil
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
		// an owner may change the access list, without elevation when it is a user
		return "its owner, " + accountName(owner) + ", which can change it without elevation"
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

// accountName: a well-known account by its name; any other one without its name (an
// administrator's own user account, too, is not the Administrators group).
func accountName(sid *windows.SID) string {
	if strings.HasPrefix(sid.String(), "S-1-5-21-") {
		return "an account of this computer or its domain other than the Administrators group"
	}
	if name, domain, _, err := sid.LookupAccount(""); err == nil && name != "" {
		if domain != "" {
			return domain + `\` + name
		}
		return name
	}
	return sid.String()
}

// winDivertNamespace: the private namespace of the priority mutexes. Its boundary holds
// the Administrators SID, so only a process that runs as administrator (or as SYSTEM)
// creates or opens it, and it and its mutexes give access to those alone: a process of
// another account cannot take the names first.
const (
	winDivertNamespace  = "tamamo-windivert"
	winDivertPriorities = 1000 // winDivertPriority to winDivertPriority+999
)

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procCreateBoundaryDescriptorW  = kernel32.NewProc("CreateBoundaryDescriptorW")
	procAddSIDToBoundaryDescriptor = kernel32.NewProc("AddSIDToBoundaryDescriptor")
	procDeleteBoundaryDescriptor   = kernel32.NewProc("DeleteBoundaryDescriptor")
	procCreatePrivateNamespaceW    = kernel32.NewProc("CreatePrivateNamespaceW")
	procOpenPrivateNamespaceW      = kernel32.NewProc("OpenPrivateNamespaceW")
	procQueryPerformanceCounter    = kernel32.NewProc("QueryPerformanceCounter")
	procQueryPerformanceFrequency  = kernel32.NewProc("QueryPerformanceFrequency")
)

// qpcNow: QueryPerformanceCounter, the clock of the driver's timestamps.
func qpcNow() int64 {
	var now int64
	procQueryPerformanceCounter.Call(uintptr(unsafe.Pointer(&now)))
	return now
}

// qpcFrequency: the counts of QueryPerformanceCounter in a second, fixed at boot (0
// if it cannot be read).
var qpcFrequency = sync.OnceValue(func() int64 {
	var f int64
	procQueryPerformanceFrequency.Call(uintptr(unsafe.Pointer(&f)))
	return f
})

// synStamp: the Timestamp of the packet of addr (WinDivert 2: when the driver took it,
// a QueryPerformanceCounter reading, at offset 0).
func synStamp(addr *[winDivertAddressSize]byte) int64 {
	return int64(binary.LittleEndian.Uint64(addr[:8]))
}

// synAge: how long ago the driver took the packet of addr, by its Timestamp.
func synAge(addr *[winDivertAddressSize]byte) time.Duration {
	return qpcAge(synStamp(addr), qpcNow())
}

// qpcAge: the time from taken to now, two QueryPerformanceCounter readings. taken
// ahead of now by synClockSkew at most is 0. taken further ahead, or negative, is a
// reading of another clock, and a counter whose frequency cannot be read gives no
// time: these are math.MaxInt64, so that late is the default.
func qpcAge(taken, now int64) time.Duration {
	f := qpcFrequency()
	if f <= 0 {
		return math.MaxInt64
	}
	if taken < 0 {
		return math.MaxInt64
	}
	if taken > now {
		if qpcDuration(taken-now, f) > synClockSkew {
			return math.MaxInt64
		}
		return 0
	}
	return qpcDuration(now-taken, f)
}

// qpcDuration: ticks (0 or more) of a counter of frequency f (above 0) as a time;
// math.MaxInt64 when it does not fit.
func qpcDuration(ticks, f int64) time.Duration {
	secs, rest := ticks/f, ticks%f
	if secs >= math.MaxInt64/int64(time.Second) {
		return math.MaxInt64
	}
	hi, lo := bits.Mul64(uint64(rest), uint64(time.Second))
	frac, _ := bits.Div64(hi, lo, uint64(f)) // hi < f: rest < f
	return time.Duration(secs)*time.Second + time.Duration(frac)
}

// synClockError: nil when taken, the driver's timestamp of a SYN of the loopback check,
// read at now, can be a QueryPerformanceCounter reading, by which forward judges the
// SYNs that no attempt sent: not ahead of now (beyond synClockSkew), and less than
// synCheckTimeout old.
func synClockError(taken, now int64) error {
	age := qpcAge(taken, now)
	switch {
	case age < synCheckTimeout:
		return nil
	case qpcFrequency() <= 0:
		return synErrorf("the loopback check: QueryPerformanceFrequency gave no frequency, so tamamo cannot tell how long a SYN waited")
	case taken < 0 || taken > now:
		return synErrorf("the loopback check: the WinDivert driver's timestamp of its SYN is ahead of QueryPerformanceCounter; %s", synClockFix)
	}
	return synErrorf("the loopback check: the WinDivert driver's timestamp of its SYN is %v old, longer than the check may take; %s",
		age.Round(time.Millisecond), synClockFix)
}

const synClockFix = "the driver's timestamps must be QueryPerformanceCounter readings, as WinDivert 2.2 makes them " +
	"(sc stop WinDivert stops another driver; see docs/tcp-syn.md)"

// synClockKey: the context key of the loopback check's *synClockCheck, which control
// gives the check's attempts.
type synClockKey struct{}

// synClockCheck: what the timestamps of the loopback check's SYNs say, as forward sends
// them on.
type synClockCheck struct {
	mu   sync.Mutex
	seen bool
	err  error // the first synClockError
}

// saw: a SYN of the check, which the driver took at the timestamp of addr.
func (c *synClockCheck) saw(addr *[winDivertAddressSize]byte) {
	err := synClockError(synStamp(addr), qpcNow())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
	c.seen = true
}

// result: nil when forward saw a SYN of the check and its timestamp can be a
// QueryPerformanceCounter reading.
func (c *synClockCheck) result() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.seen {
		return synErrorf("the loopback check: tamamo did not see the timestamp of its SYN")
	}
	return c.err
}

// errNotAdministrator: this process's token does not have the Administrators group
// enabled; the driver refuses it as well.
var errNotAdministrator = synErrorf("access denied; the driver needs a process that runs as administrator")

// The token check and the namespace of processPriority (variables for the tests).
var (
	tokenIsAdmin  = func(admins *windows.SID) (bool, error) { return windows.Token(0).IsMember(admins) }
	openNamespace = privateNamespace
)

// winDivertPriorityClaim: the priority of this process's handles, once claimed.
var winDivertPriorityClaim struct {
	sync.Mutex
	priority  int16
	mutex     windows.Handle // held until the process ends
	namespace windows.Handle // open until the process ends
	err       error          // errNotAdministrator, once found
}

// processPriority: the WinDivert priority of this process's handles. Handles of one
// priority see a packet once between them (WinDivert), so a process takes its own while
// another one with tcp_syn runs: the first free mutex of winDivertNamespace, held until
// the process ends. A SYN that a handle sends on unchanged goes on to the handles of
// lower priority, those of the process that dialed it among them.
func processPriority() (int16, error) {
	c := &winDivertPriorityClaim
	c.Lock()
	defer c.Unlock()
	if c.mutex != 0 {
		return c.priority, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return 0, synErrorf("the WinDivert priority of this process: %v", err)
	}
	// the token's groups do not change while the process runs: a missing one is kept
	if member, err := tokenIsAdmin(admins); err == nil && !member {
		c.err = errNotAdministrator
		return 0, c.err
	}
	sa, err := adminOnlySecurity()
	if err != nil {
		return 0, synErrorf("the WinDivert priority of this process: %v", err)
	}
	if c.namespace == 0 {
		// ERROR_ACCESS_DENIED here, with the group enabled or not known, has another cause
		// (a namespace object of that name made by someone else, a restricted token): it is
		// reported as it is, and the next session tries again
		ns, err := openNamespace(winDivertNamespace, admins, sa)
		if err != nil {
			return 0, synErrorf("the WinDivert priority of this process: %v", err)
		}
		c.namespace = ns
	}
	n, h, err := claimPriority(winDivertNamespace, sa)
	if err != nil {
		return 0, err
	}
	c.mutex, c.priority = h, int16(winDivertPriority+n)
	return c.priority, nil
}

// adminOnlySecurity: security attributes that give SYSTEM and Administrators all access
// and nobody else any.
func adminOnlySecurity() (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// privateNamespace: the private namespace name whose boundary holds sid, created with sa,
// or opened when another process has created it. A process whose token does not have
// sid enabled gets ERROR_ACCESS_DENIED.
func privateNamespace(name string, sid *windows.SID, sa *windows.SecurityAttributes) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	bd, _, err := procCreateBoundaryDescriptorW.Call(uintptr(unsafe.Pointer(p)), 0)
	if bd == 0 {
		return 0, err
	}
	// AddSIDToBoundaryDescriptor can move the descriptor: the deferred call reads bd then
	defer func() { procDeleteBoundaryDescriptor.Call(bd) }()
	if ok, _, err := procAddSIDToBoundaryDescriptor.Call(uintptr(unsafe.Pointer(&bd)), uintptr(unsafe.Pointer(sid))); ok == 0 {
		return 0, err
	}
	for try := 0; ; try++ {
		h, _, err := procCreatePrivateNamespaceW.Call(uintptr(unsafe.Pointer(sa)), bd, uintptr(unsafe.Pointer(p)))
		if h != 0 {
			return windows.Handle(h), nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return 0, err
		}
		h, _, err = procOpenPrivateNamespaceW.Call(bd, uintptr(unsafe.Pointer(p)))
		if h != 0 {
			return windows.Handle(h), nil
		}
		// the processes that had it open have ended meanwhile: create it again
		if !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) || try == 3 {
			return 0, err
		}
	}
}

// claimPriority: the first n (below winDivertPriorities) whose mutex namespace\n this
// process creates, with sa, and the mutex.
func claimPriority(namespace string, sa *windows.SecurityAttributes) (int, windows.Handle, error) {
	for n := 0; n < winDivertPriorities; n++ {
		name, err := windows.UTF16PtrFromString(fmt.Sprintf(`%s\%d`, namespace, n))
		if err != nil {
			return 0, 0, err
		}
		h, err := windows.CreateMutex(sa, false, name)
		if err == nil {
			return n, h, nil
		}
		if h != 0 {
			windows.CloseHandle(h)
		}
		// held by another process
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return 0, 0, synErrorf("the WinDivert priority of this process: %v", err)
		}
	}
	return 0, 0, synErrorf("no free WinDivert priority: all %d that tamamo uses are taken", winDivertPriorities)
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
// An attempt stays in attempts after its dial has ended (released) while a SYN of it may
// still come, so that the handle drops that SYN: until its socket is connected or closed
// once its SYN was seen (and synQueueWait more, for a retransmission already queued),
// otherwise for synRetransmitWindow. One whose socket closed before its port was read
// keeps the handle blind for synSettleWait (closedSeen).
type synDivert struct {
	key      string
	h        uintptr // once ready, unless err
	api      *winDivertAPI
	attempts map[*winSynAttempt]struct{} // under synDiverts
	live     int                         // attempts not released, under synDiverts
	closing  bool                        // under synDiverts: no new attempts; they wait for closed
	closedAt time.Time                   // under synDiverts: when closing began
	ready    chan struct{}               // the handle is open, or err says why not
	err      error                       // why the handle did not open, once ready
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
	dst      netip.AddrPort  // the address it dials
	target   synTarget
	dial     *synDial
	div      *synDivert
	released atomic.Bool // its dial has ended
	expires  time.Time   // once released, under synDiverts: when it leaves attempts
	// its socket closed before its port was read: when that was first seen (synClock,
	// 0: not seen). The SYN it may have sent was taken by the driver before that, by this
	// handle or by one of a higher priority (which sends it on within about synQueueTime
	// of taking it, or not at all), and owner judges a SYN by when the driver took it: for
	// synSettleWait, a SYN that no attempt sent may be it
	closedSeen atomic.Int64
	port       atomic.Int32
	seq        uint32 // the sequence number of its SYN, once seqKnown (under synDiverts)
	seqKnown   bool
	sent       atomic.Bool
	clock      *synClockCheck // the loopback check's, which reads the timestamps of its SYNs (nil: none)
}

// synClock: the base of closedSeen, a monotonic reading.
var synClock = time.Now()

// sawClosed: a's socket is closed and its port was never read; the first call keeps when.
func (a *winSynAttempt) sawClosed() {
	at := int64(time.Since(synClock))
	if at == 0 {
		at = 1
	}
	a.closedSeen.CompareAndSwap(0, at)
}

// blindUntil: until when a SYN that no attempt sent may be a's (ok: its socket closed
// before its port was read).
func (a *winSynAttempt) blindUntil() (until time.Time, ok bool) {
	at := a.closedSeen.Load()
	if at == 0 {
		return time.Time{}, false
	}
	return synClock.Add(time.Duration(at)).Add(synSettleWait), true
}

func synFilter(dst netip.AddrPort) string {
	ip := "ip"
	if dst.Addr().Is6() {
		ip = "ipv6"
	}
	return fmt.Sprintf("outbound and tcp.Syn and !tcp.Ack and %s.DstAddr == %s and tcp.DstPort == %d", ip, dst.Addr(), dst.Port())
}

// synOpen: a handle for the SYNs to dst (a variable for the tests). The first
// WinDivertOpen of a process can take hundreds of milliseconds (it starts the driver).
var synOpen = func(api *winDivertAPI, dst netip.AddrPort) (uintptr, error) {
	priority, err := processPriority()
	if err != nil {
		return 0, err
	}
	h, err := api.openHandle(synFilter(dst), priority, 0)
	if err == nil {
		err = api.setQueueTime(h)
	}
	if err != nil {
		return 0, err
	}
	return h, nil
}

// setQueueTime: the driver drops a packet that waits in h's queue for synQueueTime;
// h is closed when that cannot be set.
func (w *winDivertAPI) setQueueTime(h uintptr) error {
	if ok, _, err := w.setParam.Call(h, winDivertParamQueueTime, uintptr(synQueueTime/time.Millisecond)); ok == 0 {
		w.close.Call(h)
		return synErrorf("WinDivertSetParam: %v", err)
	}
	return nil
}

// divert: a's SYN taken by the handle of dst, opened by the first attempt to dst without
// holding synDiverts: the attempts to dst meanwhile wait for it, and get its error. While
// the last handle of dst closes, a waits for it: two handles of one priority and one
// filter would take each other's SYNs. ctx ends the waits.
func (a *winSynAttempt) divert(ctx context.Context, dst netip.AddrPort) error {
	key := dst.String()
	synDiverts.Lock()
	for {
		d := synDiverts.m[key]
		if d == nil {
			break
		}
		wait := d.ready
		select {
		case <-d.ready:
			if !d.closing {
				d.attempts[a] = struct{}{}
				d.live++
				a.div = d
				synDiverts.Unlock()
				return nil
			}
			wait = d.closed
		default: // being opened
		}
		synDiverts.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
		if wait == d.ready && d.err != nil {
			return d.err
		}
		synDiverts.Lock()
	}
	d := &synDivert{key: key, api: a.api, attempts: map[*winSynAttempt]struct{}{a: {}}, live: 1,
		ready: make(chan struct{}), done: make(chan struct{}), closed: make(chan struct{})}
	synDiverts.m[key] = d
	synDiverts.Unlock()
	h, err := synOpen(a.api, dst)
	synDiverts.Lock()
	if err != nil {
		delete(synDiverts.m, key)
		d.err = err
	} else {
		d.h = h
		a.div = d
	}
	close(d.ready)
	synDiverts.Unlock()
	if err != nil {
		return err
	}
	go d.run()
	return nil
}

// release: a's dial has ended; the last attempt to an address closes its handle. An
// attempt whose SYN the handle has seen leaves attempts once its socket is connected or
// closed: it sends no SYN after that, but a retransmission may be queued in the handle
// already, so it stays for synQueueWait. One whose socket closed before its port was
// read may have left a SYN that owner cannot tell from another program's: the handle
// drops those for synSettleWait after the close is seen (owner). A socket still open
// sends no SYN before it is bound, and owner reads the port of a bound one.
func (a *winSynAttempt) release() {
	// the port of a socket still open (the dial's connection, for finish), read with it
	pending := a.pending()
	synDiverts.Lock()
	d := a.div
	if d == nil || a.released.Load() {
		synDiverts.Unlock()
		return
	}
	a.released.Store(true)
	if a.seqKnown && !pending {
		a.expires = time.Now().Add(synQueueWait)
	} else {
		a.expires = time.Now().Add(synRetransmitWindow)
	}
	d.live--
	last := d.live == 0 && !d.closing
	if last {
		d.closing, d.closedAt = true, time.Now()
	}
	synDiverts.Unlock()
	if last {
		d.settle()
		d.close()
	}
}

// settle: waits, synSettleWait at most, until no attempt's socket is still connecting.
// A dial can end while another attempt of it is between ControlContext and ConnectEx;
// the SYN that it may still send must find the handle open, to be dropped.
func (d *synDivert) settle() {
	synDiverts.Lock()
	attempts := make([]*winSynAttempt, 0, len(d.attempts))
	for a := range d.attempts {
		attempts = append(attempts, a)
	}
	synDiverts.Unlock()
	deadline := time.Now().Add(synSettleWait)
	for _, a := range attempts {
		for a.pending() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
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
	d.closing, d.closedAt = true, time.Now()
	for a := range d.attempts {
		if !a.released.Load() {
			go a.fail(synErrorf("WinDivertRecv: %v", err))
		}
	}
	go d.close()
}

// localPort: the socket's port, kept once known (0: not known: not bound yet, or the
// socket closed before it was read).
func (a *winSynAttempt) localPort() int {
	if p := a.port.Load(); p != 0 {
		return int(p)
	}
	a.probe()
	return int(a.port.Load())
}

// pending: a's socket is open and not connected, so it can still send a SYN. It reads
// and keeps the port too (settle polls it while the socket is still open).
func (a *winSynAttempt) pending() bool { return a.probe() }

// probe: in one Control, a's local port, kept once the socket is bound (Go binds it
// inside its connect, after ControlContext), and whether the socket is open and not
// connected. Control runs only while the socket is open, and keeps it open meanwhile:
// never on a handle number that another socket has by now.
func (a *winSynAttempt) probe() (pending bool) {
	if a.conn == nil {
		return false
	}
	known := a.port.Load() != 0
	port := 0
	if err := a.conn.Control(func(fd uintptr) {
		if !known {
			if sa, err := syscall.Getsockname(syscall.Handle(fd)); err == nil {
				switch s := sa.(type) {
				case *syscall.SockaddrInet4:
					port = s.Port
				case *syscall.SockaddrInet6:
					port = s.Port
				}
			}
		}
		// a connected socket has a peer once Go has set SO_UPDATE_CONNECT_CONTEXT
		_, err := syscall.Getpeername(syscall.Handle(fd))
		pending = err != nil
	}); err != nil {
		if a.port.Load() == 0 {
			a.sawClosed() // its SYN, if it sent one, cannot be told by its port
		}
		return false // closed
	}
	if port != 0 {
		a.port.Store(int32(port))
	}
	return pending
}

func (a *winSynAttempt) rewritten() bool { return a.sent.Load() }

func (a *winSynAttempt) remote() netip.AddrPort { return a.dst }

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
		d.forward(buf[:n], addr, d.api)
	}
}

// synSender: what forward needs of WinDivert (*winDivertAPI; tests use a fake).
type synSender interface {
	checksum(pkt []byte, addr *[winDivertAddressSize]byte) error
	sendPacket(h uintptr, pkt []byte, addr *[winDivertAddressSize]byte) error
}

// forward: a SYN that the handle took, sent on as the target's when an attempt that
// still dials sent it, unchanged when no attempt did (another program's), dropped when
// the attempt's dial has ended, and dropped too, when no attempt sent it, while the
// handle was blind when the driver took it (an attempt's socket closed before its port
// was read) or when the driver took it synQueueTime ago or more.
func (d *synDivert) forward(pkt []byte, addr *[winDivertAddressSize]byte, w synSender) {
	age := synAge(addr)
	a, blind := d.owner(pkt, time.Now().Add(-age))
	if a == nil {
		// it may be the SYN of an attempt whose socket closed before its port was read,
		// or, read late, of an attempt that has left attempts since; another program's
		// SYN is sent again by its kernel. The age is read again just before the send:
		// owner can wait for synDiverts and for the sockets of the attempts (Control).
		if blind || age >= synQueueTime || synAge(addr) >= synQueueTime {
			return
		}
		w.sendPacket(d.h, pkt, addr) // another program's SYN
		return
	}
	if a.released.Load() {
		// dropped. Once a's socket cannot send another SYN, a leaves attempts after
		// synQueueWait (a retransmission already queued): when the SYN was another
		// program's (one from a's port that a took as its first), that program's next
		// one, a retransmission timeout later, goes out.
		if !a.pending() {
			synDiverts.Lock()
			if until := time.Now().Add(synQueueWait); until.Before(a.expires) {
				a.expires = until
			}
			synDiverts.Unlock()
		}
		return
	}
	out, err := rewriteSyn(pkt, a.target, synIPID)
	if err == nil {
		err = w.checksum(out, addr)
	}
	if err == nil {
		// before the send: the connection can be up, and its dial (or one that shares
		// the handle) can ask rewritten, as soon as the SYN is out. A failed send fails
		// the dial, which finish reads first. The loopback check reads the timestamp.
		if a.clock != nil {
			a.clock.saw(addr)
		}
		a.sent.Store(true)
		err = w.sendPacket(d.h, out, addr)
	}
	if err != nil {
		a.fail(err) // the SYN is dropped
	}
}

// owner: the attempt that sent pkt (nil: none), which the driver took at now. A SYN is
// its attempt's by the source port, and after the first one also by the sequence
// number, which a retransmission keeps and a new connection from the same port does
// not. Each SYN reads the port of every attempt not known yet, while their sockets are
// open; released attempts whose time was up at now leave attempts (the SYNs come in the
// order the driver took them). blind: an attempt's socket closed before its port was
// read, and owner, settle, finish or release first saw that less than synSettleWait
// before now, or before the handle began to close: a SYN that no attempt sent may be
// its own.
func (d *synDivert) owner(pkt []byte, now time.Time) (found *winSynAttempt, blind bool) {
	if len(pkt) < 1 {
		return nil, false
	}
	ipLen := 40
	if pkt[0]>>4 == 4 {
		ipLen = int(pkt[0]&0x0f) * 4
	}
	if len(pkt) < ipLen+20 {
		return nil, false
	}
	port := int(binary.BigEndian.Uint16(pkt[ipLen : ipLen+2]))
	seq := binary.BigEndian.Uint32(pkt[ipLen+4 : ipLen+8])
	synDiverts.Lock()
	defer synDiverts.Unlock()
	for a := range d.attempts {
		if a.released.Load() && now.After(a.expires) {
			delete(d.attempts, a)
			continue
		}
		p := a.localPort()
		if p == 0 {
			// the attempt's own SYN was taken before until: before the close was seen, or
			// sent on by a handle of higher priority within about synQueueTime. A handle
			// that began to close before until (settle, then the drain of what the driver
			// still holds) stays blind for the SYNs taken after until too. Those are other
			// programs' (their kernel sends them again): a margin
			if until, ok := a.blindUntil(); ok && (now.Before(until) || (d.closing && d.closedAt.Before(until))) {
				blind = true
			}
		}
		if p != port || (a.seqKnown && a.seq != seq) {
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
	return found, blind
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
	clock, _ := ctx.Value(synClockKey{}).(*synClockCheck)
	return sd.add(func() (synAttempt, error) {
		a := &winSynAttempt{api: api, conn: c, dst: dst, target: s.target, dial: sd, clock: clock}
		if err := a.divert(ctx, dst); err != nil {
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

// check: one connection to a loopback listener with s's SYN, whose timestamp from the
// driver must be a QueryPerformanceCounter reading (synClockError).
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
	clock := &synClockCheck{}
	ctx := context.WithValue(context.Background(), synClockKey{}, clock)
	conn, err := s.checkDialer().DialContext(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		var se *synError
		if errors.As(err, &se) {
			return se
		}
		return synErrorf("the loopback check: %v", err)
	}
	conn.Close()
	return clock.result()
}

// checkDialer: the dialer of the loopback check, whose connect fails after
// synCheckTimeout.
func (s *tcpSyn) checkDialer() bothDialer {
	return s.contextDialer(nil, &net.Dialer{Timeout: synCheckTimeout})
}
