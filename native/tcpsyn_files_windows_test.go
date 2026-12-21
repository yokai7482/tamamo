//go:build windows

package native

// WinDivert's files and the handles' bookkeeping, without the driver.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestChangedBy(t *testing.T) {
	for _, tc := range []struct {
		sddl string
		mask uint32
		want string // "" or a part of the answer
	}{
		// as in Program Files: administrators change it, users read it
		{"O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)", unsafeFileAccess, ""},
		{"O:SYD:(A;;FA;;;BA)(A;;FA;;;WD)", unsafeFileAccess, "Everyone"},
		{"O:BAD:(A;;0x1301bf;;;AU)", unsafeFileAccess, "Authenticated Users"},
		// inherited by what a directory creates, not the directory's own
		{"O:BAD:(A;OICIIO;FA;;;AU)(A;;FA;;;BA)", unsafeDirAccess, ""},
		// C:\: anyone may add a directory, which replaces nothing above WinDivert
		{"O:SYD:(A;;0x4;;;AU)", unsafeAboveAccess, ""},
		{"O:SYD:(A;;0x4;;;AU)", unsafeDirAccess, "Authenticated Users"},
		{"O:SYD:(A;;0x40;;;BU)", unsafeAboveAccess, "Users"},
		// a deny takes nothing away from the check; OWNER RIGHTS are the owner's
		{"O:BAD:(D;;FA;;;WD)(A;;FA;;;OW)", unsafeFileAccess, ""},
		// an administrator's own account is not the Administrators group
		{"O:S-1-5-21-1-2-3-1001D:(A;;FA;;;BA)", unsafeFileAccess,
			"its owner, an account of this computer or its domain other than the Administrators group, which can change it without elevation"},
		{"O:BAD:(A;;FA;;;S-1-5-21-1-2-3-1001)", unsafeFileAccess, "an account of this computer or its domain other than the Administrators group"},
		{"O:BAD:", unsafeFileAccess, ""},
		{"O:BAD:NO_ACCESS_CONTROL", unsafeFileAccess, "everyone"},
		{"O:BA", unsafeFileAccess, "everyone"},
	} {
		sd, err := windows.SecurityDescriptorFromString(tc.sddl)
		if err != nil {
			t.Fatalf("%s: %v", tc.sddl, err)
		}
		got := changedBy(sd, tc.mask)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s (mask %#x): %q, want %q", tc.sddl, tc.mask, got, tc.want)
		}
	}
}

func TestAdminOnly(t *testing.T) {
	// System32 and the directories above it: only administrators change them
	sys32, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	h, final, err := openPinned(filepath.Join(sys32, "kernel32.dll"))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := adminOnly(h, h, final); err != nil {
		t.Errorf("System32: %v", err)
	}
	// a file of this user: its owner changes it
	path := filepath.Join(t.TempDir(), "WinDivert.dll")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, final, err := openPinned(path)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(f)
	if err := adminOnly(f, f, final); err == nil || !strings.Contains(err.Error(), "WinDivert.dll can be changed by") ||
		strings.Contains(err.Error(), filepath.Dir(path)) {
		t.Errorf("a file of this user: %v", err)
	}
}

func TestOpenPinnedHoldsTheFile(t *testing.T) {
	sys32, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(sys32, "version.dll"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "tamamo-pinned.dll")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	h, final, err := openPinned(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(final, path) {
		t.Errorf("final path %q, want %q", final, path)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err == nil {
		t.Error("the pinned file was written")
	}
	if err := os.Rename(path, path+".old"); err == nil {
		t.Error("the pinned file was renamed")
	}
	if err := os.Remove(path); err == nil {
		t.Error("the pinned file was deleted")
	}
	if err := os.Rename(dir, dir+".old"); err == nil {
		os.Rename(dir+".old", dir)
		t.Error("the pinned file's directory was renamed")
	}
	// the loader opens it all the same
	lib, err := windows.LoadDLL(final)
	if err != nil {
		t.Fatalf("LoadDLL of a pinned file: %v", err)
	}
	lib.Release()
	windows.CloseHandle(h)
	if err := os.Remove(path); err != nil {
		t.Errorf("after the handle closed: %v", err)
	}
	if _, _, err := openPinned(`\\127.0.0.1\c$\nothing\WinDivert.dll`); err == nil {
		t.Error("a network path was opened")
	}
}

func TestLoadWinDivertRefusesPaths(t *testing.T) {
	winDivertLoad.Lock()
	loaded := winDivertLoad.api != nil
	winDivertLoad.Unlock()
	if loaded {
		t.Skip("WinDivert is already loaded in this process")
	}
	dir := t.TempDir()
	for _, name := range []string{"WinDivert.dll", "WinDivert64.sys"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct{ env, want string }{
		{`\\host\share\WinDivert.dll`, "must be on a local drive"},
		{`//host/share/WinDivert.dll`, "must be on a local drive"},
		{`\\?\C:\WinDivert.dll`, "must be on a local drive"},
		{`\\.\C:\WinDivert.dll`, "must be on a local drive"},
		{`\??\C:\WinDivert.dll`, "must be on a local drive"},
		{`\??\UNC\host\share\WinDivert.dll`, "must be on a local drive"},
		{dir, "WinDivert.dll can be changed by its owner"},
	}
	// a drive letter that names no drive
	if drives, err := windows.GetLogicalDrives(); err == nil {
		for c := 'Z'; c >= 'D'; c-- {
			if drives&(1<<(c-'A')) == 0 {
				cases = append(cases, struct{ env, want string }{string(c) + `:\WinDivert.dll`, "is not a fixed drive"})
				break
			}
		}
	}
	for _, tc := range cases {
		t.Setenv("TAMAMO_WINDIVERT", tc.env)
		_, err := loadWinDivert()
		if want := wantLoadError(tc.want); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("TAMAMO_WINDIVERT=%q: %v, want %q", tc.env, err, want)
		} else if strings.Contains(err.Error(), dir) {
			t.Errorf("the error names the path: %v", err)
		}
	}
	// the files were let go
	if err := os.Remove(filepath.Join(dir, "WinDivert.dll")); err != nil {
		t.Error(err)
	}
}

// wantLoadError: the error of loadWinDivert that a test wants, or in a 32-bit program
// the refusal, which comes before loadWinDivert reads anything. The size of a word is
// strconv.IntSize here, not synWordBits, the value that loadWinDivert reads.
func wantLoadError(want string) string {
	if strconv.IntSize < 64 {
		return "tcp_syn: only in a 64-bit program; this one is 32-bit"
	}
	return want
}

// A 32-bit program: WinDivertOpen, WinDivertSetParam and WinDivertHelperCalcChecksums
// take 64-bit values, which a call there would cut. loadWinDivert refuses it first.
func TestLoadWinDivertRefuses32Bit(t *testing.T) {
	// a word of this program: Go makes int and uintptr one size
	if synWordBits != strconv.IntSize {
		t.Errorf("synWordBits is %d in a %d-bit program", synWordBits, strconv.IntSize)
	}
	winDivertLoad.Lock()
	loaded := winDivertLoad.api != nil
	winDivertLoad.Unlock()
	if loaded {
		t.Skip("WinDivert is already loaded in this process")
	}
	bits := synWordBits
	t.Cleanup(func() { synWordBits = bits })
	synWordBits = 32
	const want = "tcp_syn: only in a 64-bit program; this one is 32-bit"
	for _, env := range []string{"", `C:\Program Files\WinDivert`} {
		t.Setenv("TAMAMO_WINDIVERT", env)
		if _, err := loadWinDivert(); err == nil || err.Error() != want {
			t.Errorf("TAMAMO_WINDIVERT=%q: %v, want %q", env, err, want)
		}
		if _, err := newTcpSyn(synTargets["linux"]); err == nil || err.Error() != want {
			t.Errorf("newTcpSyn, TAMAMO_WINDIVERT=%q: %v, want %q", env, err, want)
		}
	}
}

func TestLocalDrive(t *testing.T) {
	for path, want := range map[string]string{
		`C:\Program Files\WinDivert`:       "C:",
		`d:\WinDivert\WinDivert.dll`:       "d:",
		`\\host\share\WinDivert.dll`:       "",
		`//host/share/WinDivert.dll`:       "",
		`\\?\C:\WinDivert.dll`:             "",
		`\\.\C:\WinDivert.dll`:             "",
		`\??\C:\WinDivert.dll`:             "",
		`\??\UNC\host\share\WinDivert.dll`: "",
		`\\?\UNC\host\share\WinDivert.dll`: "",
		`\\.\pipe\WinDivert.dll`:           "",
		`1:\WinDivert.dll`:                 "",
		`\WinDivert.dll`:                   "",
		`WinDivert.dll`:                    "",
	} {
		if got := localDrive(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// WinDivert64.sys that links to another directory: the directories that adminOnly
// checks would be WinDivert.dll's only.
func TestLoadWinDivertRefusesSysLink(t *testing.T) {
	winDivertLoad.Lock()
	loaded := winDivertLoad.api != nil
	winDivertLoad.Unlock()
	if loaded {
		t.Skip("WinDivert is already loaded in this process")
	}
	dir, other := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "WinDivert.dll"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "WinDivert64.sys"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "WinDivert64.sys"), filepath.Join(dir, "WinDivert64.sys")); err != nil {
		t.Skipf("a symbolic link needs Developer Mode or administrator rights: %v", err)
	}
	t.Setenv("TAMAMO_WINDIVERT", dir)
	_, err := loadWinDivert()
	if err == nil || !strings.Contains(err.Error(), wantLoadError("WinDivert64.sys is a link to another directory")) {
		t.Errorf("%v", err)
	} else if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), other) {
		t.Errorf("the error names the path: %v", err)
	}
}

// isAdministrator: this process has the Administrators group enabled (it runs elevated).
func isAdministrator(t *testing.T) bool {
	t.Helper()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	member, err := windows.Token(0).IsMember(admins)
	if err != nil {
		t.Fatal(err)
	}
	return member
}

func TestProcessPriority(t *testing.T) {
	p, err := processPriority()
	if !isAdministrator(t) {
		// the driver's own error, and kept
		if err != errNotAdministrator || !strings.Contains(err.Error(), "access denied; the driver needs a process that runs as administrator") {
			t.Fatalf("not elevated: %d %v", p, err)
		}
		if _, again := processPriority(); again != errNotAdministrator {
			t.Errorf("a second claim: %v", again)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if p < winDivertPriority || p >= winDivertPriority+winDivertPriorities {
		t.Errorf("priority %d", p)
	}
	if again, _ := processPriority(); again != p {
		t.Errorf("a second claim: %d, then %d", p, again)
	}
	// another process with the next free one: the name is taken
	name, _ := windows.UTF16PtrFromString(fmt.Sprintf(`%s\%d`, winDivertNamespace, int(p)-winDivertPriority))
	h, err := windows.CreateMutex(nil, false, name)
	if h != 0 {
		windows.CloseHandle(h)
	}
	if err != windows.ERROR_ALREADY_EXISTS {
		t.Errorf("the claimed name: %v, want it taken", err)
	}
}

var procClosePrivateNamespace = windows.NewLazySystemDLL("kernel32.dll").NewProc("ClosePrivateNamespace")

// userNamespace: the SID of this process's user, and security attributes that give it
// all access: a private namespace that a process without elevation can create.
func userNamespace(t *testing.T) (*windows.SID, *windows.SecurityAttributes) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid, &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
}

// TestPrivateNamespaceHolder: the other process of TestPrivateNamespace. It creates the
// namespace TAMAMO_TEST_NAMESPACE, takes priorities 0 and 1, and holds them until its
// input ends.
func TestPrivateNamespaceHolder(t *testing.T) {
	name := os.Getenv("TAMAMO_TEST_NAMESPACE")
	if name == "" {
		t.Skip("the other process of TestPrivateNamespace")
	}
	sid, sa := userNamespace(t)
	ns, err := privateNamespace(name, sid, sa)
	if err != nil {
		t.Fatal(err)
	}
	defer procClosePrivateNamespace.Call(uintptr(ns), 0)
	for want := 0; want < 2; want++ {
		n, h, err := claimPriority(name, sa)
		if err != nil || n != want {
			t.Fatalf("priority %d (%v), want %d", n, err, want)
		}
		defer windows.CloseHandle(h)
	}
	fmt.Println("holding")
	io.Copy(io.Discard, os.Stdin)
}

func TestPrivateNamespace(t *testing.T) {
	name := fmt.Sprintf("tamamo-test-%d", os.Getpid())

	// a boundary with the Administrators SID: only an elevated process gets in
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := adminOnlySecurity()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := privateNamespace(name+"-admins", admins, sa)
	if isAdministrator(t) {
		if err != nil {
			t.Fatalf("elevated: %v", err)
		}
		procClosePrivateNamespace.Call(uintptr(ns), 1)
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("not elevated: %v, want access denied", err)
	}

	// another process has created the namespace and holds priorities 0 and 1: this one
	// opens it and takes 2
	cmd := exec.Command(os.Args[0], "-test.run=^TestPrivateNamespaceHolder$", "-test.count=1")
	cmd.Env = append(os.Environ(), "TAMAMO_TEST_NAMESPACE="+name)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		cmd.Wait()
	}()
	var out strings.Builder
	for lines := bufio.NewScanner(stdout); ; {
		if !lines.Scan() {
			t.Fatalf("the other process: %s%s", out.String(), stderr.String())
		}
		if lines.Text() == "holding" {
			break
		}
		out.WriteString(lines.Text() + "\n")
	}
	sid, usa := userNamespace(t)
	ns, err = privateNamespace(name, sid, usa)
	if err != nil {
		t.Fatalf("the namespace of another process: %v", err)
	}
	defer procClosePrivateNamespace.Call(uintptr(ns), 0)
	n, h, err := claimPriority(name, usa)
	if err != nil || n != 2 {
		t.Fatalf("priority %d (%v), want 2", n, err)
	}
	windows.CloseHandle(h)
}

// synPacket: an IPv4 SYN from port with sequence number seq.
func synPacket(port int, seq uint32) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[20:], uint16(port))
	binary.BigEndian.PutUint32(pkt[24:], seq)
	return pkt
}

// testAttempt: an attempt without a socket, from port; a released one is kept for
// synRetransmitWindow, as release keeps one whose SYN the handle has not seen.
func testAttempt(port int, released bool) *winSynAttempt {
	a := &winSynAttempt{dial: &synDial{}}
	a.port.Store(int32(port))
	a.released.Store(released)
	if released {
		a.expires = time.Now().Add(synRetransmitWindow)
	}
	return a
}

func TestSynDivertOwner(t *testing.T) {
	live, ended, late := testAttempt(5000, false), testAttempt(5000, true), testAttempt(6000, true)
	ended.seq, ended.seqKnown = 1, true
	expired := testAttempt(8000, true)
	expired.expires = time.Now().Add(-time.Second)
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{live: {}, ended: {}, late: {}, expired: {}}}
	for i, tc := range []struct {
		pkt  []byte
		want *winSynAttempt
	}{
		{synPacket(5000, 7), live},     // its first SYN
		{synPacket(5000, 7), live},     // a retransmission
		{synPacket(5000, 1), ended},    // the SYN of a dial that has ended (dropped by forward)
		{synPacket(5000, 8), nil},      // another connection from the port
		{synPacket(6000, 9), late},     // an ended attempt's first SYN, taken late (forward then keeps it for synQueueWait)
		{synPacket(6000, 10), nil},     //
		{synPacket(7000, 1), nil},      // another program's
		{synPacket(8000, 1), nil},      // the port of an attempt whose time is up
		{synPacket(5000, 7)[:30], nil}, // too short
		{nil, nil},
	} {
		if got, _ := d.owner(tc.pkt, time.Now()); got != tc.want {
			t.Errorf("packet %d: the wrong attempt", i)
		}
	}
	if _, ok := d.attempts[expired]; ok || len(d.attempts) != 3 {
		t.Errorf("%d attempts; the one whose time is up is still there: %v", len(d.attempts), ok)
	}
}

// release: an attempt whose SYN the handle has seen, and whose socket is connected or
// closed, leaves the handle after synQueueWait (a retransmission already queued); one
// whose SYN it has not seen stays for synRetransmitWindow.
func TestSynDivertRelease(t *testing.T) {
	live, seen, unseen := testAttempt(5000, false), testAttempt(5001, false), testAttempt(5002, false)
	seen.seq, seen.seqKnown = 1, true
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{live: {}, seen: {}, unseen: {}}, live: 3}
	for a := range d.attempts {
		a.div = d
	}
	before := time.Now()
	seen.release()
	unseen.release()
	unseen.release() // a second time: nothing
	if _, ok := d.attempts[seen]; !ok {
		t.Error("an attempt whose SYN was seen is gone at once: a retransmission already queued would go out")
	} else if seen.expires.Before(before.Add(synQueueWait)) || seen.expires.After(time.Now().Add(synQueueWait)) {
		t.Errorf("kept until %v, want %v after its release", seen.expires, synQueueWait)
	}
	// a retransmission of its SYN that was queued before its socket connected: dropped
	w := &fakeSender{}
	retransmission := kernelSyn(5001)
	binary.BigEndian.PutUint32(retransmission[24:28], 1)
	d.forward(retransmission, new([winDivertAddressSize]byte), w)
	if len(w.pkts) != 0 {
		t.Error("a queued retransmission of a seen attempt's SYN went out after its release")
	}
	if _, ok := d.attempts[unseen]; !ok {
		t.Error("an attempt whose SYN was not seen is gone")
	} else if unseen.expires.Before(before.Add(synRetransmitWindow)) || unseen.expires.After(time.Now().Add(synRetransmitWindow)) {
		t.Errorf("kept until %v, want %v after its release", unseen.expires, synRetransmitWindow)
	}
	if d.live != 1 || d.closing || !seen.released.Load() || !unseen.released.Load() {
		t.Errorf("live %d, closing %v", d.live, d.closing)
	}
}

// fakeSender: WinDivert's checksum and send for forward, recorded.
type fakeSender struct {
	attempt   *winSynAttempt
	pkts      [][]byte
	rewritten []bool // attempt.rewritten() as each packet went out
	clocked   []bool // the clock of attempt had seen a SYN as each packet went out
	err       error
}

func (s *fakeSender) checksum(pkt []byte, addr *[winDivertAddressSize]byte) error { return nil }

func (s *fakeSender) sendPacket(h uintptr, pkt []byte, addr *[winDivertAddressSize]byte) error {
	s.pkts = append(s.pkts, append([]byte(nil), pkt...))
	s.rewritten = append(s.rewritten, s.attempt != nil && s.attempt.rewritten())
	s.clocked = append(s.clocked, s.attempt != nil && clockSeen(s.attempt.clock))
	return s.err
}

// clockSeen: c (nil: none) has the timestamp of a SYN.
func clockSeen(c *synClockCheck) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen
}

// kernelSyn: the SYN of testSyn with timestamps, from port.
func kernelSyn(port int) []byte {
	pkt := testSyn(false, 0x02, winWithTS...)
	binary.BigEndian.PutUint16(pkt[20:22], uint16(port))
	return pkt
}

func TestSynDivertForward(t *testing.T) {
	a := testAttempt(5000, false)
	a.target = synTargets["linux"]
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{a: {}}, live: 1}

	// the attempt counts its SYN as rewritten before it goes out: the connection can be
	// up, and a dial that shares the handle can ask, as soon as it is out
	w := &fakeSender{attempt: a}
	d.forward(kernelSyn(5000), takenAgo(0), w)
	if len(w.pkts) != 1 || !w.rewritten[0] {
		t.Fatalf("%d packets; rewritten as the SYN went out: %v", len(w.pkts), w.rewritten)
	}
	checkSyn(t, w.pkts[0], synTargets["linux"], 5000)

	// another program's SYN: unchanged
	w = &fakeSender{}
	other := kernelSyn(5999)
	d.forward(other, takenAgo(0), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], other) {
		t.Errorf("another program's SYN: %d packets", len(w.pkts))
	}

	// a send that fails fails the dial, which finish reads before rewritten
	failing := testAttempt(5001, false)
	failing.target = synTargets["linux"]
	d.attempts[failing] = struct{}{}
	w = &fakeSender{attempt: failing, err: synErrorf("WinDivertSend: test")}
	d.forward(kernelSyn(5001), takenAgo(0), w)
	if failing.dial.err == nil || !strings.Contains(failing.dial.err.Error(), "WinDivertSend: test") {
		t.Errorf("the dial of a failed send: %v", failing.dial.err)
	}

	// an attempt whose dial has ended before its SYN was seen takes the first SYN from
	// its port, drops it, and leaves after synQueueWait (a retransmission already queued
	// is dropped too): the next one (another program's, sent again) goes out
	ended := testAttempt(5002, true)
	d.attempts[ended] = struct{}{}
	w = &fakeSender{}
	d.forward(kernelSyn(5002), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Error("the SYN of an ended attempt went out")
	}
	synDiverts.Lock()
	expires := ended.expires
	synDiverts.Unlock()
	if _, ok := d.attempts[ended]; !ok || expires.After(time.Now().Add(synQueueWait)) {
		t.Errorf("the ended attempt after it dropped a SYN: kept %v, until %v", ok, expires)
	}
	// a queued retransmission, read a little later: dropped, and the stay does not grow
	synDiverts.Lock()
	expires = time.Now().Add(synQueueWait - time.Millisecond)
	ended.expires = expires
	synDiverts.Unlock()
	d.forward(kernelSyn(5002), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Error("a queued retransmission of the ended attempt's SYN went out")
	}
	synDiverts.Lock()
	if !ended.expires.Equal(expires) {
		t.Errorf("a second drop moved the stay from %v to %v", expires, ended.expires)
	}
	ended.expires = time.Now().Add(-50 * time.Millisecond)
	synDiverts.Unlock()
	again := kernelSyn(5002)
	d.forward(again, takenAgo(0), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], again) {
		t.Errorf("the SYN sent again: %d packets", len(w.pkts))
	}
}

// takenAgo: the address of a packet that the driver took ago before now (WinDivert's
// Timestamp, a QueryPerformanceCounter reading).
func takenAgo(ago time.Duration) *[winDivertAddressSize]byte {
	addr := new([winDivertAddressSize]byte)
	ticks := int64(ago.Seconds() * float64(qpcFrequency()))
	binary.LittleEndian.PutUint64(addr[:8], uint64(qpcNow()-ticks))
	return addr
}

func TestSynAge(t *testing.T) {
	if age := synAge(takenAgo(0)); age > 100*time.Millisecond {
		t.Errorf("a packet taken now: %v old", age)
	}
	if age := synAge(takenAgo(3 * time.Second)); age < 3*time.Second || age > 3*time.Second+100*time.Millisecond {
		t.Errorf("a packet taken 3 s ago: %v old", age)
	}
	// a timestamp ahead of now by more than synClockSkew is of another clock
	if age := synAge(takenAgo(-time.Second)); age != math.MaxInt64 {
		t.Errorf("a timestamp 1 s ahead of now: %v old", age)
	}
	addr := new([winDivertAddressSize]byte)
	binary.LittleEndian.PutUint64(addr[:8], 1<<63)
	if age := synAge(addr); age != math.MaxInt64 {
		t.Errorf("a negative timestamp: %v old", age)
	}

	// at 10 MHz, as on Windows 10: 10000 ticks in a millisecond
	f := qpcFrequency
	t.Cleanup(func() { qpcFrequency = f })
	qpcFrequency = func() int64 { return 10_000_000 }
	const now = 1 << 40
	for _, tc := range []struct {
		taken int64
		want  time.Duration
	}{
		{now, 0},
		{now - 2_500_000, synQueueTime},
		{now - 10_000_000 - 1, time.Second + 100*time.Nanosecond},
		{now + 5000, 0},               // ahead by half of synClockSkew: taken now
		{now + 10_000, 0},             // by synClockSkew
		{now + 10_001, math.MaxInt64}, // by more: another clock
		{now + 2_000_000_000, math.MaxInt64},
		{-1, math.MaxInt64}, // negative
	} {
		if got := qpcAge(tc.taken, now); got != tc.want {
			t.Errorf("taken %d, now %d: %v, want %v", tc.taken, int64(now), got, tc.want)
		}
	}
	// 1 Hz: whole seconds, and an age that a time.Duration cannot hold
	qpcFrequency = func() int64 { return 1 }
	if got := qpcAge(now-9_000_000_000, now); got != 9_000_000_000*time.Second {
		t.Errorf("9e9 ticks at 1 Hz: %v", got)
	}
	if got := qpcAge(0, now); got != math.MaxInt64 {
		t.Errorf("taken 0, 2^40 ticks at 1 Hz: %v, want math.MaxInt64", got)
	}
	// a frequency that cannot be read: every packet is old
	for _, freq := range []int64{0, -1} {
		qpcFrequency = func() int64 { return freq }
		if got := synAge(addrAt(qpcNow())); got != math.MaxInt64 {
			t.Errorf("frequency %d: a packet taken now is %v old", freq, got)
		}
		if got := qpcAge(now, now); got != math.MaxInt64 {
			t.Errorf("frequency %d: %v", freq, got)
		}
	}
}

// addrAt: the address of a packet whose Timestamp is taken.
func addrAt(taken int64) *[winDivertAddressSize]byte {
	addr := new([winDivertAddressSize]byte)
	binary.LittleEndian.PutUint64(addr[:8], uint64(taken))
	return addr
}

// The loopback check refuses a driver whose timestamps are far from QueryPerformanceCounter
// readings: forward gives it the timestamp of each SYN of the check before it sends the
// SYN. After the send, the check's dial could end first, and result would refuse a
// healthy host (no SYN seen).
func TestSynClockCheck(t *testing.T) {
	for _, tc := range []struct {
		ago  time.Duration
		want string // "": no error
	}{
		{0, ""},
		{synCheckTimeout - time.Second, ""}, // a busy host
		{-time.Second, "the loopback check: the WinDivert driver's timestamp of its SYN is ahead of QueryPerformanceCounter; "},
		{synCheckTimeout + time.Second, "the loopback check: the WinDivert driver's timestamp of its SYN is 6s old, longer than the check may take; "},
	} {
		a := testAttempt(5000, false)
		a.target = synTargets["linux"]
		a.clock = &synClockCheck{}
		d := &synDivert{attempts: map[*winSynAttempt]struct{}{a: {}}, live: 1}
		w := &fakeSender{attempt: a}
		d.forward(kernelSyn(5000), takenAgo(tc.ago), w)
		if len(w.pkts) != 1 || !w.rewritten[0] {
			t.Errorf("taken %v ago: the check's SYN did not go out as the target's", tc.ago)
		} else if !w.clocked[0] {
			t.Errorf("taken %v ago: the check's SYN went out before the check had its timestamp", tc.ago)
		}
		err := a.clock.result()
		if tc.want == "" && err != nil {
			t.Errorf("taken %v ago: %v", tc.ago, err)
		}
		if tc.want != "" && (err == nil || !strings.HasPrefix(err.Error(), "tcp_syn: "+tc.want) ||
			!strings.HasSuffix(err.Error(), synClockFix)) {
			t.Errorf("taken %v ago: %v, want %q", tc.ago, err, tc.want)
		}
	}
	// the first error stays
	c := &synClockCheck{}
	c.saw(takenAgo(-time.Second))
	c.saw(takenAgo(0))
	if err := c.result(); err == nil {
		t.Error("a timestamp ahead of the clock, then one that is not: no error")
	}
	if err := (&synClockCheck{}).result(); err == nil || !strings.Contains(err.Error(), "did not see the timestamp of its SYN") {
		t.Errorf("no SYN seen: %v", err)
	}
	if err := synClockError(-1, qpcNow()); err == nil || !strings.Contains(err.Error(), "is ahead of QueryPerformanceCounter") {
		t.Errorf("a negative timestamp: %v", err)
	}
	f := qpcFrequency
	t.Cleanup(func() { qpcFrequency = f })
	qpcFrequency = func() int64 { return 0 }
	if err := synClockError(qpcNow(), qpcNow()); err == nil || !strings.Contains(err.Error(), "QueryPerformanceFrequency gave no frequency") {
		t.Errorf("no frequency: %v", err)
	}
}

// slowConn: the socket of an attempt, not bound yet, whose Control takes delay: owner
// waits for it, as for a socket call on a busy host.
type slowConn struct{ delay time.Duration }

func (c slowConn) Control(f func(fd uintptr)) error {
	time.Sleep(c.delay)
	f(uintptr(syscall.InvalidHandle)) // getsockname and getpeername fail: no port, pending
	return nil
}
func (c slowConn) Read(f func(fd uintptr) bool) error  { return errors.ErrUnsupported }
func (c slowConn) Write(f func(fd uintptr) bool) error { return errors.ErrUnsupported }

// A SYN that no attempt sent is judged again as it goes out: owner can take long. A
// timestamp of another clock stays a drop, even when the clock has passed it by then.
func TestSynDivertSlowOwner(t *testing.T) {
	const delay = 100 * time.Millisecond
	slow := &winSynAttempt{conn: slowConn{delay}, dial: &synDial{}}
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{slow: {}}, live: 1}
	w := &fakeSender{}
	// 200 ms old before owner, 300 ms or more after
	d.forward(kernelSyn(42000), takenAgo(synQueueTime-50*time.Millisecond), w)
	if len(w.pkts) != 0 {
		t.Error("a SYN that became synQueueTime old while owner ran went out")
	}
	// taken now: about 100 ms old after owner
	fresh := kernelSyn(42001)
	d.forward(fresh, takenAgo(0), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], fresh) {
		t.Fatalf("another program's SYN, fresh after owner: %d packets", len(w.pkts))
	}
	// 50 ms ahead of the clock before owner, 50 ms old after
	d.forward(kernelSyn(42002), takenAgo(-50*time.Millisecond), w)
	if len(w.pkts) != 1 {
		t.Error("a SYN with a timestamp ahead of the clock went out")
	}
}

// forward judges a SYN by when the driver took it: read late, a SYN taken while an ended
// attempt stayed, or while the handle was blind, is still dropped, and a SYN that no
// attempt sent, taken synQueueTime ago or more, is dropped too.
func TestSynDivertLateSyn(t *testing.T) {
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{}}
	w := &fakeSender{}
	fresh := kernelSyn(41000)
	d.forward(fresh, takenAgo(synQueueTime-50*time.Millisecond), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], fresh) {
		t.Fatalf("another program's SYN, taken less than synQueueTime ago: %d packets", len(w.pkts))
	}
	d.forward(kernelSyn(41001), takenAgo(synQueueTime), w)
	if len(w.pkts) != 1 {
		t.Error("a SYN that no attempt sent, taken synQueueTime ago, went out")
	}

	// an ended attempt whose stay ended 100 ms ago; its SYN, taken 200 ms ago, is read now
	ended := testAttempt(41002, true)
	ended.expires = time.Now().Add(-100 * time.Millisecond)
	d.attempts[ended] = struct{}{}
	d.forward(kernelSyn(41002), takenAgo(200*time.Millisecond), w)
	if len(w.pkts) != 1 {
		t.Error("an ended attempt's SYN, taken before its stay ended and read after, went out")
	}
	again := kernelSyn(41002) // taken now: the attempt has left
	d.forward(again, takenAgo(0), w)
	if _, ok := d.attempts[ended]; ok || len(w.pkts) != 2 || !bytes.Equal(w.pkts[1], again) {
		t.Errorf("a SYN from the port after the stay: kept %v, %d packets", ok, len(w.pkts))
	}

	// the handle was blind until 100 ms ago; a SYN taken 200 ms ago, read now
	closed := testAttempt(0, false)
	closedSeenAt(closed, time.Now().Add(-synSettleWait-100*time.Millisecond))
	d.attempts[closed] = struct{}{}
	d.forward(kernelSyn(41003), takenAgo(200*time.Millisecond), w)
	if len(w.pkts) != 2 {
		t.Error("a SYN taken while the handle was blind, read after, went out")
	}
	other := kernelSyn(41004)
	d.forward(other, takenAgo(0), w)
	if len(w.pkts) != 3 || !bytes.Equal(w.pkts[2], other) {
		t.Errorf("another program's SYN after the blind time: %d packets", len(w.pkts))
	}
}

// fakeProc: a *syscall.Proc that calls fn (a func of uintptrs that returns a uintptr), for
// a winDivertAPI without the driver. Its address field is not exported: where it is
// missing, the test fails, so that a Go version without it is seen.
func fakeProc(t *testing.T, fn any) *syscall.Proc {
	t.Helper()
	f, ok := reflect.TypeOf(syscall.Proc{}).FieldByName("addr")
	if !ok || f.Type.Kind() != reflect.Uintptr {
		t.Fatal("syscall.Proc has no uintptr field addr in this Go version: fakeProc must set the address another way")
	}
	p := &syscall.Proc{Name: "fake"}
	*(*uintptr)(unsafe.Add(unsafe.Pointer(p), f.Offset)) = syscall.NewCallback(fn)
	return p
}

// The calls of fakeDivertAPI: WinDivertOpen (layer, priority, flags), WinDivertSetParam
// (handle, parameter, value), WinDivertShutdown, WinDivertClose; fail makes
// WinDivertSetParam fail.
var fakeDivert struct {
	sync.Mutex
	opened [][3]uintptr
	set    [][3]uintptr
	shut   []uintptr
	closed []uintptr
	fail   bool
	down   map[uintptr]chan struct{} // by handle, until WinDivertClose: closed by WinDivertShutdown
}

// fakeDivertDown: the channel that WinDivertShutdown of h closes (under fakeDivert).
func fakeDivertDown(h uintptr) chan struct{} {
	c := &fakeDivert
	if c.down == nil {
		c.down = map[uintptr]chan struct{}{}
	}
	if c.down[h] == nil {
		c.down[h] = make(chan struct{})
	}
	return c.down[h]
}

var (
	fakeDivertProcs   *winDivertAPI
	fakeDivertBuilt   sync.Once
	procSetLastError  = kernel32.NewProc("SetLastError")
	procRtlMoveMemory = kernel32.NewProc("RtlMoveMemory")
)

// fakeDivertHandle: the handle that fakeDivertAPI's WinDivertOpen gives.
const fakeDivertHandle = 0x5000

// fakeDivertAPI: a winDivertAPI without the driver, whose calls fakeDivert records. Its
// WinDivertGetParam says major version 2, and its WinDivertRecv takes no packet: it
// waits for WinDivertShutdown of the handle, then says ERROR_NO_DATA (which a callback
// cannot be sure to pass: the runtime can reset the last error on its way back). Built
// once: NewCallback keeps every callback until the process ends.
func fakeDivertAPI(t *testing.T) *winDivertAPI {
	t.Helper()
	c := &fakeDivert
	fakeDivertBuilt.Do(func() {
		fakeDivertProcs = &winDivertAPI{
			open: fakeProc(t, func(filter, layer, priority, flags uintptr) uintptr {
				c.Lock()
				defer c.Unlock()
				c.opened = append(c.opened, [3]uintptr{layer, priority, flags})
				return fakeDivertHandle
			}),
			getParam: fakeProc(t, func(h, param, value uintptr) uintptr {
				if param == winDivertParamMajor {
					major := uint64(2)
					procRtlMoveMemory.Call(value, uintptr(unsafe.Pointer(&major)), unsafe.Sizeof(major))
				}
				return 1
			}),
			setParam: fakeProc(t, func(h, param, value uintptr) uintptr {
				c.Lock()
				defer c.Unlock()
				c.set = append(c.set, [3]uintptr{h, param, value})
				if c.fail {
					procSetLastError.Call(uintptr(windows.ERROR_INVALID_PARAMETER))
					return 0
				}
				return 1
			}),
			recv: fakeProc(t, func(h, pkt, size, n, addr uintptr) uintptr {
				c.Lock()
				down := fakeDivertDown(h)
				c.Unlock()
				<-down
				procSetLastError.Call(uintptr(errWinDivertNoData))
				return 0
			}),
			shutdown: fakeProc(t, func(h, how uintptr) uintptr {
				c.Lock()
				defer c.Unlock()
				c.shut = append(c.shut, h)
				select {
				case <-fakeDivertDown(h):
				default:
					close(fakeDivertDown(h))
				}
				return 1
			}),
			close: fakeProc(t, func(h uintptr) uintptr {
				c.Lock()
				defer c.Unlock()
				c.closed = append(c.closed, h)
				delete(c.down, h)
				return 1
			}),
		}
	})
	if fakeDivertProcs == nil {
		t.Fatal("no fake WinDivert procs: syscall.Proc has no uintptr field addr in this Go version")
	}
	c.Lock()
	c.opened, c.set, c.shut, c.closed, c.fail, c.down = nil, nil, nil, nil, false, nil
	c.Unlock()
	return fakeDivertProcs
}

func TestSynQueueTime(t *testing.T) {
	api := fakeDivertAPI(t)
	c := &fakeDivert
	for _, fail := range []bool{false, true} {
		c.Lock()
		c.set, c.closed, c.fail = nil, nil, fail
		c.Unlock()
		err := api.setQueueTime(0x5000)
		c.Lock()
		if len(c.set) != 1 || c.set[0] != [3]uintptr{0x5000, winDivertParamQueueTime, 250} {
			t.Errorf("WinDivertSetParam calls: %v", c.set)
		}
		if !fail && (err != nil || len(c.closed) != 0) {
			t.Errorf("set: %v, closed %v", err, c.closed)
		}
		if fail && (err == nil || !strings.HasPrefix(err.Error(), "tcp_syn: WinDivertSetParam: ") ||
			len(c.closed) != 1 || c.closed[0] != 0x5000) {
			t.Errorf("refused: %v, closed %v", err, c.closed)
		}
		c.Unlock()
	}
}

// synOpen sets the queue time of the handle that it opens, and closes the handle when
// the driver refuses it.
func TestSynOpenSetsQueueTime(t *testing.T) {
	api := fakeDivertAPI(t)
	// the priority of this process, claimed already: processPriority makes no call
	p := &winDivertPriorityClaim
	p.Lock()
	if p.mutex == 0 {
		p.mutex, p.priority = windows.Handle(1), winDivertPriority
		t.Cleanup(func() {
			p.Lock()
			p.mutex, p.priority = 0, 0
			p.Unlock()
		})
	}
	priority := p.priority
	p.Unlock()
	c := &fakeDivert
	for _, fail := range []bool{false, true} {
		c.Lock()
		c.opened, c.set, c.closed, c.fail = nil, nil, nil, fail
		c.Unlock()
		h, err := synOpen(api, netip.MustParseAddrPort("192.0.2.1:443"))
		c.Lock()
		if len(c.opened) != 1 || c.opened[0] != [3]uintptr{winDivertLayerNetwork, uintptr(uint16(priority)), 0} {
			t.Errorf("WinDivertOpen calls: %v", c.opened)
		}
		if len(c.set) != 1 || c.set[0] != [3]uintptr{fakeDivertHandle, winDivertParamQueueTime, 250} {
			t.Errorf("WinDivertSetParam calls: %v, want the queue time of the handle", c.set)
		}
		if !fail && (h != fakeDivertHandle || err != nil || len(c.closed) != 0) {
			t.Errorf("opened: %#x %v, closed %v", h, err, c.closed)
		}
		if fail && (h != 0 || err == nil || !strings.HasPrefix(err.Error(), "tcp_syn: WinDivertSetParam: ") ||
			len(c.closed) != 1 || c.closed[0] != fakeDivertHandle) {
			t.Errorf("refused: %#x %v, closed %v", h, err, c.closed)
		}
		c.Unlock()
	}
}

// The loopback check without the driver: check gives its dial a context with the clock
// that it reads, control gives that clock to the dial's attempt (and none to the
// attempt of a session's dial), and the dial gives up after synCheckTimeout. loadWinDivert
// gives fakeDivertAPI, and synOpen takes the SYN of the attempt that opens the handle as
// forward would (the check reads its timestamp, then it goes out as the target's): the
// kernel sends the real SYN, which no driver takes.
func TestSynCheckWiring(t *testing.T) {
	s := &tcpSyn{target: synTargets["linux"]}
	sd, ok := s.checkDialer().(synDialer)
	nd, okInner := sd.inner.(*net.Dialer)
	if !ok || !okInner {
		t.Fatalf("the check's dialer is %T", s.checkDialer())
	}
	if nd.Timeout != synCheckTimeout || nd.ControlContext == nil {
		t.Errorf("the check's dialer: timeout %v, want %v; ControlContext set: %v", nd.Timeout, synCheckTimeout, nd.ControlContext != nil)
	}

	api := fakeDivertAPI(t)
	winDivertLoad.Lock()
	loaded := winDivertLoad.api
	winDivertLoad.api = api
	winDivertLoad.Unlock()
	open := synOpen
	t.Cleanup(func() {
		synOpen = open
		winDivertLoad.Lock()
		winDivertLoad.api = loaded
		winDivertLoad.Unlock()
	})
	var (
		attempt *winSynAttempt              // the attempt that opened the last handle
		dst     netip.AddrPort              // its address
		stamp   *[winDivertAddressSize]byte // the timestamp of its SYN (nil: the driver takes none)
	)
	// control runs synOpen in the dial, before the connect
	synOpen = func(_ *winDivertAPI, to netip.AddrPort) (uintptr, error) {
		synDiverts.Lock()
		attempt, dst = nil, to
		if d := synDiverts.m[to.String()]; d != nil {
			for a := range d.attempts {
				attempt = a
			}
		}
		synDiverts.Unlock()
		if attempt == nil {
			return 0, synErrorf("no attempt opens the handle of %s", to)
		}
		if stamp != nil {
			if attempt.clock != nil {
				attempt.clock.saw(stamp)
			}
			attempt.sent.Store(true)
		}
		return fakeDivertHandle, nil
	}
	// the handle closed after the dial, and left synDiverts
	closed := func(what string) {
		t.Helper()
		synDiverts.Lock()
		_, left := synDiverts.m[dst.String()]
		synDiverts.Unlock()
		c := &fakeDivert
		c.Lock()
		shut, closes := c.shut, c.closed
		c.shut, c.closed = nil, nil
		c.Unlock()
		if left || len(shut) != 1 || len(closes) != 1 || closes[0] != fakeDivertHandle {
			t.Errorf("%s: the handle is still in synDiverts: %v; shut down %v, closed %v", what, left, shut, closes)
		}
	}

	// the check's context: its clock reaches the attempt
	ln := echoListener(t, "tcp4", "127.0.0.1:0")
	clock := &synClockCheck{}
	stamp = takenAgo(0)
	conn, err := s.checkDialer().DialContext(context.WithValue(context.Background(), synClockKey{}, clock), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("the check's dial: %v", err)
	}
	conn.Close()
	if attempt.clock != clock {
		t.Errorf("the attempt of the check's dial has clock %p, want the check's %p", attempt.clock, clock)
	}
	closed("the check's dial")
	// a session's dial: no clock
	conn, err = s.checkDialer().DialContext(context.Background(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("a session's dial: %v", err)
	}
	conn.Close()
	if attempt.clock != nil {
		t.Error("the attempt of a session's dial has the clock of a loopback check")
	}
	closed("a session's dial")

	// check itself: the result of the clock that its attempt had
	for _, tc := range []struct {
		name  string
		stamp *[winDivertAddressSize]byte
		want  string // "": no error
	}{
		{"a SYN taken now", takenAgo(0), ""},
		{"a timestamp ahead of the clock", takenAgo(-time.Second),
			"tcp_syn: the loopback check: the WinDivert driver's timestamp of its SYN is ahead of QueryPerformanceCounter"},
		{"no SYN taken", nil, "did not pass through the filter driver"},
	} {
		stamp = tc.stamp
		err := s.check()
		if tc.want == "" && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		closed(tc.name)
	}
}

// closedSeenAt: as if the close of a's socket, its port not read, had been seen at t.
func closedSeenAt(a *winSynAttempt, t time.Time) {
	at := int64(t.Sub(synClock))
	if at == 0 {
		at = 1
	}
	a.closedSeen.Store(at)
}

// The reviewer's probe: a dial cancelled right after ConnectEx. Go closes the socket
// before anything read its port, and its SYN waits in the handle. Once the close is
// seen, before or after the release, the attempt makes the handle drop every SYN that
// no attempt sent, for synSettleWait: that SYN does not leave as this host's. Another
// handle is unaffected.
func TestSynDivertUnknownPort(t *testing.T) {
	conn := loopbackConn(t)
	port := conn.LocalAddr().(*net.TCPAddr).Port
	rc, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close() // before its port was read
	ended := &winSynAttempt{conn: rc, dial: &synDial{}}
	live := testAttempt(6000, false) // another dial to the address keeps the handle open
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{ended: {}, live: {}}, live: 2}
	ended.div, live.div = d, d
	w := &fakeSender{}
	// Go closes a cancelled dial's socket before the dial returns and releases it: its
	// SYN, taken in between, is dropped too
	d.forward(kernelSyn(port), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Errorf("the queued SYN of an attempt closed before its release (port %d) went out unchanged", port)
	}
	ended.release()
	if ended.localPort() != 0 {
		t.Fatal("the port of a closed socket was read")
	}
	d.forward(kernelSyn(port), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Errorf("the queued SYN of the ended attempt (port %d) went out unchanged", port)
	}
	// another program's SYN to the address meanwhile: dropped too (its kernel sends it again)
	d.forward(kernelSyn(port+1), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Error("a SYN that no attempt sent went out while the handle is blind")
	}

	// the handle of another address, with an attempt of its own: unaffected
	other := &synDivert{attempts: map[*winSynAttempt]struct{}{testAttempt(6001, false): {}}, live: 1}
	pkt := kernelSyn(7000)
	copy(pkt[16:20], []byte{203, 0, 113, 9})
	other.forward(pkt, takenAgo(0), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], pkt) {
		t.Errorf("another address's SYN from another port: %d packets", len(w.pkts))
	}

	// synSettleWait after the close was seen: another program's SYNs go out again
	until, ok := ended.blindUntil()
	if !ok || until.After(time.Now().Add(synSettleWait)) || until.Before(time.Now()) {
		t.Errorf("blind until %v (%v), want up to %v from the close", until, ok, synSettleWait)
	}
	closedSeenAt(ended, time.Now().Add(-synSettleWait-50*time.Millisecond))
	again := kernelSyn(port + 1)
	d.forward(again, takenAgo(0), w)
	if len(w.pkts) != 2 || !bytes.Equal(w.pkts[1], again) {
		t.Errorf("after synSettleWait: %d packets", len(w.pkts))
	}

	// the handle closes once that time has passed: not blind again (an attempt released
	// long before while other dials kept the handle open)
	synDiverts.Lock()
	d.closing, d.closedAt = true, time.Now()
	synDiverts.Unlock()
	late := kernelSyn(port + 2)
	d.forward(late, takenAgo(0), w)
	if len(w.pkts) != 3 || !bytes.Equal(w.pkts[2], late) {
		t.Errorf("another program's SYN while the handle closes after the blind time: %d packets", len(w.pkts))
	}

	// the handle began to close within that time (settle can take synSettleWait, then
	// the drain forwards what the driver holds): it stays blind until it has closed. The
	// ended attempt's own SYN was taken within the time; one taken after it is another
	// program's, dropped as a margin (its kernel sends it again)
	synDiverts.Lock()
	until, _ = ended.blindUntil()
	d.closedAt = until.Add(-50 * time.Millisecond)
	synDiverts.Unlock()
	d.forward(kernelSyn(port+3), takenAgo(0), w)
	if len(w.pkts) != 3 {
		t.Errorf("another program's SYN went out in the drain of a handle that began to close while blind")
	}
	// the ended attempt's SYN, taken before the time ended and read in the drain: dropped
	d.forward(kernelSyn(port), takenAgo(time.Since(until)+50*time.Millisecond), w)
	if len(w.pkts) != 3 {
		t.Errorf("the ended attempt's SYN went out unchanged in the closing handle's drain")
	}
}

// An attempt whose socket closes after its release, before its port was read: the
// handle is blind from when the close is seen, for synSettleWait.
func TestSynDivertClosedAfterRelease(t *testing.T) {
	conn := loopbackConn(t)
	port := conn.LocalAddr().(*net.TCPAddr).Port
	rc, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	ended := &winSynAttempt{conn: rc, dial: &synDial{}}
	live := testAttempt(6000, false)
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{ended: {}, live: {}}, live: 2}
	ended.div, live.div = d, d
	// released while open; its port is not read here (an unbound socket's would not be)
	synDiverts.Lock()
	ended.released.Store(true)
	ended.expires = time.Now().Add(synRetransmitWindow)
	d.live--
	synDiverts.Unlock()
	conn.Close()
	w := &fakeSender{}
	d.forward(kernelSyn(port), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Errorf("the queued SYN of an attempt closed after its release (port %d) went out unchanged", port)
	}
	if until, ok := ended.blindUntil(); !ok || until.After(time.Now().Add(synSettleWait)) {
		t.Errorf("blind until %v (%v), want up to %v from when the close was seen", until, ok, synSettleWait)
	}
}

// The blind time starts when the close is first seen, whoever sees it (finish, settle),
// and lasts synSettleWait, also while the attempt still dials: a dial that goes on to
// other addresses does not keep the handle blind.
func TestSynDivertBlindTimeFromClose(t *testing.T) {
	conn := loopbackConn(t)
	rc, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	dialing := &winSynAttempt{conn: rc, dial: &synDial{}}
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{dialing: {}}, live: 1}
	dialing.div = d
	if dialing.pending() || dialing.localPort() != 0 { // finish and settle read it so
		t.Fatal("a closed socket is pending or has a port")
	}
	if _, ok := dialing.blindUntil(); !ok {
		t.Fatal("the close of a socket whose port was not read was not kept")
	}
	// seen again later: the time stays from the first (moved back, so that a Store of the
	// second sight would differ from it even where the clock moves in steps)
	closedSeenAt(dialing, time.Now().Add(-100*time.Millisecond))
	first, _ := dialing.blindUntil()
	dialing.pending()
	if again, _ := dialing.blindUntil(); !again.Equal(first) {
		t.Errorf("blind until %v, then %v: the time moved", first, again)
	}
	w := &fakeSender{}
	d.forward(kernelSyn(40001), takenAgo(0), w)
	if len(w.pkts) != 0 {
		t.Error("another program's SYN went out right after the close was seen")
	}
	closedSeenAt(dialing, time.Now().Add(-synSettleWait-50*time.Millisecond))
	other := kernelSyn(40002)
	d.forward(other, takenAgo(0), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], other) {
		t.Errorf("another program's SYN synSettleWait after the close, the attempt not released: %d packets", len(w.pkts))
	}
}

// sockConn: a syscall.RawConn of a socket made here (bound or not when the test says).
type sockConn struct{ fd syscall.Handle }

func (c *sockConn) Control(f func(fd uintptr)) error    { f(uintptr(c.fd)); return nil }
func (c *sockConn) Read(f func(fd uintptr) bool) error  { return errors.ErrUnsupported }
func (c *sockConn) Write(f func(fd uintptr) bool) error { return errors.ErrUnsupported }

// A socket not bound yet when its dial ended: it sends no SYN before it is bound, so the
// handle is not blind; pending (which settle polls) reads its port once it is bound,
// and its own SYN is dropped.
func TestSynDivertPortLearned(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Closesocket(fd)
	ended := &winSynAttempt{conn: &sockConn{fd: fd}, dial: &synDial{}}
	live := testAttempt(6000, false)
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{ended: {}, live: {}}, live: 2}
	ended.div, live.div = d, d
	ended.release()
	w := &fakeSender{}
	// an open socket sends no SYN before it is bound: another program's SYN goes out
	first := kernelSyn(9998)
	d.forward(first, takenAgo(0), w)
	if len(w.pkts) != 1 || !bytes.Equal(w.pkts[0], first) {
		t.Errorf("another program's SYN while an ended attempt's socket is open and not bound: %d packets", len(w.pkts))
	}
	// Go binds the socket inside its connect
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if !ended.pending() {
		t.Error("a socket bound and not connected is not pending")
	}
	port := int(ended.port.Load())
	if port == 0 {
		t.Fatal("pending did not keep the port")
	}
	other := kernelSyn(9999)
	d.forward(other, takenAgo(0), w)
	if len(w.pkts) != 2 || !bytes.Equal(w.pkts[1], other) {
		t.Errorf("another program's SYN once the port is known: %d packets", len(w.pkts))
	}
	// the ended attempt's own SYN: dropped
	d.forward(kernelSyn(port), takenAgo(0), w)
	if len(w.pkts) != 2 {
		t.Error("the SYN of the ended attempt went out")
	}
}

// A junction to another drive: the drive of the files themselves is checked, not only the
// drive of TAMAMO_WINDIVERT.
func TestLoadWinDivertChecksFinalDrive(t *testing.T) {
	winDivertLoad.Lock()
	loaded := winDivertLoad.api != nil
	winDivertLoad.Unlock()
	if loaded {
		t.Skip("WinDivert is already loaded in this process")
	}
	dir := t.TempDir()
	target, link := filepath.Join(dir, "real"), filepath.Join(dir, "link")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"WinDivert.dll", "WinDivert64.sys"} {
		if err := os.WriteFile(filepath.Join(target, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	// the real volume of a file in TEMP: a fixed drive
	if root, err := volumeRoot(filepath.Join(target, "WinDivert.dll")); err != nil || driveKind(root) != "" {
		t.Fatalf("the volume of %s: %q %v (%s)", target, root, err, driveKind(root))
	}
	// the junction's target as if on a drive letter that names no drive (a USB stick taken out)
	free := ""
	if drives, err := windows.GetLogicalDrives(); err == nil {
		for c := 'Z'; c >= 'D'; c-- {
			if drives&(1<<(c-'A')) == 0 {
				free = string(c) + `:\`
				break
			}
		}
	}
	if free == "" {
		t.Skip("no free drive letter")
	}
	root := volumeRoot
	volumeRoot = func(path string) (string, error) {
		if strings.HasPrefix(strings.ToLower(path), strings.ToLower(target)+`\`) {
			return free, nil
		}
		return root(path)
	}
	t.Cleanup(func() { volumeRoot = root })
	t.Setenv("TAMAMO_WINDIVERT", link)
	_, err := loadWinDivert()
	if err == nil || !strings.Contains(err.Error(), wantLoadError("must be on a local drive; the drive of WinDivert.dll, past links, is not a fixed drive")) {
		t.Errorf("a junction to another drive: %v", err)
	} else if strings.Contains(err.Error(), dir) {
		t.Errorf("the error names the path: %v", err)
	}
	if err := os.Remove(filepath.Join(target, "WinDivert.dll")); err != nil {
		t.Errorf("the files were not let go: %v", err)
	}
}

// ERROR_ACCESS_DENIED from the namespace of a process whose token has the Administrators
// group: reported as it is, not kept as errNotAdministrator.
func TestProcessPriorityAccessDenied(t *testing.T) {
	c := &winDivertPriorityClaim
	c.Lock()
	if c.mutex != 0 {
		c.Unlock()
		t.Skip("this process has claimed its priority")
	}
	savedErr, savedNS := c.err, c.namespace
	c.err, c.namespace = nil, 0
	c.Unlock()
	isAdmin, open := tokenIsAdmin, openNamespace
	tokenIsAdmin = func(*windows.SID) (bool, error) { return true, nil }
	openNamespace = func(string, *windows.SID, *windows.SecurityAttributes) (windows.Handle, error) {
		return 0, windows.ERROR_ACCESS_DENIED
	}
	t.Cleanup(func() {
		tokenIsAdmin, openNamespace = isAdmin, open
		c.Lock()
		c.err, c.namespace = savedErr, savedNS
		c.Unlock()
	})
	_, err := processPriority()
	if err == nil || err == errNotAdministrator || !strings.Contains(err.Error(), "the WinDivert priority of this process") {
		t.Errorf("an administrator's access denied: %v", err)
	}
	c.Lock()
	kept := c.err
	c.Unlock()
	if kept != nil {
		t.Errorf("kept for the process: %v", kept)
	}
	// the token without the group: errNotAdministrator, kept
	tokenIsAdmin = func(*windows.SID) (bool, error) { return false, nil }
	if _, err := processPriority(); err != errNotAdministrator {
		t.Errorf("not an administrator: %v", err)
	}
}

// waitCtx: a context that says when a dial starts to wait on it.
type waitCtx struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *waitCtx) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

// The first attempt to an address opens its handle without holding synDiverts; the
// attempts to the address meanwhile wait for it and get its error.
func TestSynDivertOpening(t *testing.T) {
	opening, failNow := make(chan struct{}), make(chan struct{})
	var opens atomic.Int32
	open := synOpen
	synOpen = func(*winDivertAPI, netip.AddrPort) (uintptr, error) {
		if opens.Add(1) == 1 {
			close(opening)
		}
		<-failNow
		return 0, synErrorf("WinDivertOpen: test")
	}
	t.Cleanup(func() { synOpen = open })
	dst := netip.MustParseAddrPort("192.0.2.1:443")

	first := make(chan error, 1)
	go func() { first <- (&winSynAttempt{}).divert(context.Background(), dst) }()
	<-opening
	if !synDiverts.TryLock() {
		t.Fatal("synDiverts is held while the handle opens")
	}
	synDiverts.Unlock()

	// one that waits, and one whose dial is cancelled meanwhile
	waiter := &waitCtx{Context: context.Background(), waiting: make(chan struct{})}
	second := make(chan error, 1)
	go func() { second <- (&winSynAttempt{}).divert(waiter, dst) }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&winSynAttempt{}).divert(ctx, dst); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled dial: %v", err)
	}
	<-waiter.waiting

	close(failNow)
	for _, c := range []chan error{first, second} {
		select {
		case err := <-c:
			if err == nil || !strings.Contains(err.Error(), "WinDivertOpen: test") {
				t.Errorf("%v, want the open's error", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a dial still waits")
		}
	}
	if n := opens.Load(); n != 1 {
		t.Errorf("%d opens, want 1", n)
	}
	synDiverts.Lock()
	_, left := synDiverts.m[dst.String()]
	synDiverts.Unlock()
	if left {
		t.Error("the failed handle is still in synDiverts")
	}
}
