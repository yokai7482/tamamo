//go:build windows

package native

// WinDivert's files and the handles' bookkeeping, without the driver.

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		{"O:S-1-5-21-1-2-3-1001D:(A;;FA;;;BA)", unsafeFileAccess, "its owner, an account of this computer"},
		{"O:BAD:(A;;FA;;;S-1-5-21-1-2-3-1001)", unsafeFileAccess, "an account of this computer"},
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
	for _, tc := range []struct{ env, want string }{
		{`\\host\share\WinDivert.dll`, "must be on a local drive"},
		{`\\?\C:\WinDivert.dll`, "must be on a local drive"},
		{`\\.\C:\WinDivert.dll`, "must be on a local drive"},
		{dir, "WinDivert.dll can be changed by its owner"},
	} {
		t.Setenv("TAMAMO_WINDIVERT", tc.env)
		_, err := loadWinDivert()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("TAMAMO_WINDIVERT=%q: %v, want %q", tc.env, err, tc.want)
		} else if strings.Contains(err.Error(), dir) {
			t.Errorf("the error names the path: %v", err)
		}
	}
	// the files were let go
	if err := os.Remove(filepath.Join(dir, "WinDivert.dll")); err != nil {
		t.Error(err)
	}
}

func TestProcessPriority(t *testing.T) {
	p, err := processPriority()
	if err != nil {
		t.Fatal(err)
	}
	if p < winDivertPriority || p >= winDivertPriority+1000 {
		t.Errorf("priority %d", p)
	}
	if again, _ := processPriority(); again != p {
		t.Errorf("a second claim: %d, then %d", p, again)
	}
	// another process with the next free one: the name is taken
	name, _ := windows.UTF16PtrFromString(fmt.Sprintf(`Global\tamamo-windivert-%d`, int(p)-winDivertPriority))
	h, err := windows.CreateMutex(nil, false, name)
	if h != 0 {
		windows.CloseHandle(h)
	}
	if err != windows.ERROR_ALREADY_EXISTS {
		t.Errorf("the claimed name: %v, want it taken", err)
	}
}

// synPacket: an IPv4 SYN from port with sequence number seq.
func synPacket(port int, seq uint32) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[20:], uint16(port))
	binary.BigEndian.PutUint32(pkt[24:], seq)
	return pkt
}

func TestSynDivertOwner(t *testing.T) {
	attempt := func(port int, released bool) *winSynAttempt {
		a := &winSynAttempt{}
		a.port.Store(int32(port))
		a.released.Store(released)
		return a
	}
	live, ended, late := attempt(5000, false), attempt(5000, true), attempt(6000, true)
	ended.seq, ended.seqKnown = 1, true
	d := &synDivert{attempts: map[*winSynAttempt]struct{}{live: {}, ended: {}, late: {}}}
	for i, tc := range []struct {
		pkt  []byte
		want *winSynAttempt
	}{
		{synPacket(5000, 7), live},     // its first SYN
		{synPacket(5000, 7), live},     // a retransmission
		{synPacket(5000, 1), ended},    // the SYN of a dial that has ended (dropped by run)
		{synPacket(5000, 8), nil},      // another connection from the port
		{synPacket(6000, 9), late},     // an ended attempt's first SYN, taken late
		{synPacket(6000, 10), nil},     //
		{synPacket(7000, 1), nil},      // another program's
		{synPacket(5000, 7)[:30], nil}, // too short
		{nil, nil},
	} {
		if got := d.owner(tc.pkt); got != tc.want {
			t.Errorf("packet %d: the wrong attempt", i)
		}
	}
}
