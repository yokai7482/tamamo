//go:build windows

package native

// Negotiate through SSPI, as Chrome's HttpAuthSSPI: the "Negotiate" package, the
// service principal HTTP/host, no context flags (Chrome asks for none without
// delegation), the logged-on user's credentials or the proxy URL's
// (SEC_WINNT_AUTH_IDENTITY, DOMAIN\user or a UPN).

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// negotiateTakesCredentials: SSPI answers with the proxy URL's credentials too.
const negotiateTakesCredentials = true

var (
	secur32                       = windows.NewLazySystemDLL("secur32.dll")
	procAcquireCredentialsHandle  = secur32.NewProc("AcquireCredentialsHandleW")
	procInitializeSecurityContext = secur32.NewProc("InitializeSecurityContextW")
	procDeleteSecurityContext     = secur32.NewProc("DeleteSecurityContext")
	procFreeCredentialsHandle     = secur32.NewProc("FreeCredentialsHandle")
	procFreeContextBuffer         = secur32.NewProc("FreeContextBuffer")
)

const (
	secpkgCredOutbound          = 2
	secbufferVersion            = 0
	secbufferToken              = 2
	securityNativeDrep          = 0x10
	iscReqAllocateMemory        = 0x100 // SSPI allocates the output token; nothing on the wire
	secEOK                      = 0
	secIContinueNeeded          = 0x00090312
	secWinntAuthIdentityUnicode = 2
)

type secHandle struct{ lower, upper uintptr }

// secBuffer, secBufferDesc, secWinntAuthIdentity: SecBuffer, SecBufferDesc and
// SEC_WINNT_AUTH_IDENTITY_W.
type secBuffer struct {
	size uint32
	typ  uint32
	buf  *byte
}

type secBufferDesc struct {
	version uint32
	count   uint32
	buffers *secBuffer
}

type secWinntAuthIdentity struct {
	user        *uint16
	userLen     uint32
	domain      *uint16
	domainLen   uint32
	password    *uint16
	passwordLen uint32
	flags       uint32
}

// sspiError: an SSPI status with the system's text for it.
func sspiError(call string, status uintptr) error {
	return fmt.Errorf("Negotiate: %s: %v (0x%08X)", call, windows.Errno(status), uint32(status))
}

type sspiContext struct {
	cred    secHandle
	ctx     secHandle
	started bool // ctx holds a context
	done    bool
	target  *uint16
}

func newNegotiateContext(host, user, pass string, explicit bool) (negotiateContext, error) {
	if err := procInitializeSecurityContext.Find(); err != nil {
		return nil, fmt.Errorf("Negotiate: %w", err)
	}
	target, err := windows.UTF16PtrFromString("HTTP/" + host)
	if err != nil {
		return nil, errors.New("Negotiate: the proxy's host name holds a NUL")
	}
	pkg, _ := windows.UTF16PtrFromString("Negotiate")
	var identity *secWinntAuthIdentity
	if explicit {
		name, domain := ntlmUser(user)
		u, err1 := windows.UTF16FromString(name)
		d, err2 := windows.UTF16FromString(domain)
		p, err3 := windows.UTF16FromString(pass)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errors.New("Negotiate: the proxy URL's credentials hold a NUL")
		}
		identity = &secWinntAuthIdentity{
			user: &u[0], userLen: uint32(len(u) - 1),
			domain: &d[0], domainLen: uint32(len(d) - 1),
			password: &p[0], passwordLen: uint32(len(p) - 1),
			flags: secWinntAuthIdentityUnicode,
		}
	}
	c := &sspiContext{target: target}
	var expiry int64
	status, _, _ := procAcquireCredentialsHandle.Call(0, uintptr(unsafe.Pointer(pkg)), secpkgCredOutbound, 0,
		uintptr(unsafe.Pointer(identity)), 0, 0, uintptr(unsafe.Pointer(&c.cred)), uintptr(unsafe.Pointer(&expiry)))
	if status != secEOK {
		return nil, sspiError("AcquireCredentialsHandle", status)
	}
	return c, nil
}

func (c *sspiContext) step(in []byte) ([]byte, bool, error) {
	if c.done {
		return nil, false, errors.New("Negotiate: the proxy sent a token after the context was complete")
	}
	var inDesc *secBufferDesc
	var inBuf secBuffer
	if len(in) > 0 {
		inBuf = secBuffer{size: uint32(len(in)), typ: secbufferToken, buf: &in[0]}
		inDesc = &secBufferDesc{version: secbufferVersion, count: 1, buffers: &inBuf}
	}
	outBuf := secBuffer{typ: secbufferToken}
	outDesc := secBufferDesc{version: secbufferVersion, count: 1, buffers: &outBuf}
	var ctxIn *secHandle
	if c.started {
		ctxIn = &c.ctx
	}
	var attrs uint32
	var expiry int64
	status, _, _ := procInitializeSecurityContext.Call(uintptr(unsafe.Pointer(&c.cred)), uintptr(unsafe.Pointer(ctxIn)),
		uintptr(unsafe.Pointer(c.target)), iscReqAllocateMemory, 0, securityNativeDrep, uintptr(unsafe.Pointer(inDesc)), 0,
		uintptr(unsafe.Pointer(&c.ctx)), uintptr(unsafe.Pointer(&outDesc)), uintptr(unsafe.Pointer(&attrs)),
		uintptr(unsafe.Pointer(&expiry)))
	var out []byte
	if outBuf.buf != nil {
		out = append([]byte(nil), unsafe.Slice(outBuf.buf, outBuf.size)...)
		procFreeContextBuffer.Call(uintptr(unsafe.Pointer(outBuf.buf)))
	}
	switch status {
	case secEOK:
		c.started, c.done = true, true
	case secIContinueNeeded:
		c.started = true
	default:
		return nil, false, sspiError("InitializeSecurityContext", status)
	}
	return out, c.done, nil
}

func (c *sspiContext) close() {
	if c.started {
		procDeleteSecurityContext.Call(uintptr(unsafe.Pointer(&c.ctx)))
		c.started = false
	}
	if c.cred != (secHandle{}) {
		procFreeCredentialsHandle.Call(uintptr(unsafe.Pointer(&c.cred)))
		c.cred = secHandle{}
	}
}
