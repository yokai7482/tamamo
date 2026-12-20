//go:build windows

package native

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os/user"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procAcceptSecurityContext  = secur32.NewProc("AcceptSecurityContext")
	procQueryContextAttributes = secur32.NewProc("QueryContextAttributesW")
)

const (
	secpkgCredInbound    = 1
	ascReqAllocateMemory = 0x100
	secpkgAttrNames      = 1
	secELogonDenied      = 0x8009030C
)

// sspiServer: the proxy's side of Negotiate (AcceptSecurityContext), as IIS or
// Forefront TMG run it.
type sspiServer struct {
	cred, ctx secHandle
	started   bool
}

func newSSPIServer(t *testing.T) *sspiServer {
	s := &sspiServer{}
	pkg, _ := windows.UTF16PtrFromString("Negotiate")
	var expiry int64
	status, _, _ := procAcquireCredentialsHandle.Call(0, uintptr(unsafe.Pointer(pkg)), secpkgCredInbound, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&s.cred)), uintptr(unsafe.Pointer(&expiry)))
	if status != secEOK {
		t.Errorf("server AcquireCredentialsHandle: %v", sspiError("AcquireCredentialsHandle", status))
		return nil
	}
	return s
}

func (s *sspiServer) accept(in []byte) ([]byte, uintptr) {
	inBuf := secBuffer{size: uint32(len(in)), typ: secbufferToken, buf: &in[0]}
	inDesc := secBufferDesc{version: secbufferVersion, count: 1, buffers: &inBuf}
	outBuf := secBuffer{typ: secbufferToken}
	outDesc := secBufferDesc{version: secbufferVersion, count: 1, buffers: &outBuf}
	var ctxIn *secHandle
	if s.started {
		ctxIn = &s.ctx
	}
	var attrs uint32
	var expiry int64
	status, _, _ := procAcceptSecurityContext.Call(uintptr(unsafe.Pointer(&s.cred)), uintptr(unsafe.Pointer(ctxIn)),
		uintptr(unsafe.Pointer(&inDesc)), ascReqAllocateMemory, securityNativeDrep, uintptr(unsafe.Pointer(&s.ctx)),
		uintptr(unsafe.Pointer(&outDesc)), uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&expiry)))
	if status == secEOK || status == secIContinueNeeded {
		s.started = true
	}
	var out []byte
	if outBuf.buf != nil {
		out = append([]byte(nil), unsafe.Slice(outBuf.buf, outBuf.size)...)
		procFreeContextBuffer.Call(uintptr(unsafe.Pointer(outBuf.buf)))
	}
	return out, status
}

// user: the client's name, DOMAIN\user.
func (s *sspiServer) user() string {
	var names struct{ name *uint16 }
	if status, _, _ := procQueryContextAttributes.Call(uintptr(unsafe.Pointer(&s.ctx)), secpkgAttrNames,
		uintptr(unsafe.Pointer(&names))); status != secEOK || names.name == nil {
		return fmt.Sprintf("(QueryContextAttributes 0x%08X)", uint32(status))
	}
	defer procFreeContextBuffer.Call(uintptr(unsafe.Pointer(names.name)))
	return windows.UTF16PtrToString(names.name)
}

func (s *sspiServer) close() {
	if s.started {
		procDeleteSecurityContext.Call(uintptr(unsafe.Pointer(&s.ctx)))
	}
	procFreeCredentialsHandle.Call(uintptr(unsafe.Pointer(&s.cred)))
}

// sspiProxy: a CONNECT proxy that authenticates with SSPI's Negotiate, one
// context per connection.
type sspiProxy struct {
	ln       net.Listener
	mu       sync.Mutex
	conns    int
	authLog  []string
	users    []string
	statuses []uint32 // the failed AcceptSecurityContext calls
}

func newSSPIProxy(t *testing.T) *sspiProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &sspiProxy{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.conns++
			p.mu.Unlock()
			go p.serve(t, conn)
		}
	}()
	return p
}

func (p *sspiProxy) serve(t *testing.T, conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	var srv *sspiServer
	defer func() {
		if srv != nil {
			srv.close()
		}
	}()
	challenge := func(token []byte) {
		line := "Negotiate"
		if token != nil {
			line += " " + base64.StdEncoding.EncodeToString(token)
		}
		fmt.Fprintf(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: %s\r\nContent-Length: 0\r\n\r\n", line)
	}
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		auth := req.Header.Get("Proxy-Authorization")
		p.mu.Lock()
		p.authLog = append(p.authLog, strings.SplitN(auth, " ", 2)[0])
		p.mu.Unlock()
		token, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Negotiate "))
		if !strings.HasPrefix(auth, "Negotiate ") || err != nil || len(token) == 0 {
			challenge(nil)
			continue
		}
		if srv == nil {
			if srv = newSSPIServer(t); srv == nil {
				return
			}
		}
		out, status := srv.accept(token)
		switch status {
		case secIContinueNeeded:
			challenge(out)
			continue
		case secEOK:
			p.mu.Lock()
			p.users = append(p.users, srv.user())
			p.mu.Unlock()
			fmt.Fprint(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
			_, _ = conn.Write([]byte("tunnel:" + req.Host))
			return
		}
		p.mu.Lock()
		p.statuses = append(p.statuses, uint32(status))
		p.mu.Unlock()
		srv.close()
		srv = nil
		challenge(nil)
	}
}

// Negotiate through SSPI against a proxy that accepts it through SSPI: the
// logged-on user's credentials (NTLM inside SPNEGO for an IP address, which has
// no Kerberos service principal), on one connection.
func TestConnectNegotiateSSPI(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	p := newSSPIProxy(t)
	sp, err := newSessionProxy("http://"+p.ln.Addr().String(), proxyOptions{auth: proxyAuthNegotiate})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
			t.Fatalf("%q %v (failed statuses %x)", got, err, p.statuses)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if strings.Join(p.authLog, ",") != "Negotiate,Negotiate,Negotiate,Negotiate" || p.conns != 2 {
		t.Fatalf("auth log %v, %d connections", p.authLog, p.conns)
	}
	for _, u := range p.users {
		if !strings.EqualFold(u, me.Username) {
			t.Errorf("the proxy saw %q, want %q", u, me.Username)
		}
	}
}

// The proxy URL's credentials go to SSPI: a user that does not exist is refused.
func TestConnectNegotiateSSPICredentials(t *testing.T) {
	p := newSSPIProxy(t)
	sp, err := newSessionProxy("http://tamamo-no-such-user:wrong@"+p.ln.Addr().String(), proxyOptions{auth: proxyAuthNegotiate})
	if err != nil || !sp.auth.explicit {
		t.Fatal(err)
	}
	_, err = dialWith(sp)
	if err == nil || !strings.Contains(err.Error(), "407") || !strings.Contains(err.Error(), "the proxy rejected the credentials") {
		t.Fatalf("%v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.users) != 0 || len(p.statuses) != 1 || p.statuses[0] != secELogonDenied {
		t.Fatalf("users %v, failed statuses %x", p.users, p.statuses)
	}
}

// The contexts of SSPI: two steps for NTLM inside SPNEGO, an error after the end.
func TestSSPIContextSteps(t *testing.T) {
	c, err := newNegotiateContext("127.0.0.1", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	first, done, err := c.step(nil)
	// a GSS-API InitialContextToken with SPNEGO's OID (1.3.6.1.5.5.2), or - off a
	// domain, where NTLM is Negotiate's only mechanism - a bare NTLM NEGOTIATE_MESSAGE
	spnego := len(first) > 10 && first[0] == 0x60 && strings.Contains(string(first), "\x06\x06\x2b\x06\x01\x05\x05\x02")
	ntlm := len(first) > 12 && string(first[:8]) == "NTLMSSP\x00" && first[8] == 1
	if err != nil || done || !(spnego || ntlm) {
		t.Fatalf("% x %v %v", first, done, err)
	}
	if _, _, err := c.step([]byte("not a token")); err == nil || !strings.Contains(err.Error(), "Negotiate: InitializeSecurityContext: ") {
		t.Fatalf("a bad token: %v", err)
	}
}
