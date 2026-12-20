package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"golang.org/x/net/dns/dnsmessage"
)

func TestParseChallenges(t *testing.T) {
	got := parseChallenges([]string{
		`Negotiate, NTLM`,
		`Digest realm="a, b", nonce="n\"1", qop="auth,auth-int", algorithm=SHA-256, Basic realm=x`,
		`NTLM TlRMTVNTUAACAAAA==`,
	})
	want := []struct {
		scheme, token string
		params        map[string]string
	}{
		{"negotiate", "", nil},
		{"ntlm", "", nil},
		{"digest", "", map[string]string{"realm": "a, b", "nonce": `n"1`, "qop": "auth,auth-int", "algorithm": "SHA-256"}},
		{"basic", "", map[string]string{"realm": "x"}},
		{"ntlm", "TlRMTVNTUAACAAAA==", nil},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d challenges: %+v", len(got), got)
	}
	for i, w := range want {
		g := got[i]
		if g.scheme != w.scheme || g.token != w.token || len(g.params) != len(w.params) {
			t.Fatalf("challenge %d: got %+v, want %+v", i, g, w)
		}
		for k, v := range w.params {
			if g.params[k] != v {
				t.Fatalf("challenge %d param %s: got %q, want %q", i, k, g.params[k], v)
			}
		}
	}
	if s := challengeSchemes(got); s != "Negotiate, NTLM, Digest, Basic" {
		t.Fatalf("challengeSchemes: %q", s)
	}
}

func TestFindDigestPrefersStrongest(t *testing.T) {
	cs := parseChallenges([]string{`Digest realm="r", nonce="1", algorithm=MD5`, `Digest realm="r", nonce="2", algorithm=SHA-256`, `Digest realm="r", nonce="3", algorithm=SHA-1`})
	if c := findDigest(cs); c == nil || c.params["nonce"] != "2" {
		t.Fatalf("findDigest: %+v", c)
	}
}

// RFC 7616 section 3.9.1
func TestDigestRFC7616(t *testing.T) {
	for alg, response := range map[string]string{
		"MD5":     "8ca523f5e9506fed4657c9700eebdbec",
		"SHA-256": "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
	} {
		ch := parseChallenges([]string{`Digest realm="http-auth@example.org", qop="auth, auth-int", algorithm=` + alg +
			`, nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"`})[0]
		s, err := newDigestState(&ch)
		if err != nil {
			t.Fatal(err)
		}
		got := s.authorizeWith("Mufasa", "Circle of Life", "GET", "/dir/index.html", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", 1)
		if !strings.Contains(got, `response="`+response+`"`) || !strings.Contains(got, "nc=00000001") ||
			!strings.Contains(got, "qop=auth,") || !strings.Contains(got, `opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"`) {
			t.Fatalf("%s: %s", alg, got)
		}
	}
}

func TestDigestUnsupported(t *testing.T) {
	ch := parseChallenges([]string{`Digest realm="r", nonce="n", qop="auth-int"`})[0]
	if _, err := newDigestState(&ch); err == nil {
		t.Fatal("auth-int only: want an error")
	}
	ch = parseChallenges([]string{`Digest realm="r", nonce="n", algorithm=SHA-1`})[0]
	if _, err := newDigestState(&ch); err == nil {
		t.Fatal("SHA-1: want an error")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// MS-NLMP 4.2.4: NTLMv2 authentication
func TestNTLMv2Vectors(t *testing.T) {
	if got := hex.EncodeToString(ntowfv2("User", "Domain", "Password")); got != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTOWFv2: %s", got)
	}
	serverChallenge := mustHex(t, "0123456789abcdef")
	clientChallenge := mustHex(t, "aaaaaaaaaaaaaaaa")
	targetInfo := append(append([]byte{2, 0, 12, 0}, utf16le("Domain")...), append(append([]byte{1, 0, 12, 0}, utf16le("Server")...), 0, 0, 0, 0)...)
	nt, lm := ntlmv2Responses("User", "Domain", "Password", serverChallenge, clientChallenge, make([]byte, 8), targetInfo)
	if got := hex.EncodeToString(lm); got != "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa" {
		t.Fatalf("LMv2: %s", got)
	}
	if got := hex.EncodeToString(nt[:16]); got != "68cd0ab851e51c96aabc927bebef6a1c" {
		t.Fatalf("NTProofStr: %s", got)
	}
}

func ntlmChallengeFor(serverChallenge []byte, targetInfo []byte) []byte {
	msg := make([]byte, 48)
	copy(msg, ntlmSignature)
	msg[8] = 2
	flags := uint32(ntlmUnicode | ntlmNTLM | ntlmExtendedSecurity | ntlmTargetInfo)
	msg[20], msg[21], msg[22], msg[23] = byte(flags), byte(flags>>8), byte(flags>>16), byte(flags>>24)
	copy(msg[24:32], serverChallenge)
	msg[40], msg[41] = byte(len(targetInfo)), byte(len(targetInfo)>>8)
	msg[42], msg[43] = msg[40], msg[41]
	msg[44] = 48
	return append(msg, targetInfo...)
}

// ntlmField reads one security buffer of an AUTHENTICATE_MESSAGE.
func ntlmField(msg []byte, i int) []byte {
	at := 12 + 8*i
	n := int(msg[at]) | int(msg[at+1])<<8
	off := int(msg[at+4]) | int(msg[at+5])<<8
	return msg[off : off+n]
}

func TestNTLMAuthenticateMessage(t *testing.T) {
	serverChallenge := mustHex(t, "0123456789abcdef")
	info := append(append([]byte{7, 0, 8, 0}, 1, 2, 3, 4, 5, 6, 7, 8), 0, 0, 0, 0) // MsvAvTimestamp
	msg, err := ntlmAuthenticate(ntlmChallengeFor(serverChallenge, info), "user", "CORP", "Password", time.Unix(0, 0), mustHex(t, "aaaaaaaaaaaaaaaa"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg[:8], ntlmSignature) || msg[8] != 3 {
		t.Fatal("not an AUTHENTICATE_MESSAGE")
	}
	if !bytes.Equal(ntlmField(msg, 0), make([]byte, 24)) {
		t.Fatal("with MsvAvTimestamp the LMv2 response is zero")
	}
	if !bytes.Equal(ntlmField(msg, 2), utf16le("CORP")) || !bytes.Equal(ntlmField(msg, 3), utf16le("user")) {
		t.Fatal("domain / user")
	}
	nt := ntlmField(msg, 1)
	want, _ := ntlmv2Responses("user", "CORP", "Password", serverChallenge, mustHex(t, "aaaaaaaaaaaaaaaa"), []byte{1, 2, 3, 4, 5, 6, 7, 8}, info)
	if !bytes.Equal(nt, want) {
		t.Fatal("NTLMv2 response: the server's timestamp")
	}
	if u, d := ntlmUser(`CORP\user`); u != "user" || d != "CORP" {
		t.Fatalf("ntlmUser: %q %q", u, d)
	}
	if u, d := ntlmUser("user@corp.example"); u != "user@corp.example" || d != "" {
		t.Fatalf("ntlmUser UPN: %q %q", u, d)
	}
}

// ---------------------------------------------------------------------------
// a CONNECT proxy that asks for credentials
// ---------------------------------------------------------------------------

type testProxy struct {
	ln       net.Listener
	scheme   string // basic, digest, ntlm, ntlm+basic, negotiate (fakeNegotiate's tokens), negotiate+ntlm
	user     string
	pass     string
	stale    int               // Digest: answer the first n valid responses with stale=true
	drop407  bool              // close the connection after a 407 without Connection: close
	refuseC2 bool              // negotiate+ntlm: refuse the context after its second token
	nonces   map[string]uint64 // Digest: the highest nc seen per nonce, as Squid checks it
	mu       sync.Mutex
	conns    int
	authLog  []string
}

func newTestProxy(t *testing.T, scheme string) *testProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testProxy{ln: ln, scheme: scheme, user: "user", pass: "Password"}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.conns++
			go p.serve(conn)
		}
	}()
	return p
}

func (p *testProxy) url() string {
	return "http://" + url.UserPassword(p.user, p.pass).String() + "@" + p.ln.Addr().String()
}

const testNonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093"

func (p *testProxy) challenge(w io.Writer, extra ...string) {
	var lines []string
	switch p.scheme {
	case "basic":
		lines = []string{`Basic realm="proxy"`}
	case "digest":
		lines = []string{`Digest realm="proxy", qop="auth", nonce="` + testNonce + `", opaque="o"` + strings.Join(extra, "")}
	case "ntlm", "ntlm+basic", "negotiate+ntlm":
		lines = []string{"Negotiate", "NTLM"}
	case "negotiate", "negotiate-refusing":
		lines = []string{"Negotiate"}
		if p.scheme == "ntlm+basic" {
			lines = append(lines, `Basic realm="proxy"`)
		}
	}
	fmt.Fprint(w, "HTTP/1.1 407 Proxy Authentication Required\r\n")
	for _, l := range lines {
		fmt.Fprintf(w, "Proxy-Authenticate: %s\r\n", l)
	}
	fmt.Fprint(w, "Content-Length: 4\r\n\r\ndeny")
}

func (p *testProxy) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	serverChallenge := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		auth := req.Header.Get("Proxy-Authorization")
		p.mu.Lock()
		p.authLog = append(p.authLog, strings.SplitN(auth, " ", 2)[0])
		p.mu.Unlock()
		ok := false
		switch {
		case strings.HasPrefix(auth, "Basic "):
			ok = strings.Contains(p.scheme, "basic") && auth == "Basic "+base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.pass))
		case strings.HasPrefix(auth, "Digest "):
			params := parseChallenges([]string{auth})[0].params
			h := func(s string) string { sum := md5.Sum([]byte(s)); return hex.EncodeToString(sum[:]) }
			ha1 := h(p.user + ":proxy:" + p.pass)
			ha2 := h(req.Method + ":" + params["uri"])
			want := h(ha1 + ":" + params["nonce"] + ":" + params["nc"] + ":" + params["cnonce"] + ":auth:" + ha2)
			ok = p.scheme == "digest" && params["response"] == want && params["uri"] == req.Host && params["opaque"] == "o"
			if nc, err := strconv.ParseUint(params["nc"], 16, 32); ok && p.nonces != nil {
				p.mu.Lock()
				ok = err == nil && nc > p.nonces[params["nonce"]]
				if ok {
					p.nonces[params["nonce"]] = nc
				}
				p.mu.Unlock()
			}
			if ok && p.stale > 0 {
				p.stale--
				p.challenge(conn, ", stale=true")
				continue
			}
		case strings.HasPrefix(auth, "Negotiate ") && (p.scheme == "negotiate" || p.scheme == "negotiate+ntlm"):
			token, _ := base64.StdEncoding.DecodeString(auth[len("Negotiate "):])
			if string(token) == "c1" {
				closing := ""
				if p.drop407 {
					closing = "Connection: close\r\n"
				}
				fmt.Fprintf(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate %s\r\n%sContent-Length: 0\r\n\r\n",
					base64.StdEncoding.EncodeToString([]byte("s1")), closing)
				if p.drop407 {
					return
				}
				continue
			}
			ok = string(token) == "c2" && !p.refuseC2
		case strings.HasPrefix(auth, "NTLM "):
			msg, _ := base64.StdEncoding.DecodeString(auth[5:])
			if len(msg) > 8 && msg[8] == 1 {
				token := base64.StdEncoding.EncodeToString(ntlmChallengeFor(serverChallenge, []byte{0, 0, 0, 0}))
				fmt.Fprintf(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM %s\r\nContent-Length: 0\r\n\r\n", token)
				continue
			}
			if len(msg) > 8 && msg[8] == 3 {
				nt := ntlmField(msg, 1)
				user := string(bytes.ReplaceAll(ntlmField(msg, 3), []byte{0}, nil))
				domain := string(bytes.ReplaceAll(ntlmField(msg, 2), []byte{0}, nil))
				want, _ := ntlmv2Responses(user, domain, p.pass, serverChallenge, nt[32:40], nt[24:32], []byte{0, 0, 0, 0})
				ok = len(nt) > 48 && bytes.Equal(nt, want) && user == "user" && domain == "CORP"
			}
		}
		if !ok {
			p.challenge(conn)
			if p.drop407 {
				return
			}
			continue
		}
		fmt.Fprint(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		_, _ = conn.Write([]byte("tunnel:" + req.Host))
		return
	}
}

func dialThrough(t *testing.T, proxyUrl, auth string) (string, error) {
	t.Helper()
	sp, err := newSessionProxy(proxyUrl, proxyOptions{auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	return dialWith(sp)
}

func dialWith(sp *sessionProxy) (string, error) {
	d := &proxyConnectDialer{proxy: sp, timeout: 5 * time.Second}
	conn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		return "", err
	}
	defer conn.Close()
	b, _ := io.ReadAll(conn)
	return string(b), nil
}

func TestConnectBasic(t *testing.T) {
	p := newTestProxy(t, "basic")
	if got, err := dialThrough(t, p.url(), proxyAuthBasic); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	if strings.Join(p.authLog, ",") != "Basic" {
		t.Fatalf("Basic goes with the first CONNECT: %v", p.authLog)
	}
}

func TestConnectDigest(t *testing.T) {
	p := newTestProxy(t, "digest")
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthDigest})
	for i := 0; i < 2; i++ {
		if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
			t.Fatalf("%q %v", got, err)
		}
	}
	// the second CONNECT reuses the challenge: no 407
	if strings.Join(p.authLog, ",") != ",Digest,Digest" {
		t.Fatalf("auth log: %v", p.authLog)
	}
	if sp.auth.digest.nc != 2 {
		t.Fatalf("nc: %d", sp.auth.digest.nc)
	}
}

func TestConnectDigestStale(t *testing.T) {
	p := newTestProxy(t, "digest")
	p.stale = 1
	if got, err := dialThrough(t, p.url(), proxyAuthDigest); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	p.stale = 2
	if _, err := dialThrough(t, p.url(), proxyAuthDigest); err == nil {
		t.Fatal("a second stale nonce: want an error")
	}
}

func TestConnectNTLM(t *testing.T) {
	p := newTestProxy(t, "ntlm")
	p.user = `CORP\user`
	if got, err := dialThrough(t, p.url(), proxyAuthNTLM); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	if strings.Join(p.authLog, ",") != "NTLM,NTLM" || p.conns != 1 {
		t.Fatalf("auth log %v, %d connections", p.authLog, p.conns)
	}
}

func TestConnectAuto(t *testing.T) {
	p := newTestProxy(t, "ntlm+basic")
	p.user = `CORP\user`
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthAuto})
	if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	// where auto answers with Negotiate, the proxy (which offers it) refuses it first
	want := ",NTLM,NTLM"
	if negotiateTakesCredentials {
		want = ",Negotiate,NTLM,NTLM"
	}
	if strings.Join(p.authLog, ",") != want || sp.auth.effective() != proxyAuthNTLM || !sp.auth.tunnelsPlain() {
		t.Fatalf("auth log %v, picked %q", p.authLog, sp.auth.effective())
	}
	// later CONNECTs start with NTLM
	p.authLog = nil
	if _, err := dialWith(sp); err != nil || strings.Join(p.authLog, ",") != "NTLM,NTLM" {
		t.Fatalf("%v %v", p.authLog, err)
	}
}

func TestConnectAutoDigest(t *testing.T) {
	p := newTestProxy(t, "digest")
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthAuto})
	if _, err := dialWith(sp); err != nil || sp.auth.effective() != proxyAuthDigest {
		t.Fatalf("%v, picked %q", err, sp.auth.effective())
	}
}

func TestConnectErrors(t *testing.T) {
	p := newTestProxy(t, "digest")
	_, err := dialThrough(t, p.url(), proxyAuthBasic)
	if err == nil || !strings.Contains(err.Error(), "Proxy responded with non 200 code: 407") ||
		!strings.Contains(err.Error(), "the proxy offers Digest; proxy_auth='basic'") {
		t.Fatalf("basic against digest: %v", err)
	}
	p.pass = "other"
	_, err = dialThrough(t, "http://user:Password@"+p.ln.Addr().String(), proxyAuthDigest)
	if err == nil || !strings.Contains(err.Error(), "the proxy rejected the credentials") {
		t.Fatalf("wrong password: %v", err)
	}
	n := newTestProxy(t, "ntlm")
	n.scheme = "negotiate-only"
	_, err = dialThrough(t, n.url(), proxyAuthAuto)
	if err == nil || !strings.Contains(err.Error(), "the proxy offers no authentication scheme") {
		t.Fatalf("no scheme: %v", err)
	}
}

func TestSocks4Dialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 2)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 256)
			n, _ := conn.Read(buf)
			got <- buf[:n]
			_, _ = conn.Write([]byte{0, 0x5a, 0, 0, 0, 0, 0, 0})
			conn.Close()
		}
	}()
	d, err := newSocks4Dialer("socks4a://alice@"+ln.Addr().String(), 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "example.com:443"); err != nil {
		t.Fatal(err)
	}
	want := append([]byte{4, 1, 1, 187, 0, 0, 0, 1}, []byte("alice\x00example.com\x00")...)
	if b := <-got; !bytes.Equal(b, want) {
		t.Fatalf("socks4a request %x", b)
	}
	d, _ = newSocks4Dialer("socks4://"+ln.Addr().String(), 5*time.Second, nil)
	if _, err := d.DialContext(context.Background(), "tcp", "10.1.2.3:80"); err != nil {
		t.Fatal(err)
	}
	if b := <-got; !bytes.Equal(b, []byte{4, 1, 0, 80, 10, 1, 2, 3, 0}) {
		t.Fatalf("socks4 request %x", b)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "[::1]:80"); err == nil {
		t.Fatal("IPv6 through SOCKS4: want an error")
	}
}

func TestProxyOptionsFailClosed(t *testing.T) {
	if _, err := proxyOptionsFrom([]byte(`{"proxyAuth":"ntlm","proxyVerify":"ca.pem"}`)); err == nil {
		t.Fatal("a proxyVerify that is not a bool must fail, not fall back to Basic without a check")
	}
	if opts, err := proxyOptionsFrom([]byte(`{}`)); err != nil || !opts.verify || opts.auth != proxyAuthBasic {
		t.Fatalf("defaults: %+v %v", opts, err)
	}
	if opts, err := proxyOptionsFrom([]byte(`{"proxyVerify":false,"proxyAuth":"digest"}`)); err != nil || opts.verify || opts.auth != proxyAuthDigest {
		t.Fatalf("explicit: %+v %v", opts, err)
	}
	if _, err := proxyOptionsFrom([]byte(`{"proxyCaId":"0123"}`)); err == nil || !strings.Contains(err.Error(), "proxy_verify") {
		t.Fatalf("unknown CA set: %v", err)
	}
	if _, err := serverRootsFrom([]byte(`{"caId":"0123"}`), false); err == nil || !strings.Contains(err.Error(), "verify") {
		t.Fatalf("unknown CA set: %v", err)
	}
}

func testCertPEM(t *testing.T, name string) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// the CAs of verify='ca.pem': every certificate of the file, or an error
func TestParseCAs(t *testing.T) {
	a, b := testCertPEM(t, "a"), testCertPEM(t, "b")
	both := append(append([]byte{}, a...), b...)
	for name, data := range map[string][]byte{
		"plain":    both,
		"BOM":      append([]byte("\xef\xbb\xbf"), both...), // Notepad
		"spaces":   append([]byte("  \r\n"), both...),
		"comments": append(append([]byte("# a\n"), a...), append([]byte("# b\n"), b...)...), // certifi
		"CRLF":     bytes.ReplaceAll(both, []byte("\n"), []byte("\r\n")),
	} {
		pool, err := parseCAs(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n := len(pool.Subjects()); n != 2 { //nolint:staticcheck // a count only
			t.Fatalf("%s: %d certificates, want 2", name, n)
		}
	}
	garbage := []byte("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n")
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
	for name, data := range map[string][]byte{
		"empty":       nil,
		"text":        []byte("not a certificate"),
		"garbage":     garbage,
		"garbage+a":   append(append([]byte{}, a...), garbage...),
		"unparseable": append(append([]byte{}, a...), bad...),
	} {
		if _, err := parseCAs(data); err == nil {
			t.Fatalf("%s: want an error", name)
		}
	}
	id, err := addCAs(both)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serverRootsFrom([]byte(`{"caId":"`+id+`"}`), true); err == nil {
		t.Fatal("a CA file with insecureSkipVerify must fail, not turn the check off")
	}
	if pool, err := serverRootsFrom([]byte(`{"caId":"`+id+`"}`), false); err != nil || pool == nil {
		t.Fatalf("caId: %v %v", pool, err)
	}
}

// the shared Digest state only counts up: a connection that answered the same nonce
// with its own state does not reset nc, and a refused state is dropped
func TestDigestSharedNonceCount(t *testing.T) {
	u, _ := url.Parse("http://user:Password@proxy:3128")
	a := newProxyAuth(proxyAuthDigest, u)
	header := http.Header{"Proxy-Authenticate": {`Digest realm="proxy", qop="auth", nonce="` + testNonce + `"`}}
	x1, x2 := a.exchange(context.Background(), "CONNECT", "a:443"), a.exchange(context.Background(), "CONNECT", "b:443")
	for _, x := range []*authExchange{x1, x2} {
		if x.first() != "" {
			t.Fatal("no challenge known yet")
		}
		if _, _, err := x.next(header); err != nil {
			t.Fatal(err)
		}
	}
	x1.accepted()
	for i := 0; i < 3; i++ {
		x := a.exchange(context.Background(), "CONNECT", "c:443")
		if !strings.Contains(x.first(), "nc=") {
			t.Fatal("the accepted challenge answers later requests")
		}
		x.accepted()
	}
	x2.accepted() // nc 1 of its own state, same nonce
	if a.digest.nc != 4 {
		t.Fatalf("nc went back: %d", a.digest.nc)
	}
	// a 407 with the same nonce counts on from the shared state
	x3 := a.exchange(context.Background(), "CONNECT", "d:443")
	if _, _, err := x3.next(header); err != nil || x3.digest != a.digest || a.digest.nc != 5 {
		t.Fatalf("%v, nc %d", err, a.digest.nc)
	}
	// refused: later requests start without it
	x4 := a.exchange(context.Background(), "CONNECT", "e:443")
	x4.first()
	stale := http.Header{"Proxy-Authenticate": {`Digest realm="proxy", qop="auth", nonce="other", stale=true`}}
	if _, _, err := x4.next(stale); err != nil || a.digest != nil && a.digest.nonce == testNonce {
		t.Fatalf("%v: the refused state is still shared", err)
	}
}

func TestConnectDigestConcurrent(t *testing.T) {
	p := newTestProxy(t, "digest")
	p.nonces = map[string]uint64{}
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthDigest})
	if _, err := dialWith(sp); err != nil {
		t.Fatal(err)
	}
	// connections in parallel send their nc out of order; a refused one answers again
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		go func() {
			got, err := dialWith(sp)
			if err == nil && got != "tunnel:example.com:443" {
				err = fmt.Errorf("tunnel: %q", got)
			}
			errs <- err
		}()
	}
	for i := 0; i < 20; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

func TestConnectReopensAfterSilentClose(t *testing.T) {
	p := newTestProxy(t, "basic")
	p.drop407 = true
	if got, err := dialThrough(t, p.url(), proxyAuthAuto); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	if strings.Join(p.authLog, ",") != ",Basic" || p.conns != 2 {
		t.Fatalf("auth log %v, %d connections", p.authLog, p.conns)
	}
}

func TestConnectAutoFollowsSchemeChange(t *testing.T) {
	p := newTestProxy(t, "digest")
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthAuto})
	if _, err := dialWith(sp); err != nil || sp.auth.effective() != proxyAuthDigest {
		t.Fatalf("%v %q", err, sp.auth.effective())
	}
	p.scheme = "basic"
	if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" || sp.auth.effective() != proxyAuthBasic {
		t.Fatalf("%q %v %q", got, err, sp.auth.effective())
	}
}

// fakeNegotiate: the client's side of a two-step context - c1, then c2 for the
// proxy's s1 (testProxy's negotiate scheme).
type fakeNegotiate struct {
	host   string
	closed *atomic.Int32
	steps  int
}

func (f *fakeNegotiate) step(in []byte) ([]byte, bool, error) {
	f.steps++
	switch {
	case f.steps == 1 && in == nil:
		return []byte("c1"), false, nil
	case f.steps == 2 && string(in) == "s1":
		return []byte("c2"), true, nil
	}
	return nil, false, fmt.Errorf("Negotiate: unexpected token %q at step %d", in, f.steps)
}

func (f *fakeNegotiate) close() { f.closed.Add(1) }

// withFakeNegotiate: newNegotiate gives fakeNegotiate contexts, or fails with
// err; it returns the hosts asked for and the count of closed contexts.
func withFakeNegotiate(t *testing.T, err error) (*[]string, *atomic.Int32) {
	t.Helper()
	var mu sync.Mutex
	hosts := &[]string{}
	closed := &atomic.Int32{}
	old := newNegotiate
	newNegotiate = func(host, user, pass string, explicit bool) (negotiateContext, error) {
		mu.Lock()
		*hosts = append(*hosts, host)
		mu.Unlock()
		if err != nil {
			return nil, err
		}
		return &fakeNegotiate{host: host, closed: closed}, nil
	}
	t.Cleanup(func() { newNegotiate = old })
	return hosts, closed
}

func TestConnectNegotiate(t *testing.T) {
	hosts, closed := withFakeNegotiate(t, nil)
	p := newTestProxy(t, "negotiate")
	// no credentials in the URL: the logged-on user's
	sp, err := newSessionProxy("http://"+p.ln.Addr().String(), proxyOptions{auth: proxyAuthNegotiate})
	if err != nil || sp.auth == nil || sp.auth.explicit || !sp.auth.tunnelsPlain() {
		t.Fatalf("%v %+v", err, sp.auth)
	}
	if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	// the first token goes with the first CONNECT, the second on its connection
	if strings.Join(p.authLog, ",") != "Negotiate,Negotiate" || p.conns != 1 {
		t.Fatalf("auth log %v, %d connections", p.authLog, p.conns)
	}
	if strings.Join(*hosts, ",") != "127.0.0.1" || closed.Load() != 1 {
		t.Fatalf("hosts %v, %d closed", *hosts, closed.Load())
	}
	// a proxy that refuses the context with a bare Negotiate
	p.scheme = "negotiate-refusing"
	if _, err := dialWith(sp); err == nil || !strings.Contains(err.Error(), "the proxy rejected the credentials") {
		t.Fatalf("refused: %v", err)
	}
	// a proxy that closes the connection between the tokens
	p.scheme, p.drop407 = "negotiate", true
	if _, err := dialWith(sp); err == nil || !strings.Contains(err.Error(), "the proxy closed the connection during Negotiate authentication") {
		t.Fatalf("dropped: %v", err)
	}
	if closed.Load() != 3 {
		t.Fatalf("every context is closed: %d", closed.Load())
	}
}

func TestConnectNegotiateCannotStart(t *testing.T) {
	withFakeNegotiate(t, errors.New("Negotiate: no credentials"))
	p := newTestProxy(t, "negotiate")
	sp, _ := newSessionProxy("http://"+p.ln.Addr().String(), proxyOptions{auth: proxyAuthNegotiate})
	if _, err := dialWith(sp); err == nil || !strings.Contains(err.Error(), "407") || !strings.Contains(err.Error(), "Negotiate: no credentials") {
		t.Fatalf("%v", err)
	}
	// it is tried once: the first CONNECT goes without a token
	if strings.Join(p.authLog, ",") != "" {
		t.Fatalf("auth log %v", p.authLog)
	}
}

func TestConnectAutoNegotiate(t *testing.T) {
	if !negotiateTakesCredentials {
		t.Skip("auto answers with Negotiate only where it takes the proxy URL's credentials")
	}
	_, closed := withFakeNegotiate(t, nil)
	p := newTestProxy(t, "negotiate+ntlm")
	p.user = `CORP\user`
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthAuto})
	if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("%q %v", got, err)
	}
	if strings.Join(p.authLog, ",") != ",Negotiate,Negotiate" || sp.auth.effective() != proxyAuthNegotiate || !sp.auth.tunnelsPlain() {
		t.Fatalf("auth log %v, picked %q", p.authLog, sp.auth.effective())
	}
	// later CONNECTs start with Negotiate
	p.authLog = nil
	if _, err := dialWith(sp); err != nil || strings.Join(p.authLog, ",") != "Negotiate,Negotiate" || closed.Load() != 2 {
		t.Fatalf("%v %v %d", p.authLog, err, closed.Load())
	}
}

func TestConnectAutoNegotiateGivesWay(t *testing.T) {
	if !negotiateTakesCredentials {
		t.Skip("auto answers with Negotiate only where it takes the proxy URL's credentials")
	}
	// Negotiate that cannot start, and Negotiate that the proxy refuses: NTLM answers
	for _, startErr := range []error{errors.New("Negotiate: no credentials"), nil} {
		withFakeNegotiate(t, startErr)
		p := newTestProxy(t, "ntlm")
		p.user = `CORP\user`
		sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthAuto})
		if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
			t.Fatalf("%v: %q %v", startErr, got, err)
		}
		want := ",Negotiate,NTLM,NTLM"
		if startErr != nil {
			want = ",NTLM,NTLM"
		}
		if strings.Join(p.authLog, ",") != want || sp.auth.effective() != proxyAuthNTLM {
			t.Fatalf("%v: auth log %v, picked %q", startErr, p.authLog, sp.auth.effective())
		}
	}
	// a context refused after two steps, as NTLM inside SPNEGO: NTLM still answers
	withFakeNegotiate(t, nil)
	p := newTestProxy(t, "negotiate+ntlm")
	p.user, p.refuseC2 = `CORP\user`, true
	sp, _ := newSessionProxy(p.url(), proxyOptions{auth: proxyAuthAuto})
	if got, err := dialWith(sp); err != nil || got != "tunnel:example.com:443" {
		t.Fatalf("refused after two steps: %q %v", got, err)
	}
	if strings.Join(p.authLog, ",") != ",Negotiate,Negotiate,NTLM,NTLM" || sp.auth.effective() != proxyAuthNTLM {
		t.Fatalf("refused after two steps: auth log %v, picked %q", p.authLog, sp.auth.effective())
	}
	// a proxy that offers Negotiate alone: its error
	withFakeNegotiate(t, errors.New("Negotiate: no credentials"))
	p = newTestProxy(t, "negotiate")
	if _, err := dialThrough(t, p.url(), proxyAuthAuto); err == nil || !strings.Contains(err.Error(), "Negotiate: no credentials") {
		t.Fatalf("%v", err)
	}
}

func TestNegotiateHost(t *testing.T) {
	old := negotiateLookupCNAME
	t.Cleanup(func() { negotiateLookupCNAME = old })
	var asked []string
	negotiateLookupCNAME = func(ctx context.Context, host string) (string, error) {
		asked = append(asked, host)
		switch host {
		case "proxy":
			return "proxy01.corp.example.", nil
		case "gone":
			return "", errors.New("no such host")
		}
		return host + ".", nil
	}
	for host, want := range map[string]string{"proxy": "proxy01.corp.example", "gone": "gone", "plain.example": "plain.example",
		"10.0.0.1": "10.0.0.1", "::1": "::1"} {
		if got := negotiateHost(context.Background(), host, nil); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	if len(asked) != 3 {
		t.Errorf("an IP address is not looked up: %v", asked)
	}
	// resolve= / dns=: the session's resolver answers, the system's is never asked
	asked = nil
	cname := func(ctx context.Context, msg []byte) ([]byte, error) {
		var p dnsmessage.Parser
		h, _ := p.Start(msg)
		q, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		target := dnsmessage.MustNewName("proxy01.corp.example.")
		_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.CNAMEResource{CNAME: target})
		if q.Type == dnsmessage.TypeA {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: target, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{10, 0, 0, 2}})
		}
		return b.Finish()
	}
	hr, err := newHostResolver(map[string][]string{"pinned-proxy": {"10.0.0.3"}}, "https://doh.test/dns-query", cname)
	if err != nil {
		t.Fatal(err)
	}
	if got := negotiateHost(context.Background(), "proxy", hr); got != "proxy01.corp.example" {
		t.Errorf("through dns=: %q", got)
	}
	if got := negotiateHost(context.Background(), "pinned-proxy", hr); got != "pinned-proxy" {
		t.Errorf("a resolve= name: %q", got)
	}
	if len(asked) != 0 {
		t.Errorf("the system resolver was asked: %v", asked)
	}
}
