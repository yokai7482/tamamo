package native

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	stdhttp "net/http"
	"net/http/httptest"

	"github.com/yokai7482/tamamo/native/third_party/tls-client/profiles"
	"golang.org/x/net/dns/dnsmessage"
)

// dnsAnswer: the answer of a test server: A records of names in a, NXDOMAIN otherwise.
func dnsAnswer(t *testing.T, query []byte, a map[string]string) []byte {
	t.Helper()
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil {
		t.Errorf("query: %v", err)
		return nil
	}
	q, err := p.Question()
	if err != nil {
		t.Errorf("question: %v", err)
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	addr, known := a[name]
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true,
		RecursionDesired: header.RecursionDesired})
	if !known {
		b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RCode: dnsmessage.RCodeNameError})
	}
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	if known && q.Type == dnsmessage.TypeA {
		ip := netip.MustParseAddr(addr).As4()
		_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
	}
	out, err := b.Finish()
	if err != nil {
		t.Errorf("answer: %v", err)
	}
	return out
}

func TestHostResolverOptions(t *testing.T) {
	if r, err := newHostResolver(nil, "", nil); r != nil || err != nil {
		t.Fatalf("neither option: %v %v", r, err)
	}
	for _, bad := range []map[string][]string{{"a.test": {"nope"}}, {"a.test": {}}, {"": {"127.0.0.1"}}, {"a.test": {"fe80::1%eth0"}},
		{"a..b": {"127.0.0.1"}}, {strings.Repeat("a", 64) + ".test": {"127.0.0.1"}}, {"b\u00fccher..example": {"127.0.0.1"}}} {
		if _, err := newHostResolver(bad, "", nil); err == nil {
			t.Errorf("resolve=%v accepted", bad)
		}
	}
	for _, bad := range []string{"dns.google", "8.8.8.8:0", "http://8.8.8.8"} {
		if _, err := newHostResolver(nil, bad, nil); err == nil {
			t.Errorf("dns=%q accepted", bad)
		}
	}
	for value, want := range map[string]string{"8.8.8.8": "8.8.8.8:53", "8.8.4.4:5353": "8.8.4.4:5353",
		"udp://1.1.1.1": "1.1.1.1:53", "[::1]:53": "[::1]:53", "2001:db8::1": "[2001:db8::1]:53"} {
		if got, err := dnsServer(value); err != nil || got != want {
			t.Errorf("dnsServer(%q) = %q, %v; want %q", value, got, err, want)
		}
	}
	if err := checkDohURL("http://dns.test/dns-query"); err == nil {
		t.Error("http:// DoH URL accepted")
	}
	r, err := newHostResolver(map[string][]string{"Static.Test.": {"192.0.2.1", "[2001:db8::1]"}}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	addrs, ok, err := r.lookup(context.Background(), "static.test")
	if !ok || err != nil || len(addrs) != 2 || addrs[0].String() != "192.0.2.1" || addrs[1].String() != "2001:db8::1" {
		t.Fatalf("static: %v %v %v", addrs, ok, err)
	}
	if _, ok, _ := r.lookup(context.Background(), "other.test"); ok {
		t.Fatal("a name outside resolve= without dns= is answered")
	}
}

func TestDohRequestURL(t *testing.T) {
	msg := []byte{0, 0, 1, 0}
	if target, post := dohRequestURL("https://dns.test/dns-query", msg); !post || target != "https://dns.test/dns-query" {
		t.Errorf("plain URL: %q %v", target, post)
	}
	want := "https://dns.test/q?x=1&dns=" + base64.RawURLEncoding.EncodeToString(msg)
	if target, post := dohRequestURL("https://dns.test/q?x=1{?dns}", msg); post || target != want {
		t.Errorf("template: %q %v", target, post)
	}
}

// listen: a loopback TCP server that accepts and holds its connections.
func listen(t *testing.T, network, address string) net.Listener {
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
			t.Cleanup(func() { c.Close() })
		}
	}()
	return ln
}

func TestHostResolverDialStatic(t *testing.T) {
	ln := listen(t, "tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	r, _ := newHostResolver(map[string][]string{"static.test": {"127.0.0.1"}}, "", nil)
	conn, err := r.dial(context.Background(), &net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort("static.test", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.RemoteAddr().(*net.TCPAddr).Port; got != port {
		t.Fatalf("connected to port %d", got)
	}
	conn.Close()
	// tcp6 has no address among them
	if _, err := r.dial(context.Background(), &net.Dialer{}, "tcp6", net.JoinHostPort("static.test", strconv.Itoa(port))); err == nil {
		t.Fatal("tcp6 dialled an IPv4 address")
	}
}

// TestHostResolverHappyEyeballs: the first family stalls, the other one is tried after
// fallbackDelay and wins.
func TestHostResolverHappyEyeballs(t *testing.T) {
	ln := listen(t, "tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	r, _ := newHostResolver(map[string][]string{"both.test": {"::1", "127.0.0.1"}}, "", nil)
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(address, "[") {
			time.Sleep(2 * time.Second) // an IPv6 path that never answers
			return syscall.ECONNREFUSED
		}
		return nil
	}}
	start := time.Now()
	conn, err := r.dial(context.Background(), d, "tcp", net.JoinHostPort("both.test", strconv.Itoa(port)))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if elapsed < fallbackDelay-50*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("IPv4 after %v, want about %v", elapsed, fallbackDelay)
	}
	// the first family refused at once: the other one at once too
	refused := &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		if strings.HasPrefix(address, "[") {
			return syscall.ECONNREFUSED
		}
		return nil
	}}
	start = time.Now()
	conn, err = r.dial(context.Background(), refused, "tcp", net.JoinHostPort("both.test", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if elapsed := time.Since(start); elapsed > fallbackDelay-100*time.Millisecond {
		t.Fatalf("fallback after %v, want at once", elapsed)
	}
}

func TestHostResolverDNSServer(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var mu sync.Mutex
	queries := 0
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			queries++
			mu.Unlock()
			_, _ = pc.WriteTo(dnsAnswer(t, buf[:n], map[string]string{"udp.tamamo.test": "127.0.0.7"}), from)
		}
	}()
	r, err := newHostResolver(map[string][]string{"static.test": {"127.0.0.9"}}, pc.LocalAddr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, ok, err := r.lookup(ctx, "udp.tamamo.test")
	if !ok || err != nil || len(addrs) != 1 || addrs[0].String() != "127.0.0.7" {
		t.Fatalf("lookup: %v %v %v", addrs, ok, err)
	}
	mu.Lock()
	before := queries
	mu.Unlock()
	if _, _, err := r.lookup(ctx, "UDP.tamamo.test."); err != nil { // cached
		t.Fatal(err)
	}
	if addrs, _, _ := r.lookup(ctx, "static.test"); len(addrs) != 1 || addrs[0].String() != "127.0.0.9" {
		t.Fatalf("resolve= under dns=: %v", addrs)
	}
	mu.Lock()
	after := queries
	mu.Unlock()
	if after != before {
		t.Fatalf("%d more queries for cached and static names", after-before)
	}
	if _, _, err := r.lookup(ctx, "missing.tamamo.test"); err == nil {
		t.Fatal("NXDOMAIN resolved")
	}
}

func TestHostResolverDoH(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, req *stdhttp.Request) {
		var query []byte
		if req.Method == stdhttp.MethodPost {
			if req.Header.Get("Content-Type") != "application/dns-message" {
				t.Errorf("content type %q", req.Header.Get("Content-Type"))
			}
			query, _ = io.ReadAll(req.Body)
		} else {
			query, _ = base64.RawURLEncoding.DecodeString(req.URL.Query().Get("dns"))
		}
		if len(query) < 2 || query[0] != 0 || query[1] != 0 {
			t.Errorf("query ID not 0: % x", query[:min(2, len(query))])
		}
		if len(query)%dohPaddingBlock != 0 {
			t.Errorf("query of %d bytes, not padded to %d", len(query), dohPaddingBlock)
		}
		// as Chrome's DoH: these headers and no other (no Go User-Agent, no gzip)
		var names []string
		for name := range req.Header {
			if name != "Content-Length" && name != "Content-Type" {
				names = append(names, name+": "+req.Header.Get(name))
			}
		}
		sort.Strings(names)
		if got := strings.Join(names, ", "); got != "Accept-Encoding: identity, Accept-Language: *, Accept: application/dns-message, User-Agent: Chrome" {
			t.Errorf("DoH headers: %s", got)
		}
		mu.Lock()
		seen = append(seen, req.Method+" "+req.Header.Get("Accept"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsAnswer(t, query, map[string]string{"doh.tamamo.test": "127.0.0.8"}))
	}))
	defer srv.Close()
	// the DoH server's own name comes from resolve=
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	for _, template := range []string{"https://doh-server.test:" + strconv.Itoa(port) + "/dns-query",
		"https://doh-server.test:" + strconv.Itoa(port) + "/dns-query{?dns}"} {
		payload := `{"resolve": {"doh-server.test": ["127.0.0.1"]}, "dns": "` + template + `"}`
		r, err := sessionResolverFrom([]byte(payload), dohClient{profile: profiles.Chrome_133, insecure: true, timeoutMs: 10000})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		addrs, err := r.lookupIPAddr(ctx, "doh.tamamo.test")
		cancel()
		if err != nil || len(addrs) != 1 || addrs[0].IP.String() != "127.0.0.8" {
			t.Fatalf("%s: %v %v", template, addrs, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || !strings.HasPrefix(seen[0], "POST application/dns-message") || !strings.HasPrefix(seen[len(seen)-1], "GET ") {
		t.Fatalf("requests: %v", seen)
	}
}

func TestSocks4LookupThroughResolver(t *testing.T) {
	r, _ := newHostResolver(map[string][]string{"v4.test": {"2001:db8::1", "192.0.2.4"}, "v6.test": {"2001:db8::1"}}, "", nil)
	d := &socks4Dialer{resolver: r}
	if ip, err := d.lookup4(context.Background(), "v4.test"); err != nil || ip.String() != "192.0.2.4" {
		t.Fatalf("v4.test: %v %v", ip, err)
	}
	if _, err := d.lookup4(context.Background(), "v6.test"); err == nil {
		t.Fatal("an IPv6-only name gave socks4 an address")
	}
}

// countingExchange: a dns= exchange that answers with answer (nil: an error) and
// counts its queries.
func countingExchange(t *testing.T, answers map[string]string, fail error, count *atomic.Int32) dnsExchange {
	return func(ctx context.Context, msg []byte) ([]byte, error) {
		count.Add(1)
		if fail != nil {
			return nil, fail
		}
		return dnsAnswer(t, msg, answers), nil
	}
}

func TestHostResolverOneQueryPerFamily(t *testing.T) {
	var count atomic.Int32
	r, _ := newHostResolver(nil, "https://doh.test/dns-query", countingExchange(t, nil, errors.New("HTTP 500"), &count))
	_, ok, err := r.lookup(context.Background(), "fails.test")
	if !ok || err == nil {
		t.Fatalf("%v %v", ok, err)
	}
	if n := count.Load(); n != 2 {
		t.Fatalf("%d queries for one failing lookup, want 2 (A and AAAA)", n)
	}
	var de *net.DNSError
	if !errors.As(err, &de) || de.Server != "https://doh.test/dns-query" || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("error %v", err)
	}
	// NXDOMAIN: not found
	count.Store(0)
	r, _ = newHostResolver(nil, "https://doh.test/dns-query", countingExchange(t, map[string]string{}, nil, &count))
	if _, _, err := r.lookup(context.Background(), "missing.test"); !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("NXDOMAIN: %v", err)
	}
	// localhost and *.localhost: never asked
	count.Store(0)
	for _, name := range []string{"localhost", "app.localhost.", "A.B.LOCALHOST"} {
		addrs, ok, err := r.lookup(context.Background(), name)
		if !ok || err != nil || len(addrs) != 2 || !addrs[0].IsLoopback() || !addrs[1].IsLoopback() {
			t.Fatalf("%s: %v %v %v", name, addrs, ok, err)
		}
	}
	if count.Load() != 0 {
		t.Fatalf("%d queries for localhost names", count.Load())
	}
}

func TestHostResolverDialTimeoutCoversTheLookup(t *testing.T) {
	hang := func(ctx context.Context, msg []byte) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r, _ := newHostResolver(nil, "https://doh.test/dns-query", hang)
	start := time.Now()
	_, err := r.dial(context.Background(), &net.Dialer{Timeout: 300 * time.Millisecond}, "tcp", "hangs.test:443")
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsTimeout {
		t.Fatalf("not a DNS timeout: %v", err)
	}
}

func TestHostResolverCNAMEChain(t *testing.T) {
	exchange := func(ctx context.Context, msg []byte) ([]byte, error) {
		var p dnsmessage.Parser
		h, _ := p.Start(msg)
		q, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		mid, end := dnsmessage.MustNewName("mid.test."), dnsmessage.MustNewName("End.test.")
		hdr := func(n dnsmessage.Name) dnsmessage.ResourceHeader {
			return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}
		}
		if q.Type == dnsmessage.TypeAAAA {
			_ = b.AAAAResource(hdr(end), dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::5").As16()})
		} else {
			_ = b.AResource(hdr(dnsmessage.MustNewName("other.test.")), dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}})
			_ = b.AResource(hdr(end), dnsmessage.AResource{A: [4]byte{192, 0, 2, 5}})
		}
		_ = b.CNAMEResource(hdr(mid), dnsmessage.CNAMEResource{CNAME: end})
		_ = b.CNAMEResource(hdr(q.Name), dnsmessage.CNAMEResource{CNAME: mid})
		return b.Finish()
	}
	r, _ := newHostResolver(nil, "https://doh.test/dns-query", exchange)
	addrs, _, err := r.lookup(context.Background(), "start.test")
	if err != nil || len(addrs) != 2 {
		t.Fatalf("%v %v", addrs, err)
	}
	got := map[string]bool{addrs[0].String(): true, addrs[1].String(): true}
	if !got["192.0.2.5"] || !got["2001:db8::5"] {
		t.Fatalf("addresses %v: the chain's end only", addrs)
	}
	if name, ok := r.canonicalName(context.Background(), "start.test"); !ok || name != "end.test" {
		t.Fatalf("canonical %q %v", name, ok)
	}
}

func TestSessionResolverRejectsAMalformedPayload(t *testing.T) {
	if _, err := sessionResolverFrom([]byte(`{"resolve":{"a.test":"1.2.3.4"},"dns":"8.8.8.8"}`), dohClient{}); err == nil {
		t.Fatal("a malformed resolve= went unnoticed")
	}
	if _, err := newHostResolver(map[string][]string{"192.0.2.1": {"192.0.2.2"}}, "", nil); err == nil {
		t.Fatal("an IP address as a resolve= name")
	}
	if server, err := dnsServer("UDP://8.8.8.8"); err != nil || server != "8.8.8.8:53" {
		t.Fatalf("UDP://: %q %v", server, err)
	}
}

func TestDohAnswerOfAnotherType(t *testing.T) {
	srv := httptest.NewTLSServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, req *stdhttp.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>captive portal</html>"))
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	payload := `{"resolve": {"doh-server.test": ["127.0.0.1"]}, "dns": "https://doh-server.test:` + strconv.Itoa(port) + `/dns-query"}`
	r, err := sessionResolverFrom([]byte(payload), dohClient{profile: profiles.Chrome_133, insecure: true, timeoutMs: 10000})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	_, _, err = r.lookup(context.Background(), "x.test")
	if err == nil || !strings.Contains(err.Error(), "not application/dns-message") {
		t.Fatalf("%v", err)
	}
	r.close()
	if _, _, err := r.lookup(context.Background(), "y.test"); !errors.Is(err, net.ErrClosed) && (err == nil || !strings.Contains(err.Error(), "closed")) {
		t.Fatalf("a closed resolver: %v", err)
	}
}

type recordingDialer struct{ got []string }

func (d *recordingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.got = append(d.got, address)
	return nil, errors.New("recorded")
}

func TestSocks5PinnedTargets(t *testing.T) {
	r, _ := newHostResolver(map[string][]string{"pinned.test": {"2001:db8::1", "192.0.2.7"}}, "", nil)
	inner := &recordingDialer{}
	p := pinnedTargets{inner, r}
	_, _ = p.DialContext(context.Background(), "tcp", "Pinned.Test:443")
	_, _ = p.DialContext(context.Background(), "tcp", "other.test:443")
	_, _ = p.DialContext(context.Background(), "tcp6", "pinned.test:443")
	want := []string{"192.0.2.7:443", "other.test:443", "[2001:db8::1]:443"}
	if strings.Join(inner.got, " ") != strings.Join(want, " ") {
		t.Fatalf("targets %v, want %v", inner.got, want)
	}
}

func TestDohQueryPadding(t *testing.T) {
	for _, name := range []string{"a.test", strings.Repeat("x", 60) + ".example.com", strings.Repeat("y", 63) + "." + strings.Repeat("z", 63) + ".test"} {
		msg, err := dnsQuery(0, name, dnsmessage.TypeA, true)
		if err != nil || len(msg)%dohPaddingBlock != 0 {
			t.Fatalf("%s: %d bytes, %v", name, len(msg), err)
		}
		if _, _, err := parseDNSAnswer(msg, 1, name, dnsmessage.TypeA); err == nil {
			t.Fatal("a query parsed as an answer")
		}
	}
}

func TestParseHosts(t *testing.T) {
	names := parseHosts([]byte("# comment\n127.0.0.1 Local.Test alias.test. # trailing\n::1 local.test\nfe80::1%eth0 zoned.test\nbad line\n"))
	if got := names["local.test"]; len(got) != 2 || got[0].String() != "127.0.0.1" || got[1].String() != "::1" {
		t.Fatalf("local.test %v", got)
	}
	if len(names["alias.test"]) != 1 || len(names["zoned.test"]) != 0 {
		t.Fatalf("%v", names)
	}
}

func TestHostResolverJoinsLookups(t *testing.T) {
	var count atomic.Int32
	slow := func(ctx context.Context, msg []byte) ([]byte, error) {
		count.Add(1)
		time.Sleep(50 * time.Millisecond)
		return dnsAnswer(t, msg, map[string]string{"joined.test": "192.0.2.7"}), nil
	}
	r, _ := newHostResolver(nil, "https://doh.test/dns-query", slow)
	defer r.close()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if addrs, _, err := r.lookup(context.Background(), "joined.test"); err != nil || len(addrs) != 1 {
				t.Errorf("%v %v", addrs, err)
			}
		}()
	}
	wg.Wait()
	if _, _, err := r.lookup(context.Background(), "JOINED.test."); err != nil {
		t.Fatal(err)
	}
	if n := count.Load(); n != 2 {
		t.Fatalf("%d queries for 21 lookups of one name, want 2 (one A, one AAAA)", n)
	}
}

func TestHostResolverPartialAnswerIsNotCached(t *testing.T) {
	var count atomic.Int32
	noAAAA := func(ctx context.Context, msg []byte) ([]byte, error) {
		count.Add(1)
		if msg[len(msg)-3] == byte(dnsmessage.TypeAAAA) || bytes.Contains(msg, []byte{0, 28, 0, 1}) {
			<-ctx.Done() // a server that never answers AAAA
			return nil, ctx.Err()
		}
		return dnsAnswer(t, msg, map[string]string{"half.test": "192.0.2.9"}), nil
	}
	r, _ := newHostResolver(nil, "https://doh.test/dns-query", noAAAA)
	defer r.close()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, _, err := r.lookup(ctx, "half.test")
	if err != nil || len(addrs) != 1 || addrs[0].String() != "192.0.2.9" {
		t.Fatalf("%v %v", addrs, err)
	}
	if took := time.Since(start); took > otherFamilyWait+time.Second {
		t.Fatalf("the A answer waited %v for AAAA", took)
	}
	if _, _, err := r.lookup(ctx, "half.test"); err != nil {
		t.Fatal(err)
	}
	if n := count.Load(); n != 4 {
		t.Fatalf("%d queries, want 4: an answer without AAAA is not cached", n)
	}
}

func TestDNSAnswerMatchesTheQuestion(t *testing.T) {
	query, err := dnsQuery(0x1234, "asked.test", dnsmessage.TypeA, false)
	if err != nil {
		t.Fatal(err)
	}
	answer := dnsAnswer(t, query, map[string]string{"asked.test": "192.0.2.1"})
	if addrs, _, err := parseDNSAnswer(answer, 0x1234, "asked.test", dnsmessage.TypeA); err != nil || len(addrs) != 1 {
		t.Fatalf("%v %v", addrs, err)
	}
	if !answersQuery(answer, query) {
		t.Fatal("the answer does not answer its query")
	}
	other, _ := dnsQuery(0x1234, "other.test", dnsmessage.TypeA, false)
	spoofed := dnsAnswer(t, other, map[string]string{"other.test": "192.0.2.66"})
	if _, _, err := parseDNSAnswer(spoofed, 0x1234, "asked.test", dnsmessage.TypeA); err == nil {
		t.Fatal("an answer to another name taken")
	}
	if answersQuery(spoofed, query) || answersQuery(query, query) { // another question; a reflected query
		t.Fatal("answersQuery took a datagram that is not the answer")
	}
	if _, _, err := parseDNSAnswer(answer, 0x1234, "asked.test", dnsmessage.TypeAAAA); err == nil {
		t.Fatal("an answer of another type taken")
	}
	upper := append([]byte(nil), answer...)
	copy(upper[13:18], "ASKED")
	if !answersQuery(upper, query) {
		t.Fatal("the name's case matters")
	}
}
