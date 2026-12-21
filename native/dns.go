package native

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	"github.com/yokai7482/tamamo/native/third_party/tls-client/profiles"
	"golang.org/x/net/dns/dnsmessage"
	proxy "golang.org/x/net/proxy"
)

// hostResolver: how a session finds the addresses of the names it connects to, when
// resolve= or dns= is set (nil: the system resolver, through net.Dialer, as before).
// resolve= names come first; with dns=, localhost and *.localhost are the loopback
// addresses, the hosts file comes next, and other names go to the DNS server of dns=
// (a DNS-over-HTTPS URL or a server address) as one A and one AAAA query each - no
// search suffixes, no other server. Without dns=, names not in resolve= are dialled
// as before. Answers of dns= are kept for a minute, as Chrome keeps those of the
// system resolver.
type hostResolver struct {
	static   map[string][]netip.Addr // lower-case names without a final dot
	exchange dnsExchange             // dns=; nil: no dns=
	server   string                  // dns=, as errors name it
	padding  bool                    // DNS over HTTPS: queries padded to 128 bytes (RFC 8467), as Chrome's
	plainID  bool                    // plain DNS: random query IDs, answers must match
	closer   func()                  // the DNS-over-HTTPS client's connections
	ctx      context.Context         // the lookups' own: ends with the session
	stop     context.CancelFunc
	mu       sync.Mutex
	cache    map[string]cachedAddrs
	inflight map[string]*lookupCall // lookups running, joined by every caller of the name
}

// cachedAddrs: a complete answer (both families answered, or said there is none).
type cachedAddrs struct {
	addrs     []netip.Addr
	canonical string
	expires   time.Time
}

// lookupCall: one lookup of a name, shared by the callers that ask while it runs, as
// Chrome's HostResolverManager joins identical jobs.
type lookupCall struct {
	done      chan struct{}
	addrs     []netip.Addr
	canonical string
	err       error
}

const (
	dnsCacheTTL = time.Minute
	// fallbackDelay: Happy Eyeballs, the wait before the other address family is tried
	// alongside (Chrome's kIPv6FallbackTime, Go's default)
	fallbackDelay = 300 * time.Millisecond
	// dnsLookupTimeout bounds a lookup that has no deadline of its own
	dnsLookupTimeout = 15 * time.Second
	// udpAttemptTimeout: plain DNS over UDP, the wait for an answer before the query is
	// sent again (twice in all)
	udpAttemptTimeout = 2500 * time.Millisecond
	dohPaddingBlock   = 128
	// otherFamilyWait: once A or AAAA has addresses, the most the other query is waited
	// for, so that a server that does not answer one family leaves the dial time to
	// connect (such a partial answer is used, not cached)
	otherFamilyWait = time.Second
)

// dnsExchange sends one DNS message and returns the answer.
type dnsExchange func(ctx context.Context, msg []byte) ([]byte, error)

// newHostResolver: nil when neither resolve= nor dns= is set. exchange carries the DNS
// messages of a dns= URL; a dns= address is a server for plain DNS (UDP, then TCP).
func newHostResolver(resolve map[string][]string, dns string, exchange dnsExchange) (*hostResolver, error) {
	return buildHostResolver(resolve, dns, exchange, nil)
}

// buildHostResolver: newHostResolver, plain DNS sent from local (nil: any address).
func buildHostResolver(resolve map[string][]string, dns string, exchange dnsExchange, local net.IP) (*hostResolver, error) {
	if len(resolve) == 0 && dns == "" {
		return nil, nil
	}
	r := &hostResolver{static: map[string][]netip.Addr{}, cache: map[string]cachedAddrs{}, inflight: map[string]*lookupCall{}}
	r.ctx, r.stop = context.WithCancel(context.Background())
	for name, values := range resolve {
		key := dnsName(strings.TrimSpace(name))
		if key == "" {
			return nil, fmt.Errorf("resolve: empty host name")
		}
		ascii, err := toASCII(key) // as the connection encodes the name
		if err == nil {
			err = dnsLength(ascii)
		}
		if err != nil {
			return nil, fmt.Errorf("resolve: %q is not a host name: %v", name, err)
		}
		key = dnsName(ascii)
		if _, err := netip.ParseAddr(strings.Trim(key, "[]")); err == nil {
			return nil, fmt.Errorf("resolve: %s is an IP address, not a host name", name)
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("resolve: %s has no address", name)
		}
		for _, value := range values {
			addr, err := netip.ParseAddr(strings.Trim(value, "[]"))
			if err != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("resolve: %s: %q is not an IP address", name, value)
			}
			r.static[key] = append(r.static[key], addr.Unmap())
		}
	}
	switch {
	case dns == "":
	case exchange != nil:
		r.exchange, r.server, r.padding = exchange, dns, true
	default:
		server, err := dnsServer(dns)
		if err != nil {
			return nil, err
		}
		r.exchange, r.server, r.plainID = plainExchange(server, local), server, true
	}
	return r, nil
}

// dnsServer: host:port of a dns= server address ("8.8.8.8", "8.8.8.8:53", "[::1]:53",
// "udp://8.8.8.8"); an IP address, so that finding the server needs no DNS.
func dnsServer(value string) (string, error) {
	rest := value
	if len(rest) >= 6 && strings.EqualFold(rest[:6], "udp://") {
		rest = rest[6:]
	}
	if addr, err := netip.ParseAddr(strings.Trim(rest, "[]")); err == nil && addr.Zone() == "" {
		return net.JoinHostPort(addr.String(), "53"), nil
	}
	if ap, err := netip.ParseAddrPort(rest); err == nil && ap.Addr().Zone() == "" && ap.Port() != 0 {
		return ap.String(), nil
	}
	return "", fmt.Errorf("dns: %q is neither an https:// URL nor the IP address of a DNS server", value)
}

func dnsName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// close: the connections of the DNS-over-HTTPS client end (the session is released).
func (r *hostResolver) close() {
	if r != nil && r.stop != nil {
		r.stop()
	}
	if r != nil && r.closer != nil {
		r.closer()
	}
}

// pinned: the resolve= addresses of host (nil: none).
func (r *hostResolver) pinned(host string) []netip.Addr {
	if r == nil {
		return nil
	}
	return r.static[dnsName(host)]
}

// lookup: the addresses of host, and whether this resolver answers for it (false: dial
// the name as before: no resolve= entry and no dns=).
func (r *hostResolver) lookup(ctx context.Context, host string) ([]netip.Addr, bool, error) {
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{addr}, true, nil
	}
	key := dnsName(host)
	if addrs, ok := r.static[key]; ok {
		return addrs, true, nil
	}
	if r.exchange == nil {
		return nil, false, nil
	}
	if key == "localhost" || strings.HasSuffix(key, ".localhost") { // as Chrome: never asked
		return []netip.Addr{netip.IPv6Loopback(), netip.AddrFrom4([4]byte{127, 0, 0, 1})}, true, nil
	}
	if addrs := hostsFile.lookup(key); len(addrs) > 0 {
		return addrs, true, nil
	}
	addrs, _, err := r.answer(ctx, host, key)
	if err != nil {
		return nil, true, err
	}
	return addrs, true, nil
}

// answer: the addresses and canonical name of key, cached or from the lookup of the
// name that runs (started here when none does). The lookup has its own time limit
// (dnsLookupTimeout) and ends with the session; a caller stops waiting at its own.
func (r *hostResolver) answer(ctx context.Context, host, key string) ([]netip.Addr, string, error) {
	r.mu.Lock()
	if entry, ok := r.cache[key]; ok && time.Now().Before(entry.expires) {
		r.mu.Unlock()
		return entry.addrs, entry.canonical, nil
	}
	if r.inflight == nil {
		r.inflight = map[string]*lookupCall{}
	}
	call, running := r.inflight[key]
	if !running {
		call = &lookupCall{done: make(chan struct{})}
		r.inflight[key] = call
		go r.run(host, key, call)
	}
	r.mu.Unlock()
	select {
	case <-call.done:
		return call.addrs, call.canonical, call.err
	case <-ctx.Done():
		return nil, "", r.dnsError(host, ctx.Err())
	}
}

func (r *hostResolver) run(host, key string, call *lookupCall) {
	base := r.ctx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, dnsLookupTimeout)
	defer cancel()
	addrs, canonical, complete, err := r.resolve(ctx, host, key)
	r.mu.Lock()
	delete(r.inflight, key)
	if r.cache == nil {
		r.cache = map[string]cachedAddrs{}
	}
	if err == nil && complete {
		if len(r.cache) > 4096 { // a crawl of many names: start over rather than grow
			clear(r.cache)
		}
		r.cache[key] = cachedAddrs{addrs, canonical, time.Now().Add(dnsCacheTTL)}
	}
	r.mu.Unlock()
	call.addrs, call.canonical, call.err = addrs, canonical, err
	close(call.done)
}

// resolve: the A and AAAA records of key from the dns= server (both queries at once),
// IPv6 first when this machine has a route to it, and the name's canonical name;
// complete: both queries answered (with addresses or that there are none).
func (r *hostResolver) resolve(ctx context.Context, host, key string) ([]netip.Addr, string, bool, error) {
	type result struct {
		addrs     []netip.Addr
		canonical string
		err       error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make([]result, 2)
	done := make(chan int, 2)
	for i, qtype := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeA} {
		go func() {
			addrs, canonical, err := r.query(ctx, key, qtype)
			results[i] = result{addrs, canonical, err}
			done <- i
		}()
	}
	var other <-chan time.Time
	for got := 0; got < 2; got++ {
		select {
		case i := <-done:
			if got == 0 && len(results[i].addrs) > 0 {
				t := time.NewTimer(otherFamilyWait)
				defer t.Stop()
				other = t.C
			}
		case <-other:
			cancel() // the other query ends with the context's error
			other = nil
			got--
		}
	}
	v6, v4 := results[0], results[1]
	complete := (v6.err == nil || isNotFound(v6.err)) && (v4.err == nil || isNotFound(v4.err))
	canonical := v4.canonical
	if canonical == "" {
		canonical = v6.canonical
	}
	if len(v6.addrs)+len(v4.addrs) == 0 {
		err := v4.err
		if err == nil || (v6.err != nil && !isNotFound(v6.err)) {
			err = v6.err
		}
		if err == nil {
			err = errNoAddress
		}
		return nil, canonical, false, r.dnsError(host, err)
	}
	var addrs []netip.Addr
	if len(v6.addrs) > 0 && (len(v4.addrs) == 0 || routable(v6.addrs[0])) {
		addrs = append(append(addrs, v6.addrs...), v4.addrs...)
	} else {
		addrs = append(append(addrs, v4.addrs...), v6.addrs...)
	}
	return addrs, canonical, complete, nil
}

// canonicalName: the canonical name of host as the dns= server gives it (the end of
// its CNAME chain); ok false: this resolver does not look host up (the system's does).
func (r *hostResolver) canonicalName(ctx context.Context, host string) (string, bool) {
	if r == nil {
		return "", false
	}
	key := dnsName(host)
	if _, pinned := r.static[key]; pinned {
		return host, true // an address of our choosing: no name to ask about
	}
	if r.exchange == nil {
		return "", false
	}
	if key == "localhost" || strings.HasSuffix(key, ".localhost") || len(hostsFile.lookup(key)) > 0 {
		return host, true
	}
	if _, canonical, err := r.answer(ctx, host, key); err == nil && canonical != "" {
		return canonical, true
	}
	return host, true
}

var errNoAddress = errors.New("no such host")

type notFoundError struct{ rcode dnsmessage.RCode }

func (e notFoundError) Error() string { return "no such host" }

func isNotFound(err error) bool {
	var nf notFoundError
	return errors.Is(err, errNoAddress) || errors.As(err, &nf)
}

// dnsError: err as net.Resolver reports it, naming the dns= server.
func (r *hostResolver) dnsError(host string, err error) error {
	var de *net.DNSError
	if errors.As(err, &de) {
		return de
	}
	timeout := errors.Is(err, context.DeadlineExceeded)
	var te interface{ Timeout() bool }
	if errors.As(err, &te) && te.Timeout() {
		timeout = true
	}
	return &net.DNSError{Err: err.Error(), Name: host, Server: r.server, IsNotFound: isNotFound(err), IsTimeout: timeout}
}

// query: the addresses of one query for name (A or AAAA), following the answer's
// CNAME chain, and the chain's end.
func (r *hostResolver) query(ctx context.Context, name string, qtype dnsmessage.Type) ([]netip.Addr, string, error) {
	var id uint16 // DNS over HTTPS: ID 0, so that HTTP caches can share answers (RFC 8484 4.1)
	if r.plainID {
		var b [2]byte
		_, _ = rand.Read(b[:])
		id = binary.BigEndian.Uint16(b[:])
	}
	msg, err := dnsQuery(id, name, qtype, r.padding)
	if err != nil {
		return nil, "", err
	}
	answer, err := r.exchange(ctx, msg)
	if err != nil {
		return nil, "", err
	}
	return parseDNSAnswer(answer, id, name, qtype)
}

// dnsQuery: a recursive query for name; padded, with an EDNS(0) padding option that
// makes the message a multiple of 128 bytes long (RFC 8467), so that its length does
// not tell the name's.
func dnsQuery(id uint16, name string, qtype dnsmessage.Type, padding bool) ([]byte, error) {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, fmt.Errorf("dns: %q is not a host name", name)
	}
	build := func(pad int) ([]byte, error) {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
			return nil, err
		}
		if pad >= 0 {
			if err := b.StartAdditionals(); err != nil {
				return nil, err
			}
			var h dnsmessage.ResourceHeader
			if err := h.SetEDNS0(4096, dnsmessage.RCodeSuccess, false); err != nil {
				return nil, err
			}
			opt := dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, pad)}}}
			if err := b.OPTResource(h, opt); err != nil {
				return nil, err
			}
		}
		return b.Finish()
	}
	if !padding {
		return build(-1)
	}
	msg, err := build(0)
	if err != nil {
		return nil, err
	}
	return build((dohPaddingBlock - len(msg)%dohPaddingBlock) % dohPaddingBlock)
}

// parseDNSAnswer: the A or AAAA addresses of name in answer, the answer to query id,
// following CNAME records (at most 16), and the name they lead to.
func parseDNSAnswer(answer []byte, id uint16, name string, qtype dnsmessage.Type) ([]netip.Addr, string, error) {
	var p dnsmessage.Parser
	h, err := p.Start(answer)
	if err != nil {
		return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
	}
	if !h.Response || h.ID != id {
		return nil, "", errors.New("dns: the answer is not that of the query")
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, "", notFoundError{h.RCode}
	default:
		return nil, "", fmt.Errorf("dns: the server answered %s", strings.TrimPrefix(h.RCode.String(), "RCode"))
	}
	// the question echoed, as Go's resolver checks: an answer that only guessed the ID
	// (an off-path spoofer's) is not taken
	q, err := p.Question()
	if err != nil || q.Type != qtype || q.Class != dnsmessage.ClassINET ||
		!strings.EqualFold(strings.TrimSuffix(q.Name.String(), "."), strings.TrimSuffix(name, ".")) {
		return nil, "", errors.New("dns: the answer is not that of the query")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
	}
	type record struct {
		owner string
		addr  netip.Addr
	}
	cnames := map[string]string{}
	var records []record
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
		}
		owner := dnsName(rh.Name.String())
		switch {
		case rh.Type == dnsmessage.TypeCNAME:
			c, err := p.CNAMEResource()
			if err != nil {
				return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
			}
			cnames[owner] = dnsName(c.CNAME.String())
		case rh.Type == qtype && qtype == dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
			}
			records = append(records, record{owner, netip.AddrFrom4(a.A)})
		case rh.Type == qtype && qtype == dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
			}
			records = append(records, record{owner, netip.AddrFrom16(a.AAAA).Unmap()})
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, "", fmt.Errorf("dns: malformed answer: %w", err)
			}
		}
	}
	current := dnsName(name)
	for hops := 0; hops < 16; hops++ {
		next, ok := cnames[current]
		if !ok {
			break
		}
		current = next
	}
	var addrs []netip.Addr
	for _, rec := range records {
		if rec.owner == current {
			addrs = append(addrs, rec.addr)
		}
	}
	return addrs, current, nil
}

// routable: whether this machine has a route to addr (a UDP socket "connects" to it;
// nothing is sent) - an IPv6 answer goes first only then, as RFC 6724 sorts.
func routable(addr netip.Addr) bool {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 53)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// plainExchange: the messages of a dns= server address: over UDP, sent twice at most,
// and over TCP when the answer is truncated; from local when set.
func plainExchange(server string, local net.IP) dnsExchange {
	return func(ctx context.Context, msg []byte) ([]byte, error) {
		answer, err := udpExchange(ctx, server, local, msg)
		if err != nil {
			return nil, err
		}
		if len(answer) > 2 && answer[2]&0x02 != 0 { // TC: the whole answer over TCP
			return tcpExchange(ctx, server, local, msg)
		}
		return answer, nil
	}
}

func udpExchange(ctx context.Context, server string, local net.IP, msg []byte) ([]byte, error) {
	d := net.Dialer{}
	if local != nil {
		d.LocalAddr = &net.UDPAddr{IP: local}
	}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, 0x10000)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		deadline := time.Now().Add(udpAttemptTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetDeadline(deadline)
		if ctx.Err() != nil { // cancelled before the deadline above replaced the cancel's
			return nil, ctx.Err()
		}
		if _, err := conn.Write(msg); err != nil {
			return nil, err
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				lastErr = err
				break
			}
			if answersQuery(buf[:n], msg) { // other datagrams (a guessed ID, a reflected query): not ours
				return append([]byte(nil), buf[:n]...), nil
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ne net.Error
		if !errors.As(lastErr, &ne) || !ne.Timeout() {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

// answersQuery: answer is a response to msg: its ID, a response, and msg's question
// (name compared without case).
func answersQuery(answer, msg []byte) bool {
	end := 12
	for end < len(msg) && msg[end] != 0 {
		end += int(msg[end]) + 1
	}
	end += 5 // the root label, QTYPE, QCLASS
	if len(msg) < end || len(answer) < end || answer[0] != msg[0] || answer[1] != msg[1] || answer[2]&0x80 == 0 ||
		answer[4] != msg[4] || answer[5] != msg[5] {
		return false
	}
	return bytes.EqualFold(answer[12:end], msg[12:end])
}

func tcpExchange(ctx context.Context, server string, local net.IP, msg []byte) ([]byte, error) {
	d := net.Dialer{}
	if local != nil {
		d.LocalAddr = &net.TCPAddr{IP: local}
	}
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if ctx.Err() != nil { // cancelled before the deadline above replaced the cancel's
		return nil, ctx.Err()
	}
	framed := append([]byte{byte(len(msg) >> 8), byte(len(msg))}, msg...)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	answer := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// hostsFile: the system's hosts file, read again when it changes (looked at every
// few seconds at most), as the system resolver and Chrome read it before DNS.
var hostsFile = &hostsTable{}

type hostsTable struct {
	mu      sync.Mutex
	checked time.Time
	modTime time.Time
	size    int64
	names   map[string][]netip.Addr
}

func hostsPath() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

func (h *hostsTable) lookup(key string) []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	if time.Since(h.checked) > 5*time.Second {
		h.checked = time.Now()
		path := hostsPath()
		if info, err := os.Stat(path); err != nil {
			h.names = nil
		} else if !info.ModTime().Equal(h.modTime) || info.Size() != h.size || h.names == nil {
			h.modTime, h.size = info.ModTime(), info.Size()
			data, _ := os.ReadFile(path)
			h.names = parseHosts(data)
		}
	}
	return h.names[key]
}

func parseHosts(data []byte) map[string][]netip.Addr {
	names := map[string][]netip.Addr{}
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil || addr.Zone() != "" {
			continue
		}
		for _, name := range fields[1:] {
			key := dnsName(name)
			names[key] = append(names[key], addr.Unmap())
		}
	}
	return names
}

// dial: d.DialContext to address, whose host this resolver finds; the addresses are
// tried as net.Dialer tries those of a name: one family in order, the other joining
// after fallbackDelay (Happy Eyeballs).
func (r *hostResolver) dial(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
	if r == nil {
		return d.DialContext(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return d.DialContext(ctx, network, address)
	}
	if _, ok := r.static[dnsName(host)]; !ok && r.exchange == nil {
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
			return d.DialContext(ctx, network, address) // a name for the system resolver
		}
	}
	if d.Timeout > 0 { // the dialer's limit covers the lookup and every attempt, as for a name
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	addrs, ok, err := r.lookup(ctx, host)
	if !ok {
		return d.DialContext(ctx, network, address)
	}
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	addrs = forNetwork(addrs, network)
	if local := localIP(d.LocalAddr); local.IsValid() { // a local address of one family: that family only
		addrs = forNetwork(addrs, map[bool]string{true: "tcp4", false: "tcp6"}[local.Is4()])
	}
	if len(addrs) == 0 {
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no suitable address", Name: host, IsNotFound: true}}
	}
	one := *d
	one.Timeout = 0
	primaries, fallbacks := splitFamilies(addrs)
	if len(fallbacks) == 0 || network == "udp" || d.FallbackDelay < 0 { // as Go: no race, one after another
		return dialSerial(ctx, &one, network, slices.Concat(primaries, fallbacks), port)
	}
	delay := fallbackDelay
	if d.FallbackDelay > 0 {
		delay = d.FallbackDelay
	}
	type result struct {
		conn    net.Conn
		err     error
		primary bool
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, 2)
	start := func(list []netip.Addr, primary bool) {
		conn, err := dialSerial(ctx, &one, network, list, port)
		results <- result{conn, err, primary}
	}
	go start(primaries, true)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var firstErr error
	started, done := 1, 0
	for {
		select {
		case <-timer.C:
			if started == 1 {
				started++
				go start(fallbacks, false)
			}
		case res := <-results:
			done++
			if res.err == nil {
				// the other attempt, if any, ends with ctx; a connection it made is closed
				go func(n int) {
					for ; n > 0; n-- {
						if late := <-results; late.conn != nil {
							late.conn.Close()
						}
					}
				}(started - done)
				return res.conn, nil
			}
			if firstErr == nil || res.primary {
				firstErr = res.err
			}
			if started == 1 { // the primaries failed before the delay: the others now
				timer.Stop()
				started++
				go start(fallbacks, false)
			} else if done == started {
				return nil, firstErr
			}
		}
	}
}

func dialSerial(ctx context.Context, d *net.Dialer, network string, addrs []netip.Addr, port string) (net.Conn, error) {
	var firstErr error
	for i, addr := range addrs {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			break
		}
		attempt := ctx
		if deadline, ok := ctx.Deadline(); ok && len(addrs)-i > 1 {
			// as net.Dialer: an address gets its share of the time left, at least 2 s
			share := time.Until(deadline) / time.Duration(len(addrs)-i)
			if share < 2*time.Second {
				share = 2 * time.Second
			}
			if share < time.Until(deadline) {
				var cancel context.CancelFunc
				attempt, cancel = context.WithTimeout(ctx, share)
				defer cancel()
			}
		}
		conn, err := d.DialContext(attempt, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// localIP: the IP address of a dialer's LocalAddr (invalid: none, or unspecified).
func localIP(addr net.Addr) netip.Addr {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	parsed, ok := netip.AddrFromSlice(ip)
	if !ok || parsed.IsUnspecified() {
		return netip.Addr{}
	}
	return parsed.Unmap()
}

func forNetwork(addrs []netip.Addr, network string) []netip.Addr {
	want4, want6 := !strings.HasSuffix(network, "6"), !strings.HasSuffix(network, "4")
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if (addr.Is4() && want4) || (addr.Is6() && want6) {
			out = append(out, addr)
		}
	}
	return out
}

// splitFamilies: the addresses of the first one's family, and the others.
func splitFamilies(addrs []netip.Addr) (primaries, fallbacks []netip.Addr) {
	for _, addr := range addrs {
		if addr.Is4() == addrs[0].Is4() {
			primaries = append(primaries, addr)
		} else {
			fallbacks = append(fallbacks, addr)
		}
	}
	return primaries, fallbacks
}

// dohRequestURL: the request of one DNS message to a dns= URL, as Chrome sends it: a
// POST of application/dns-message, or a GET with ?dns= (base64url) when the URL is a
// template with {?dns} (RFC 8484 4.1, RFC 6570).
func dohRequestURL(template string, msg []byte) (target string, post bool) {
	if i := strings.Index(template, "{?dns}"); i >= 0 {
		base := template[:i] + template[i+len("{?dns}"):]
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		return base + sep + "dns=" + base64.RawURLEncoding.EncodeToString(msg), false
	}
	return template, true
}

// checkDohURL: a dns= value that names DNS over HTTPS.
func checkDohURL(value string) error {
	u, err := url.Parse(strings.Replace(value, "{?dns}", "", 1))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("dns: %q is not an https:// URL", value)
	}
	return nil
}

// lookupIPAddr: lookup for HTTP/3 (TransportOptions.LookupIPAddr); a name this resolver
// does not answer for goes to the system resolver.
func (r *hostResolver) lookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	addrs, ok, err := r.lookup(ctx, host)
	if !ok {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	if err != nil {
		return nil, err
	}
	out := make([]net.IPAddr, len(addrs))
	for i, addr := range addrs {
		out[i] = net.IPAddr{IP: addr.AsSlice()}
	}
	return out, nil
}

// resolvingDialer: the connections of d, the names found by r.
type resolvingDialer struct {
	r *hostResolver
	d *net.Dialer
}

func (rd resolvingDialer) Dial(network, address string) (net.Conn, error) {
	return rd.DialContext(context.Background(), network, address)
}

func (rd resolvingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return rd.r.dial(ctx, rd.d, network, address)
}

// bothDialer: Dial and DialContext (x/net's SOCKS5 takes a proxy.Dialer).
type bothDialer interface {
	proxy.Dialer
	proxy.ContextDialer
}

// contextDialer: d, or d with the names found by r (nil r: d as it is).
func (r *hostResolver) contextDialer(d *net.Dialer) bothDialer {
	if r == nil {
		return d
	}
	return resolvingDialer{r, d}
}

// dohClient: the settings a session's DNS-over-HTTPS requests are made with: its TLS
// profile and certificate checks, a direct connection (from local_address), the
// server's own name found through resolve= or the system resolver.
type dohClient struct {
	profile   profiles.ClientProfile
	roots     *x509.CertPool // verify='ca.pem' (nil: the system's); never ECH or a client certificate
	insecure  bool
	timeoutMs int
	localAddr *net.TCPAddr
	syn       *tcpSyn // the session's tcp_syn: the DoH server sees the same SYN as the targets
}

// sessionResolvers: client -> its *hostResolver, closed with the session.
var sessionResolvers sync.Map

// sessionResolverFrom: the resolver of the payload's resolve= and dns= (nil: neither).
func sessionResolverFrom(rawPayload []byte, doh dohClient) (*hostResolver, error) {
	var env struct {
		Resolve map[string][]string `json:"resolve"`
		DNS     string              `json:"dns"`
	}
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		return nil, fmt.Errorf("resolve, dns: %w", err)
	}
	dns := strings.TrimSpace(env.DNS)
	var local net.IP
	if doh.localAddr != nil {
		local = doh.localAddr.IP
	}
	if !strings.HasPrefix(strings.ToLower(dns), "https://") {
		return buildHostResolver(env.Resolve, dns, nil, local)
	}
	if err := checkDohURL(dns); err != nil {
		return nil, err
	}
	static, err := newHostResolver(env.Resolve, "", nil)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var client tls_client.HttpClient
	var closed bool
	exchange := func(ctx context.Context, msg []byte) ([]byte, error) {
		mu.Lock()
		if closed {
			mu.Unlock()
			return nil, net.ErrClosed
		}
		if client == nil {
			c, err := doh.build(static)
			if err != nil {
				mu.Unlock()
				return nil, err
			}
			client = c
		}
		c := client
		mu.Unlock()
		return dohExchange(ctx, c, dns, msg)
	}
	r, err := buildHostResolver(env.Resolve, dns, exchange, local)
	if err != nil {
		return nil, err
	}
	r.closer = func() {
		mu.Lock()
		c := client
		closed = true
		mu.Unlock()
		if c != nil {
			closeClient(c, func() {})
		}
	}
	return r, nil
}

// build: the HTTP client of DNS-over-HTTPS requests (HTTP/2 or HTTP/1.1 over TCP).
func (c dohClient) build(static *hostResolver) (tls_client.HttpClient, error) {
	nd := &net.Dialer{Timeout: time.Duration(c.timeoutMs) * time.Millisecond}
	if c.localAddr != nil {
		nd.LocalAddr = c.localAddr
	}
	dialer := c.syn.contextDialer(static, nd)
	options := []tls_client.HttpClientOption{
		tls_client.WithClientProfile(c.profile),
		tls_client.WithTimeoutMilliseconds(c.timeoutMs),
		tls_client.WithNotFollowRedirects(),
		tls_client.WithDisableHttp3(),
		tls_client.WithProxyDialerFactory(func(string, time.Duration, *net.TCPAddr, http.Header, tls_client.Logger) (proxy.ContextDialer, error) {
			return dialer, nil
		}),
	}
	if opts := withRoots(nil, c.roots); opts != nil {
		options = append(options, tls_client.WithTransportOptions(opts))
	}
	if c.insecure {
		options = append(options, tls_client.WithInsecureSkipVerify())
	}
	return tls_client.NewHttpClient(tls_client.NewNoopLogger(), options...)
}

// dohExchange: one DNS message to the DNS-over-HTTPS server at template (RFC 8484).
func dohExchange(ctx context.Context, client tls_client.HttpClient, template string, msg []byte) ([]byte, error) {
	target, post := dohRequestURL(template, msg)
	var req *http.Request
	var err error
	if post {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(msg))
		if err == nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	}
	if err != nil {
		return nil, err
	}
	// as Chrome's DnsHTTPAttempt: minimal headers, no cookies; else the client's own
	// (Go's User-Agent, Accept-Encoding: gzip) would tell the provider what sends
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Accept-Language", "*")
	req.Header.Set("User-Agent", "Chrome")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header[http.HeaderOrderKey] = []string{"content-length", "accept", "accept-language", "user-agent", "accept-encoding", "content-type"}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dns over https: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dns over https: %s answered HTTP %d", template, resp.StatusCode)
	}
	// as Chrome: an answer of another type (an error page, say) is not a DNS message
	if mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(mediaType), "application/dns-message") {
		return nil, fmt.Errorf("dns over https: %s answered %q, not application/dns-message", template, resp.Header.Get("Content-Type"))
	}
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 0x10000))
	if err != nil {
		return nil, fmt.Errorf("dns over https: %w", err)
	}
	return answer, nil
}

// withHostLookup: options with HTTP/3's names found by hr (TransportOptions.LookupIPAddr
// on a copy of opts; the last WithTransportOptions wins).
func withHostLookup(options []tls_client.HttpClientOption, opts *tls_client.TransportOptions, hr *hostResolver) []tls_client.HttpClientOption {
	if hr == nil {
		return options
	}
	var withLookup tls_client.TransportOptions
	if opts != nil {
		withLookup = *opts
	}
	withLookup.LookupIPAddr = hr.lookupIPAddr
	return append(options, tls_client.WithTransportOptions(&withLookup))
}
