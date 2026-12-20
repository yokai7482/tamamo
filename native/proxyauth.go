package native

// Proxy authentication: Basic, Digest (RFC 7616), NTLM (MS-NLMP, NTLMv2) and
// Negotiate (RFC 4559, the operating system's Kerberos, negotiate.go) for
// the CONNECT tunnel (proxyConnectDialer) and for http:// requests forwarded to an
// HTTP proxy (proxyAuthTransport, plain.go).
//
//   - basic: Proxy-Authorization: Basic with the first request, as before
//   - digest: the first request without credentials, then the answer to the 407's
//     challenge; later requests reuse the challenge (nc counts up) until the proxy
//     sends a new one
//   - ntlm: Negotiate / Challenge / Authenticate on one connection; http:// requests
//     go through a CONNECT tunnel, since NTLM authenticates a connection
//   - negotiate: SPNEGO tokens on one connection, as NTLM, with the logged-on
//     user's credentials (the ticket cache), or on Windows the proxy URL's
//   - auto: the first request without credentials, then the strongest scheme the
//     407 offers - Negotiate (where it takes the URL's credentials: Windows),
//     Digest, NTLM, Basic, in curl's order - and that scheme from then on; a
//     Negotiate that cannot start gives way to the next scheme, as in Chrome

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"golang.org/x/crypto/md4"
)

const (
	proxyAuthBasic     = "basic"
	proxyAuthDigest    = "digest"
	proxyAuthNTLM      = "ntlm"
	proxyAuthNegotiate = "negotiate"
	proxyAuthAuto      = "auto"
)

// validProxyAuth: the proxy_auth values the Python side passes.
func validProxyAuth(scheme string) bool {
	switch scheme {
	case proxyAuthBasic, proxyAuthDigest, proxyAuthNTLM, proxyAuthNegotiate, proxyAuthAuto:
		return true
	}
	return false
}

// proxyAuth: the credentials and the authentication state of one session's proxy,
// shared by its CONNECT dialer and its http:// transport.
type proxyAuth struct {
	scheme     string
	user, pass string
	explicit   bool          // the proxy URL carries the credentials (Negotiate can go without)
	host       string        // the proxy's host name (Negotiate's service principal)
	resolver   *hostResolver // resolve= / dns=: the canonical name of host (nil: the system's)

	mu     sync.Mutex
	picked string       // auto: the scheme the proxy accepted
	digest *digestState // the last Digest challenge
}

// newProxyAuth: nil when the proxy URL carries no credentials, unless Negotiate
// answers with the logged-on user's.
func newProxyAuth(scheme string, u *url.URL) *proxyAuth {
	if u == nil || (u.User == nil && scheme != proxyAuthNegotiate) {
		return nil
	}
	if scheme == "" {
		scheme = proxyAuthBasic
	}
	a := &proxyAuth{scheme: scheme, host: u.Hostname()}
	if u.User != nil {
		a.user, a.explicit = u.User.Username(), true
		a.pass, _ = u.User.Password()
	}
	return a
}

// effective: the scheme for a new connection or request; "" = not known yet (auto).
func (a *proxyAuth) effective() string {
	if a.scheme != proxyAuthAuto {
		return a.scheme
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.picked
}

// tunnelsPlain: http:// requests go through a CONNECT tunnel (NTLM, Negotiate).
func (a *proxyAuth) tunnelsPlain() bool {
	return a != nil && connectionScheme(a.effective())
}

// connectionScheme: the scheme authenticates a connection (NTLM, Negotiate).
func connectionScheme(scheme string) bool {
	return scheme == proxyAuthNTLM || scheme == proxyAuthNegotiate
}

func (a *proxyAuth) basic() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(a.user+":"+a.pass))
}

// authExchange: the authentication of one CONNECT or one forwarded request.
type authExchange struct {
	a           *proxyAuth
	ctx         context.Context
	method, uri string
	scheme      string // the scheme of the last header sent; "" = none sent
	ntlmSent    bool   // the NTLM Negotiate message went out on this connection
	neg         negotiateContext
	negDone     bool  // neg is complete
	negErr      error // Negotiate could not start
	negFailed   bool  // auto: Negotiate could not start; the next scheme answers
	answered    bool  // a challenge was answered
	staleRetry  bool
	ncRaces     int          // 407s that only lost an nc race (ncRace): not counted in maxProxyAuthRounds
	digest      *digestState // the Digest state of the last header: shared, or this exchange's until accepted
}

func (a *proxyAuth) exchange(ctx context.Context, method, uri string) *authExchange {
	return &authExchange{a: a, ctx: ctx, method: method, uri: uri}
}

// startNegotiate: a new Negotiate context and its first token.
func (x *authExchange) startNegotiate() (string, error) {
	neg, err := startNegotiate(x.ctx, x.a.host, x.a.user, x.a.pass, x.a.explicit, x.a.resolver)
	if err != nil {
		return "", err
	}
	out, done, err := neg.step(nil)
	if err != nil {
		neg.close()
		return "", err
	}
	x.neg, x.negDone, x.scheme = neg, done, proxyAuthNegotiate
	return "Negotiate " + base64.StdEncoding.EncodeToString(out), nil
}

// negFallback: under auto, another scheme the proxy offers can answer.
func (x *authExchange) negFallback(challenges []authChallenge) bool {
	for _, s := range autoSchemes() {
		if s != proxyAuthNegotiate && findChallenge(challenges, s) != nil {
			return true
		}
	}
	return false
}

// release: the exchange is over; its Negotiate context goes.
func (x *authExchange) release() {
	if x != nil && x.neg != nil {
		x.neg.close()
		x.neg = nil
	}
}

// first: the Proxy-Authorization of the first request ("" = none).
func (x *authExchange) first() string {
	switch x.a.effective() {
	case proxyAuthBasic:
		x.scheme = proxyAuthBasic
		return x.a.basic()
	case proxyAuthDigest:
		x.a.mu.Lock()
		defer x.a.mu.Unlock()
		if x.a.digest == nil {
			return ""
		}
		value, err := x.a.digest.authorize(x.a.user, x.a.pass, x.method, x.uri)
		if err != nil {
			return ""
		}
		x.scheme, x.digest = proxyAuthDigest, x.a.digest
		return value
	case proxyAuthNTLM:
		x.scheme, x.ntlmSent = proxyAuthNTLM, true
		return "NTLM " + base64.StdEncoding.EncodeToString(ntlmNegotiate())
	case proxyAuthNegotiate:
		value, err := x.startNegotiate()
		if err != nil {
			x.negErr, x.negFailed = err, x.a.scheme == proxyAuthAuto
			return ""
		}
		return value
	}
	return ""
}

// errProxyAuth: the 407 cannot be answered; the text says why.
type errProxyAuth struct{ reason string }

func (e *errProxyAuth) Error() string { return e.reason }

// autoSchemes: the schemes auto answers, strongest first, in curl's order (and
// Chrome's, which puts NTLM before Digest); Negotiate where it takes the proxy
// URL's credentials.
func autoSchemes() []string {
	if negotiateTakesCredentials {
		return []string{proxyAuthNegotiate, proxyAuthDigest, proxyAuthNTLM, proxyAuthBasic}
	}
	return []string{proxyAuthDigest, proxyAuthNTLM, proxyAuthBasic}
}

// pick: the scheme that answers a 407 - the one in use, or under auto the strongest
// the proxy offers, in curl's order, when the scheme in use is not offered (any more).
func (x *authExchange) pick(challenges []authChallenge) (string, error) {
	if x.a.scheme != proxyAuthAuto {
		return x.a.scheme, nil
	}
	usable := func(s string) bool {
		return s != "" && findChallenge(challenges, s) != nil && (s != proxyAuthNegotiate || !x.negFailed)
	}
	if usable(x.scheme) {
		return x.scheme, nil
	}
	if picked := x.a.effective(); usable(picked) {
		return picked, nil
	}
	auto := autoSchemes()
	for _, s := range auto {
		if usable(s) {
			return s, nil
		}
	}
	if x.negErr != nil && findChallenge(challenges, proxyAuthNegotiate) != nil {
		return "", &errProxyAuth{x.negErr.Error()}
	}
	names := make([]string, len(auto))
	for i, s := range auto {
		names[i] = schemeName(s)
	}
	names[len(names)-1] = "or " + names[len(names)-1]
	return "", &errProxyAuth{fmt.Sprintf("the proxy offers %s; proxy_auth='auto' answers %s", challengeSchemes(challenges), strings.Join(names, ", "))}
}

// next answers a 407: the Proxy-Authorization of the next request, and whether it
// must go on the same connection (the NTLM Authenticate message).
func (x *authExchange) next(header http.Header) (value string, sameConn bool, err error) {
	challenges := parseChallenges(header.Values("Proxy-Authenticate"))
	scheme, err := x.pick(challenges)
	if err != nil {
		return "", false, err
	}
	switch scheme {
	case proxyAuthBasic:
		if x.scheme == proxyAuthBasic || findChallenge(challenges, proxyAuthBasic) == nil {
			return "", false, x.rejected(challenges, scheme)
		}
		x.scheme, x.answered = proxyAuthBasic, true
		return x.a.basic(), false, nil
	case proxyAuthDigest:
		ch := findDigest(challenges)
		x.forgetDigest(ch)
		if ch == nil {
			if other := findChallenge(challenges, proxyAuthDigest); other != nil {
				return "", false, &errProxyAuth{fmt.Sprintf("the proxy's Digest algorithm %s is not supported", other.params["algorithm"])}
			}
			return "", false, x.rejected(challenges, scheme)
		}
		if x.answered && x.scheme == proxyAuthDigest {
			if x.ncRace(ch) {
				// many connections at once: each lost race goes out again with a newer nc
				if x.ncRaces++; x.ncRaces > maxNCRaces {
					return "", false, x.rejected(challenges, scheme)
				}
			} else if !strings.EqualFold(ch.params["stale"], "true") || x.staleRetry {
				// a fresh answer was refused: only a stale nonce is worth one more try
				return "", false, x.rejected(challenges, scheme)
			} else {
				x.staleRetry = true
			}
		}
		value, err := x.answerDigest(ch)
		if err != nil {
			return "", false, &errProxyAuth{err.Error()}
		}
		x.scheme, x.answered = proxyAuthDigest, true
		return value, false, nil
	case proxyAuthNTLM:
		ch := findChallenge(challenges, proxyAuthNTLM)
		if ch == nil {
			return "", false, x.rejected(challenges, scheme)
		}
		if !x.ntlmSent {
			if ch.token != "" {
				return "", false, &errProxyAuth{"the proxy sent an NTLM challenge without a Negotiate message"}
			}
			// the Negotiate message may open a new connection; the Authenticate
			// message must follow the challenge on its connection
			x.scheme, x.ntlmSent = proxyAuthNTLM, true
			return "NTLM " + base64.StdEncoding.EncodeToString(ntlmNegotiate()), false, nil
		}
		if x.answered || ch.token == "" {
			return "", false, x.rejected(challenges, scheme)
		}
		challenge, err := base64.StdEncoding.DecodeString(ch.token)
		if err != nil {
			return "", false, &errProxyAuth{"the proxy's NTLM challenge is not base64"}
		}
		user, domain := ntlmUser(x.a.user)
		msg, err := ntlmAuthenticate(challenge, user, domain, x.a.pass, time.Now(), nil)
		if err != nil {
			return "", false, &errProxyAuth{err.Error()}
		}
		x.answered = true
		return "NTLM " + base64.StdEncoding.EncodeToString(msg), true, nil
	case proxyAuthNegotiate:
		return x.answerNegotiate(header, challenges)
	}
	return "", false, x.rejected(challenges, scheme)
}

// answerNegotiate: the first token, which may open a new connection, or the next
// one of the context, which must follow the proxy's token on its connection.
func (x *authExchange) answerNegotiate(header http.Header, challenges []authChallenge) (string, bool, error) {
	ch := findChallenge(challenges, proxyAuthNegotiate)
	if ch == nil {
		return "", false, x.rejected(challenges, proxyAuthNegotiate)
	}
	if x.negErr != nil {
		return "", false, &errProxyAuth{x.negErr.Error()}
	}
	if x.neg == nil {
		if ch.token != "" {
			return "", false, &errProxyAuth{"the proxy sent a Negotiate token before the client's"}
		}
		value, err := x.startNegotiate()
		if err != nil {
			x.negErr = err
			if x.a.scheme == proxyAuthAuto {
				// as Chrome, which answers with the next scheme the proxy offers
				x.negFailed = true
				return x.next(header)
			}
			return "", false, &errProxyAuth{err.Error()}
		}
		return value, false, nil
	}
	if ch.token == "" || x.negDone {
		// a bare Negotiate refuses the context
		if x.a.scheme == proxyAuthAuto && x.negFallback(challenges) {
			// as Chrome, whose rejected Negotiate identity leaves the proxy's other
			// schemes: a proxy that offers Negotiate without a working Kerberos
			// setup still takes NTLM
			x.negErr, x.negFailed = &errProxyAuth{"the proxy rejected the credentials"}, true
			x.release()
			// the next scheme starts its own exchange
			x.answered = false
			return x.next(header)
		}
		return "", false, x.rejected(challenges, proxyAuthNegotiate)
	}
	in, err := base64.StdEncoding.DecodeString(ch.token)
	if err != nil {
		return "", false, &errProxyAuth{"the proxy's Negotiate token is not base64"}
	}
	out, done, err := x.neg.step(in)
	if err != nil {
		return "", false, &errProxyAuth{err.Error()}
	}
	x.negDone = done
	if len(out) == 0 {
		return "", false, x.rejected(challenges, proxyAuthNegotiate)
	}
	x.answered = true
	return "Negotiate " + base64.StdEncoding.EncodeToString(out), true, nil
}

// rejected: why the 407 ends the exchange - the proxy wants another scheme, or
// it refused the credentials.
func (x *authExchange) rejected(challenges []authChallenge, scheme string) error {
	if findChallenge(challenges, scheme) == nil {
		return &errProxyAuth{fmt.Sprintf("the proxy offers %s; proxy_auth='%s'", challengeSchemes(challenges), x.a.scheme)}
	}
	return &errProxyAuth{"the proxy rejected the credentials"}
}

// answerDigest: the Proxy-Authorization for a Digest challenge. A challenge with
// the nonce of the shared state counts on from its nc (a proxy such as Squid
// refuses an nc it has seen); a new nonce gets a state of this exchange, shared
// once the proxy accepts it.
func (x *authExchange) answerDigest(ch *authChallenge) (string, error) {
	x.a.mu.Lock()
	defer x.a.mu.Unlock()
	if shared := x.a.digest; shared != nil && shared.sameChallenge(ch) {
		x.digest = shared
		return shared.authorize(x.a.user, x.a.pass, x.method, x.uri)
	}
	state, err := newDigestState(ch)
	if err != nil {
		return "", err
	}
	x.digest = state
	return state.authorize(x.a.user, x.a.pass, x.method, x.uri)
}

// forgetDigest: the proxy refused the state the request carried with a new
// challenge (ch, nil = none); later requests do not offer it. The same nonce again
// means an nc that came after a higher one from another connection: the state
// stays and counts on.
func (x *authExchange) forgetDigest(ch *authChallenge) {
	x.a.mu.Lock()
	if x.digest != nil && x.a.digest == x.digest && (ch == nil || !x.digest.sameChallenge(ch)) {
		x.a.digest = nil
	}
	x.a.mu.Unlock()
}

// ncRace: the request carried the shared state, which the proxy accepted before,
// and the proxy repeats its nonce - an nc that arrived after a higher one from
// another connection. The next nc is worth a try.
func (x *authExchange) ncRace(ch *authChallenge) bool {
	x.a.mu.Lock()
	defer x.a.mu.Unlock()
	return x.digest != nil && x.a.digest == x.digest && x.digest.sameChallenge(ch)
}

// accepted: the proxy took the request. The Digest state answers the first
// request of later connections; auto keeps the scheme.
func (x *authExchange) accepted() {
	x.a.mu.Lock()
	defer x.a.mu.Unlock()
	if x.scheme == proxyAuthDigest && x.digest != nil {
		if shared := x.a.digest; shared == nil || shared.nonce != x.digest.nonce {
			x.a.digest = x.digest
		} else if shared != x.digest && x.digest.nc > shared.nc {
			shared.nc = x.digest.nc
		}
	}
	if x.a.scheme == proxyAuthAuto && x.scheme != "" {
		x.a.picked = x.scheme
	}
}

// ---------------------------------------------------------------------------
// Proxy-Authenticate parsing (RFC 9110 section 11.6.1)
// ---------------------------------------------------------------------------

type authChallenge struct {
	scheme string            // lower case
	token  string            // token68 (NTLM, Negotiate)
	params map[string]string // auth-params, names in lower case
}

func challengeSchemes(challenges []authChallenge) string {
	if len(challenges) == 0 {
		return "no authentication scheme"
	}
	names := make([]string, 0, len(challenges))
	seen := map[string]bool{}
	for _, c := range challenges {
		name := schemeName(c.scheme)
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

// schemeName: a scheme as it is written (NTLM, Negotiate).
func schemeName(scheme string) string {
	if scheme == proxyAuthNTLM {
		return "NTLM"
	}
	if scheme != "" {
		return strings.ToUpper(scheme[:1]) + scheme[1:]
	}
	return scheme
}

func findChallenge(challenges []authChallenge, scheme string) *authChallenge {
	for i := range challenges {
		if challenges[i].scheme == scheme {
			return &challenges[i]
		}
	}
	return nil
}

// findDigest: the Digest challenge with the strongest algorithm we support.
func findDigest(challenges []authChallenge) *authChallenge {
	var best *authChallenge
	bestRank := -1
	for i := range challenges {
		c := &challenges[i]
		if c.scheme != proxyAuthDigest {
			continue
		}
		rank := digestRank(c.params["algorithm"])
		if rank > bestRank {
			best, bestRank = c, rank
		}
	}
	if bestRank < 0 {
		return nil
	}
	return best
}

// parseChallenges reads Proxy-Authenticate values: several challenges per value,
// separated by commas, each "scheme [token68 | name=value *(, name=value)]".
func parseChallenges(values []string) []authChallenge {
	var out []authChallenge
	for _, v := range values {
		p := &authParser{s: v}
		for {
			p.skipSpaceAndCommas()
			if p.done() {
				break
			}
			scheme := p.token()
			if scheme == "" { // garbage: skip one character
				p.i++
				continue
			}
			c := authChallenge{scheme: strings.ToLower(scheme), params: map[string]string{}}
			p.skipSpace()
			// token68 or the first auth-param
			for !p.done() && p.peek() != ',' {
				save := p.i
				name := p.token()
				p.skipSpace()
				if name != "" && !p.done() && p.peek() == '=' && !p.token68End() {
					p.i++ // '='
					p.skipSpace()
					c.params[strings.ToLower(name)] = p.value()
					p.skipSpace()
					if !p.done() && p.peek() == ',' {
						// another param of this challenge, or the next challenge
						save2 := p.i
						p.i++
						p.skipSpaceAndCommas()
						if p.nextIsParam() {
							continue
						}
						p.i = save2
						break
					}
					continue
				}
				// token68: the rest up to a comma
				p.i = save
				start := p.i
				for !p.done() && p.peek() != ',' && p.peek() != ' ' {
					p.i++
				}
				c.token = p.s[start:p.i]
				p.skipSpace()
				break
			}
			out = append(out, c)
		}
	}
	return out
}

type authParser struct {
	s string
	i int
}

func (p *authParser) done() bool { return p.i >= len(p.s) }
func (p *authParser) peek() byte { return p.s[p.i] }
func (p *authParser) skipSpace() {
	for !p.done() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}
func (p *authParser) skipSpaceAndCommas() {
	for !p.done() && (p.s[p.i] == ' ' || p.s[p.i] == '\t' || p.s[p.i] == ',') {
		p.i++
	}
}

func isTokenChar(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func (p *authParser) token() string {
	start := p.i
	for !p.done() && isTokenChar(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

// token68End: the '=' at p.i ends a token68 (base64 padding) rather than
// starting a value: only '=' characters follow up to a comma or the end.
func (p *authParser) token68End() bool {
	j := p.i
	for j < len(p.s) && p.s[j] == '=' {
		j++
	}
	for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t') {
		j++
	}
	return j-p.i > 1 || j >= len(p.s) || p.s[j] == ','
}

// nextIsParam: name= follows (an auth-param of the same challenge), not a scheme.
func (p *authParser) nextIsParam() bool {
	j := p.i
	for j < len(p.s) && isTokenChar(p.s[j]) {
		j++
	}
	if j == p.i {
		return false
	}
	for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t') {
		j++
	}
	return j < len(p.s) && p.s[j] == '='
}

func (p *authParser) value() string {
	if p.done() {
		return ""
	}
	if p.peek() != '"' {
		return p.token()
	}
	p.i++
	var b strings.Builder
	for !p.done() {
		c := p.s[p.i]
		p.i++
		switch c {
		case '\\':
			if !p.done() {
				b.WriteByte(p.s[p.i])
				p.i++
			}
		case '"':
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Digest (RFC 7616)
// ---------------------------------------------------------------------------

type digestState struct {
	realm, nonce, opaque string
	algorithm            string // as the proxy wrote it
	newHash              func() hash.Hash
	sess                 bool
	qop                  string // "auth" or "" (RFC 2069)
	userhash             bool
	nc                   uint32
}

// digestRank: preference among the algorithms; -1 = not supported.
func digestRank(algorithm string) int {
	switch strings.ToUpper(algorithm) {
	case "", "MD5", "MD5-SESS":
		return 0
	case "SHA-256", "SHA-256-SESS":
		return 1
	case "SHA-512-256", "SHA-512-256-SESS":
		return 2
	}
	return -1
}

func newDigestState(c *authChallenge) (*digestState, error) {
	s := &digestState{realm: c.params["realm"], nonce: c.params["nonce"], opaque: c.params["opaque"],
		algorithm: c.params["algorithm"], userhash: strings.EqualFold(c.params["userhash"], "true")}
	if s.nonce == "" {
		return nil, errors.New("the proxy's Digest challenge has no nonce")
	}
	alg := strings.ToUpper(s.algorithm)
	s.sess = strings.HasSuffix(alg, "-SESS")
	switch strings.TrimSuffix(alg, "-SESS") {
	case "", "MD5":
		s.newHash = md5.New
	case "SHA-256":
		s.newHash = sha256.New
	case "SHA-512-256":
		s.newHash = sha512.New512_256
	default:
		return nil, fmt.Errorf("the proxy's Digest algorithm %s is not supported", s.algorithm)
	}
	if qop, ok := c.params["qop"]; ok {
		for _, q := range strings.Split(qop, ",") {
			if strings.EqualFold(strings.TrimSpace(q), "auth") {
				s.qop = "auth"
			}
		}
		if s.qop == "" {
			return nil, fmt.Errorf("the proxy's Digest qop %q is not supported (only auth)", qop)
		}
	}
	return s, nil
}

func (s *digestState) h(parts ...string) string {
	sum := s.newHash()
	sum.Write([]byte(strings.Join(parts, ":")))
	return hex.EncodeToString(sum.Sum(nil))
}

// sameChallenge: the challenge repeats this state's nonce, realm and algorithm.
func (s *digestState) sameChallenge(c *authChallenge) bool {
	return s.nonce == c.params["nonce"] && s.realm == c.params["realm"] && strings.EqualFold(s.algorithm, c.params["algorithm"])
}

// authorize: the Proxy-Authorization for one request; the caller holds the lock
// of a shared state, since nc counts up per use of the nonce.
func (s *digestState) authorize(user, pass, method, uri string) (string, error) {
	cnonce := make([]byte, 16)
	if _, err := rand.Read(cnonce); err != nil {
		return "", err
	}
	s.nc++
	return s.authorizeWith(user, pass, method, uri, hex.EncodeToString(cnonce), s.nc), nil
}

func (s *digestState) authorizeWith(user, pass, method, uri, cnonce string, nc uint32) string {
	ha1 := s.h(user, s.realm, pass)
	if s.sess {
		ha1 = s.h(ha1, s.nonce, cnonce)
	}
	ha2 := s.h(method, uri)
	ncText := fmt.Sprintf("%08x", nc)
	var response string
	if s.qop != "" {
		response = s.h(ha1, s.nonce, ncText, cnonce, s.qop, ha2)
	} else {
		response = s.h(ha1, s.nonce, ha2)
	}
	name := user
	if s.userhash {
		name = s.h(user, s.realm)
	}
	var b strings.Builder
	fmt.Fprintf(&b, `Digest username=%s, realm=%s, nonce=%s, uri=%s`, quote(name), quote(s.realm), quote(s.nonce), quote(uri))
	if s.algorithm != "" {
		fmt.Fprintf(&b, `, algorithm=%s`, s.algorithm)
	}
	fmt.Fprintf(&b, `, response="%s"`, response)
	if s.opaque != "" {
		fmt.Fprintf(&b, `, opaque=%s`, quote(s.opaque))
	}
	if s.qop != "" {
		fmt.Fprintf(&b, `, qop=%s, nc=%s, cnonce="%s"`, s.qop, ncText, cnonce)
	}
	if s.userhash {
		b.WriteString(`, userhash=true`)
	}
	return b.String()
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// ---------------------------------------------------------------------------
// NTLM (MS-NLMP): NTLMv2 without a MIC, as curl sends it
// ---------------------------------------------------------------------------

const (
	ntlmUnicode            = 0x00000001
	ntlmOEM                = 0x00000002
	ntlmRequestTarget      = 0x00000004
	ntlmNTLM               = 0x00000200
	ntlmAlwaysSign         = 0x00008000
	ntlmExtendedSecurity   = 0x00080000
	ntlmTargetInfo         = 0x00800000
	ntlm128                = 0x20000000
	ntlm56                 = 0x80000000
	ntlmNegotiateFlags     = ntlmUnicode | ntlmOEM | ntlmRequestTarget | ntlmNTLM | ntlmAlwaysSign | ntlmExtendedSecurity | ntlm128 | ntlm56
	ntlmAvEOL              = 0
	ntlmAvTimestamp        = 7
	ntlmFiletimeEpochDelta = 116444736000000000 // 100 ns from 1601-01-01 to 1970-01-01
)

var ntlmSignature = []byte("NTLMSSP\x00")

// ntlmUser splits DOMAIN\user; user@domain stays whole (a UPN, empty domain).
func ntlmUser(name string) (user, domain string) {
	if i := strings.IndexByte(name, '\\'); i >= 0 {
		return name[i+1:], name[:i]
	}
	return name, ""
}

// ntlmNegotiate: the NEGOTIATE_MESSAGE, without domain and workstation.
func ntlmNegotiate() []byte {
	msg := make([]byte, 32)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	binary.LittleEndian.PutUint32(msg[12:], ntlmNegotiateFlags)
	return msg
}

type ntlmChallengeMsg struct {
	flags      uint32
	challenge  []byte
	targetInfo []byte
}

func parseNTLMChallenge(msg []byte) (*ntlmChallengeMsg, error) {
	if len(msg) < 32 || !bytes.Equal(msg[:8], ntlmSignature) || binary.LittleEndian.Uint32(msg[8:]) != 2 {
		return nil, errors.New("the proxy's NTLM challenge is not a CHALLENGE_MESSAGE")
	}
	c := &ntlmChallengeMsg{flags: binary.LittleEndian.Uint32(msg[20:]), challenge: append([]byte(nil), msg[24:32]...)}
	if len(msg) >= 48 {
		length := int(binary.LittleEndian.Uint16(msg[40:]))
		offset := int(binary.LittleEndian.Uint32(msg[44:]))
		if length > 0 {
			if offset < 0 || offset+length > len(msg) {
				return nil, errors.New("the proxy's NTLM challenge has a truncated target info")
			}
			c.targetInfo = append([]byte(nil), msg[offset:offset+length]...)
		}
	}
	return c, nil
}

// avTimestamp: MsvAvTimestamp of the target info, if present.
func avTimestamp(info []byte) ([]byte, bool) {
	for len(info) >= 4 {
		id := binary.LittleEndian.Uint16(info)
		n := int(binary.LittleEndian.Uint16(info[2:]))
		if id == ntlmAvEOL || 4+n > len(info) {
			break
		}
		if id == ntlmAvTimestamp && n == 8 {
			return info[4:12], true
		}
		info = info[4+n:]
	}
	return nil, false
}

func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return out
}

func ntlmString(s string, unicode bool) []byte {
	if unicode {
		return utf16le(s)
	}
	return []byte(s)
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// ntowfv2: NTOWFv2(password, user, domain).
func ntowfv2(user, domain, pass string) []byte {
	h := md4.New()
	h.Write(utf16le(pass))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

// ntlmv2Responses: the NTLMv2 and LMv2 responses (MS-NLMP 3.3.2).
func ntlmv2Responses(user, domain, pass string, serverChallenge, clientChallenge, timestamp, targetInfo []byte) (nt, lm []byte) {
	key := ntowfv2(user, domain, pass)
	temp := make([]byte, 0, 28+len(targetInfo)+4)
	temp = append(temp, 1, 1, 0, 0, 0, 0, 0, 0)
	temp = append(temp, timestamp...)
	temp = append(temp, clientChallenge...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, targetInfo...)
	temp = append(temp, 0, 0, 0, 0)
	proof := hmacMD5(key, serverChallenge, temp)
	nt = append(proof, temp...)
	lm = append(hmacMD5(key, serverChallenge, clientChallenge), clientChallenge...)
	return nt, lm
}

// ntlmAuthenticate: the AUTHENTICATE_MESSAGE answering a CHALLENGE_MESSAGE.
// clientChallenge nil = random.
func ntlmAuthenticate(challengeMsg []byte, user, domain, pass string, now time.Time, clientChallenge []byte) ([]byte, error) {
	c, err := parseNTLMChallenge(challengeMsg)
	if err != nil {
		return nil, err
	}
	if clientChallenge == nil {
		clientChallenge = make([]byte, 8)
		if _, err := rand.Read(clientChallenge); err != nil {
			return nil, err
		}
	}
	timestamp, fromServer := avTimestamp(c.targetInfo)
	if !fromServer {
		timestamp = make([]byte, 8)
		binary.LittleEndian.PutUint64(timestamp, uint64(now.UnixNano()/100+ntlmFiletimeEpochDelta))
	}
	nt, lm := ntlmv2Responses(user, domain, pass, c.challenge, clientChallenge, timestamp, c.targetInfo)
	if fromServer {
		// with MsvAvTimestamp the client sends no LMv2 response (MS-NLMP 3.1.5.1.2)
		lm = make([]byte, 24)
	}
	unicode := c.flags&ntlmUnicode != 0
	flags := c.flags & ntlmNegotiateFlags
	if unicode {
		flags &^= ntlmOEM
	} else {
		flags |= ntlmOEM
	}
	fields := [][]byte{lm, nt, ntlmString(domain, unicode), ntlmString(user, unicode), nil, nil}
	const header = 64
	msg := make([]byte, header)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 3)
	offset := header
	for i, f := range fields {
		at := 12 + 8*i
		binary.LittleEndian.PutUint16(msg[at:], uint16(len(f)))
		binary.LittleEndian.PutUint16(msg[at+2:], uint16(len(f)))
		binary.LittleEndian.PutUint32(msg[at+4:], uint32(offset))
		offset += len(f)
	}
	binary.LittleEndian.PutUint32(msg[60:], flags)
	for _, f := range fields {
		msg = append(msg, f...)
	}
	return msg, nil
}
