package native

// Negotiate (RFC 4559): SPNEGO tokens of the operating system's Kerberos, as Chrome
// sends them to a proxy - through SSPI on Windows (negotiate_windows.go), through
// the GSSAPI library elsewhere (negotiate_gssapi.go). The proxy's service
// principal is HTTP/ and the proxy's canonical host name (Chrome looks up the CNAME,
// HttpAuthHandlerNegotiate::DoResolveCanonicalName, and leaves the port out).

import (
	"context"
	"net"
	"strings"
	"time"
)

// negotiateContext: one security context; step takes the proxy's token (nil for
// the first step) and gives the next one to send, empty when the context is
// complete and nothing remains to send.
type negotiateContext interface {
	step(in []byte) (out []byte, done bool, err error)
	close()
}

// negotiateLookupTimeout bounds the CNAME lookup of the proxy's host name.
const negotiateLookupTimeout = 5 * time.Second

// negotiateLookupCNAME: the resolver's CNAME lookup (tests replace it).
var negotiateLookupCNAME = net.DefaultResolver.LookupCNAME

// negotiateHost: the host name of the proxy's service principal - its canonical
// name when the lookup gives one, as Chrome's; an IP address and a failed lookup
// keep the name as it is. With resolve= or dns=, the session's resolver answers (a
// resolve= name stays as it is), so that the system resolver never sees the name.
func negotiateHost(ctx context.Context, host string, hr *hostResolver) string {
	if net.ParseIP(host) != nil {
		return host
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, negotiateLookupTimeout)
	defer cancel()
	if name, ok := hr.canonicalName(ctx, host); ok {
		return name
	}
	name, err := negotiateLookupCNAME(ctx, host)
	name = strings.TrimSuffix(name, ".")
	if err != nil || name == "" {
		return host
	}
	return name
}

// newNegotiate: the platform's context (tests replace it).
var newNegotiate = newNegotiateContext

// startNegotiate: a new context for the proxy at host, with the proxy URL's
// credentials (explicit) or those of the logged-on user.
func startNegotiate(ctx context.Context, host, user, pass string, explicit bool, hr *hostResolver) (negotiateContext, error) {
	return newNegotiate(negotiateHost(ctx, host, hr), user, pass, explicit)
}
