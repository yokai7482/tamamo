//go:build !windows && !cgo

package native

import "errors"

// Negotiate without cgo (the package built with CGO_ENABLED=0): there is no GSSAPI,
// so proxy_auth='negotiate' fails with an error; Basic, Digest, and NTLM still work.

// negotiateTakesCredentials: as with GSSAPI, the proxy URL's credentials are not used.
const negotiateTakesCredentials = false

func newNegotiateContext(host, user, pass string, explicit bool) (negotiateContext, error) {
	if explicit {
		return nil, errors.New("proxy_auth='negotiate' takes the credentials of the Kerberos ticket cache (kinit) on this platform, as Chrome does: leave them out of the proxy URL")
	}
	return nil, errors.New("proxy_auth='negotiate' needs GSSAPI, which needs cgo: this build has CGO_ENABLED=0")
}
