package main

import (
	"encoding/json"
	"strings"

	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

// TLS session resumption, Session(tls_resumption=). With it a profile's ClientHello
// carries pre_shared_key (41) as its last extension when the session holds a ticket of
// the host (TLS 1.3), or the ticket in session_ticket (35, TLS 1.2), and the session
// keeps tickets the way the browser does (tls-client's SessionCache: per host, port and
// protocol). Without it every connection does a full handshake.
//
// tls-client resumes only with profiles whose spec has pre_shared_key (the upstream
// _PSK profiles); the Python side sends the profile's default (tamamo/profiles.py,
// resumes_by_default) or the user's choice, and withResumption adds or drops the
// extension. Payloads without tlsResumption (custom JA3 sessions without
// tls_resumption=) keep their spec as it is.

// tlsResumptionFrom reads tlsResumption from the raw payload, nil without it.
func tlsResumptionFrom(rawPayload []byte) *bool {
	var env struct {
		TLSResumption *bool `json:"tlsResumption"`
	}
	if json.Unmarshal(rawPayload, &env) != nil {
		return nil
	}
	return env.TLSResumption
}

// setPreSharedKey adds pre_shared_key as the last extension (on) or drops it (off).
// The last place is where BoringSSL, NSS and Apple put it, after padding and the
// trailing GREASE extension; uTLS fills it only when there is a TLS 1.3 session and
// leaves it out otherwise (OmitEmptyPsk).
func setPreSharedKey(spec *tls.ClientHelloSpec, on bool) {
	exts := spec.Extensions[:0:0]
	has := false
	for _, e := range spec.Extensions {
		if _, ok := e.(tls.PreSharedKeyExtension); ok {
			if !on {
				continue
			}
			has = true
		}
		exts = append(exts, e)
	}
	if on && !has {
		exts = append(exts, &tls.UtlsPreSharedKeyExtension{})
	}
	spec.Extensions = exts
}

// specHasPreSharedKey: tls-client keeps a session cache only for such specs.
func specHasPreSharedKey(id tls.ClientHelloID) bool {
	spec, err := id.ToSpec()
	if err != nil {
		if spec, err = tls.UTLSIdToSpec(id); err != nil {
			return false
		}
	}
	for _, e := range spec.Extensions {
		if _, ok := e.(*tls.UtlsPreSharedKeyExtension); ok {
			return true
		}
	}
	return false
}

// withResumption returns the profile with pre_shared_key in its ClientHello (on) or
// without it (off). Over QUIC the hello is the browser's resumable one (on), with
// pre_shared_key and early_data, and safe requests go out as 0-RTT data; or the one
// that never resumes (off).
func withResumption(p profiles.ClientProfile, on bool) profiles.ClientProfile {
	fp := p.GetHTTP3Fingerprint().WithResumption(on)
	orig := p.GetClientHelloId()
	if specHasPreSharedKey(orig) == on {
		if fp != nil {
			p = p.WithHTTP3Fingerprint(fp)
		}
		return p
	}
	id := orig
	id.SpecFactory = func() (tls.ClientHelloSpec, error) {
		base := orig
		spec, err := base.ToSpec()
		if err != nil {
			if spec, err = tls.UTLSIdToSpec(base); err != nil {
				return spec, err
			}
		}
		setPreSharedKey(&spec, on)
		return spec, nil
	}
	q := profiles.NewClientProfile(id, p.GetSettings(), p.GetSettingsOrder(), p.GetPseudoHeaderOrder(),
		p.GetConnectionFlow(), p.GetPriorities(), p.GetHeaderPriority(), p.GetStreamID(), p.GetAllowHTTP(),
		p.GetHttp3Settings(), p.GetHttp3SettingsOrder(), p.GetHttp3PriorityParam(), p.GetHttp3PseudoHeaderOrder(),
		p.GetHttp3SendGreaseFrames())
	if fp != nil {
		q = q.WithHTTP3Fingerprint(fp)
	}
	return q
}

// sessionCachePolicyFor: how the client keeps tickets (Chrome 160 and Firefox 162
// captures, tamamo-notes/resumption-captures.md). Chrome keeps sessions per host and
// port, uses a TLS 1.3 session once, the newest first, and reuses a TLS 1.2 ticket;
// Conscrypt keeps a list per host and port with single-use TLS 1.3 sessions as well.
// Firefox keeps two tickets per host and port (network.ssl_tokens_cache_records_per_entry)
// and uses each once, the oldest first, TLS 1.2 ones included.
func sessionCachePolicyFor(identifier string) tls_client.SessionCachePolicy {
	switch {
	case shufflesExtensions(identifier): // Chromium
		return tls_client.SessionCachePolicy{PerKey: 2, SingleUse: true}
	case strings.HasPrefix(identifier, "firefox_"), strings.HasPrefix(identifier, "tor_"):
		return tls_client.SessionCachePolicy{PerKey: 2, SingleUse: true, SingleUseTLS12: true, OldestFirst: true}
	case strings.HasPrefix(identifier, "okhttp4_"), strings.HasPrefix(identifier, "conscrypt_"),
		strings.Contains(identifier, "_android"):
		return tls_client.SessionCachePolicy{PerKey: 2, SingleUse: true}
	}
	return tls_client.DefaultSessionCachePolicy
}
