package main

import (
	"strings"
	"time"

	"github.com/bogdanfinn/fhttp/http2"
)

// The PINGs that a browser sends on an HTTP/2 connection of its own
// (tamamo-notes/HANDOFF.md, "HTTP/2 PING"; checked on the wire with Chrome 158
// and Firefox 153).
//
// Chrome (net/spdy/spdy_session.cc): a request's HEADERS frame, or a DATA frame
// with data, written after more than 10 s without a read
// (kSpdyDefaultConnectionAtRiskOfLossSeconds) is followed by a PING whose
// payload counts from 1; when nothing is read within 10 s of it (kHungInterval),
// the session ends with ERR_HTTP2_PING_FAILED.
//
// Firefox (netwerk/protocol/http/Http2Session.cpp ReadTimeoutTick): after 58 s
// without a read (network.http.http2.ping-threshold), on a connection with
// requests or without, a PING of zeros; when nothing is read within 8 s of it
// (network.http.http2.ping-timeout), the session closes with NS_ERROR_NET_TIMEOUT.
//
// A request that the failed PING ended before its response goes out again on a new
// connection, whatever its method: in Chrome twice at most
// (HttpNetworkTransaction::HandleIOError, ERR_HTTP2_PING_FAILED, kMaxRetryAttempts),
// in Firefox up to 9 times (Http2Session::ShutdownStream gives a stream with no
// data NS_ERROR_NET_UNCLEAN_SHUTDOWN, which nsHttpTransaction::Close restarts on
// an HTTP/2 connection, a reused one; network.http.request.max-attempts 10).
var (
	chromeH2Pings  = http2.PingPolicy{PrefaceAfter: 10 * time.Second, PrefaceTimeout: 10 * time.Second, Resends: 2}
	firefoxH2Pings = http2.PingPolicy{IdleAfter: 58 * time.Second, IdleTimeout: 8 * time.Second, Resends: 9}
)

// h2PingsFor: the PINGs of the profile's browser. Safari's (CFNetwork) are not
// known, and OkHttp sends none unless the app sets a ping interval.
func h2PingsFor(identifier string) http2.PingPolicy {
	switch {
	case shufflesExtensions(identifier): // Chromium
		return chromeH2Pings
	case strings.HasPrefix(identifier, "firefox_"), strings.HasPrefix(identifier, "tor_"):
		return firefoxH2Pings
	}
	return http2.PingPolicy{}
}
