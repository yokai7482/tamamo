package native

import (
	"strings"
	"time"

	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/tls-client/profiles"
)

// The PINGs that a browser sends on an HTTP/2 connection of its own (checked on the
// wire with Chrome 158 and Firefox 153).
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

// The DATA frames in which a browser sends a request body, whatever
// SETTINGS_MAX_FRAME_SIZE the server sends (http2.DataFramePolicy). Chrome 89
// and later read the body 16375 bytes at a time (net/spdy/spdy_http_stream.cc
// kRequestBodyBufferSize = kMaxSpdyFrameChunkSize, 16 KiB less a frame header)
// and send a frame for each read: 16375, 16375, ..., the rest (Chrome 158 on
// the wire). Chrome 88 and earlier read 16 KiB at a time and cut each read into
// frames of 2852 bytes (kMaxSpdyFrameChunkSize = 2 * kMss - 8, Chromium 69 to
// 88). Firefox's frames carry 16000 bytes at most (network.http.http2.chunk-size,
// Http2StreamBase::OnReadSegment); its cuts below that follow its request
// stream's 32 KiB segments, which hold the request's header text too (Firefox
// 153 on the wire: 1612, 16000, 14720, 1296, ...), and tamamo does not follow
// them. Safari's are not known, and OkHttp fills the server's maximum frame
// size, as Go does (zero).
var (
	chromeH2DataFrames    = http2.DataFramePolicy{Read: 16*1024 - 9, Max: 16*1024 - 9}
	oldChromeH2DataFrames = http2.DataFramePolicy{Read: 16 * 1024, Max: 2*1430 - 8}
	firefoxH2DataFrames   = http2.DataFramePolicy{Max: 16000}
)

// h2DataFramesFor: the DATA frames of the profile's browser.
func h2DataFramesFor(identifier string) http2.DataFramePolicy {
	switch {
	case shufflesExtensions(identifier) && chromiumMajor(identifier) <= 88:
		return oldChromeH2DataFrames
	case shufflesExtensions(identifier):
		return chromeH2DataFrames
	case strings.HasPrefix(identifier, "firefox_"), strings.HasPrefix(identifier, "tor_"):
		return firefoxH2DataFrames
	}
	return http2.DataFramePolicy{}
}

// What a browser does with the server's SETTINGS_MAX_CONCURRENT_STREAMS
// (http2.StreamPolicy). Chrome waits on the connection for a stream, in order
// (SpdySession::TryCreateStream queues the request in
// pending_create_stream_queues_), counts 100 streams until the server's SETTINGS
// (kInitialMaxConcurrentStreams) and 256 at most (kMaxConcurrentStreamLimit,
// HandleSetting). Firefox waits on its session too (Http2Session::TryToActivate,
// QueueStream: a session with room for more stream IDs takes every request,
// nsHttpConnection::CanDirectlyActivate), from 100 streams
// (network.http.http2.default-concurrent) to whatever the server says. OkHttp
// opens another connection once its calls reach the server's limit
// (RealConnection.isEligible, allocationLimit), as Go does, and Safari's
// conduct is not known.
var (
	chromeH2Streams  = http2.StreamPolicy{Queue: true, Before: 100, Max: 256}
	firefoxH2Streams = http2.StreamPolicy{Queue: true, Before: 100, ResendAnyGoAway: true}
)

// h2StreamsFor: what the profile's browser does with the limit of streams.
func h2StreamsFor(identifier string) http2.StreamPolicy {
	switch {
	case shufflesExtensions(identifier): // Chromium
		return chromeH2Streams
	case strings.HasPrefix(identifier, "firefox_"), strings.HasPrefix(identifier, "tor_"):
		return firefoxH2Streams
	}
	return http2.StreamPolicy{}
}

// withH2Browser: the profile with its browser's own HTTP/2 conduct, of the
// identifier's browser: its PINGs, its DATA frames and its limit of streams.
func withH2Browser(profile profiles.ClientProfile, identifier string) profiles.ClientProfile {
	return profile.WithHTTP2Pings(h2PingsFor(identifier)).WithHTTP2DataFrames(h2DataFramesFor(identifier)).
		WithHTTP2Streams(h2StreamsFor(identifier))
}
