package native

import (
	"encoding/json"
	"errors"
	"io"
	nethttp "net/http"
	"net/url"
	"runtime"

	fhttp "github.com/yokai7482/tamamo/native/third_party/fhttp"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
)

// The entry points of the engine with Go types, one per C export of native/cshared
// (tamamo.dll / .so / .dylib, which only converts the C arguments and results). The
// payloads and results are the JSON objects that tamamo/__init__.py exchanges with the
// C exports. This package is the engine of the Go library and of the C library: it has
// no compatibility promise outside this repository.

// RawBodyKey holds the response body in a result of CallRaw: the C export writes it
// after the JSON instead of base64 in it.
const RawBodyKey = rawBodyKey

// SafeCall runs the work of an entry point: a panic on the calling goroutine becomes
// an internal-error result instead of taking down the host process.
func SafeCall(work func() map[string]any) map[string]any { return safeCall(work) }

// SafeDo: SafeCall for entry points without a result; the panic is reported on the
// internal error log (stderr).
func SafeDo(name string, work func()) { safeDo(name, work) }

// Call runs the request of a JSON payload; the response body is base64 under "body"
// (or a "streamId" for a payload with "stream": true).
func Call(input []byte) map[string]any {
	return safeCall(func() map[string]any { return runCall(input) })
}

// CallRaw: Call with body as the raw request body (nil: "requestBody" of the payload)
// and the response body as []byte under RawBodyKey. The transport may read body after
// the call returns (a stream, a resend): the caller must not change it.
func CallRaw(input, body []byte) map[string]any {
	return safeCall(func() map[string]any { return runCallWith(input, body, true) })
}

// StreamRead reads the next bytes of a response stream into buf: {"status": 1, "n",
// "eof"} or a failure.
func StreamRead(id string, buf []byte) map[string]any {
	return safeCall(func() map[string]any { return readStream(id, buf) })
}

// StreamClose closes a response stream and ends its request.
func StreamClose(id string) { safeDo("stream close", func() { closeStream(id) }) }

// CAAdd reads the CAs of verify='ca.pem' or proxy_verify='ca.pem' when the session is
// created: {"id"} names them in the payloads ("caId", "proxyCaId"), {"error"} says why
// the file cannot be used.
func CAAdd(pem []byte) map[string]any {
	return safeCall(func() map[string]any {
		id, err := addCAs(pem)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{"id": id}
	})
}

// CertAdd reads the client certificate of cert= or proxy_cert= when the session is
// created: the certificate chain and its private key (key is the same file again for a
// single PEM file). {"id"} names them in the payloads ("certId", "proxyCertId"),
// {"error", "file"} says why the certificate file ("cert") or the key file ("key")
// cannot be used.
func CertAdd(certPEM, keyPEM []byte) map[string]any {
	return safeCall(func() map[string]any {
		id, err := addClientCert(certPEM, keyPEM)
		var fileErr *certFileError
		if errors.As(err, &fileErr) {
			return map[string]any{"error": fileErr.msg, "file": fileErr.file}
		} else if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{"id": id}
	})
}

// Host: noProxyHost for tamamo/_proxies.py no_proxy_host, so that the first hop
// (matched in Python) and the redirect hops (matched here) compare one form of a name.
// The input is a JSON string, read as the request payloads are; {"host"} is the result.
func Host(input []byte) map[string]any {
	return safeCall(func() map[string]any {
		var host string
		if err := json.Unmarshal(input, &host); err != nil {
			return map[string]any{"error": err.Error()}
		}
		return map[string]any{"host": noProxyHost(host)}
	})
}

// DebugStats: live native bookkeeping for leak tests.
func DebugStats() map[string]any {
	inflight.Lock()
	active, tombstones := 0, 0
	for _, e := range inflight.m {
		if e.ctl != nil {
			active++
		} else {
			tombstones++
		}
	}
	inflight.Unlock()
	streams.Lock()
	open := len(streams.m)
	streams.Unlock()
	patchedSessions.Lock()
	sessions := make([]string, 0, len(patchedSessions.m))
	for id := range patchedSessions.m {
		sessions = append(sessions, id)
	}
	patchedSessions.Unlock()
	uploads.Lock()
	pendingUploads := len(uploads.m)
	uploads.Unlock()
	return map[string]any{"inflight": active, "tombstones": tombstones, "streams": open,
		"goroutines": runtime.NumGoroutine(), "sessions": sessions, "uploads": pendingUploads}
}

// Cancel cancels the request with this requestId (also one that has not started
// yet); false when there is nothing to cancel.
func Cancel(id string) bool {
	cancelled := false
	safeDo("cancel", func() { cancelled = cancelRequest(id) })
	return cancelled
}

// CloseSession forgets a session ("sessionId" of the payloads) and its connections.
func CloseSession(id string) {
	safeDo("session close", func() {
		removePatchedSession(id)
		src.RemoveSession(id)
	})
}

// UploadOpen starts a streamed request body ("uploadId" of the payload), written with
// UploadWrite and ended with UploadClose.
func UploadOpen(id string) {
	pr, pw := io.Pipe()
	uploads.Lock()
	uploads.m[id] = &upload{pr: pr, pw: pw}
	uploads.Unlock()
}

// UploadWrite blocks until the request has read all of data (the pipe hands data
// over without a copy, so the caller's buffer is used only during the call): 0, or -1
// when the request no longer reads the body.
func UploadWrite(id string, data []byte) int {
	u := lookupUpload(id)
	if u == nil {
		return -1
	}
	if len(data) == 0 {
		return 0
	}
	if _, err := u.pw.Write(data); err != nil {
		return -1
	}
	return 0
}

// UploadClose ends the body: at its end (errMsg nil) or with the source's error,
// which fails the request.
func UploadClose(id string, errMsg *string) {
	u := lookupUpload(id)
	if u == nil {
		return
	}
	if errMsg != nil {
		_ = u.pw.CloseWithError(&uploadSourceError{msg: *errMsg})
	} else {
		_ = u.pw.Close()
	}
}

// UploadRelease forgets the upload after its call and ends a write that still waits.
func UploadRelease(id string) { releaseUpload(id) }

// WsConnect opens a WebSocket connection for a JSON payload: {"wsId", ...} or a
// failure.
func WsConnect(input []byte) map[string]any {
	return safeCall(func() map[string]any { return runWsConnect(input) })
}

// WsRead reads what the connection has, up to len(buf) bytes, into buf, waiting at
// most timeoutMs (< 0: no limit): {"n"}, {"timeout": true}, {"eof": true} (the server
// ended the connection), {"closed": true} (closed here), or {"error"}.
func WsRead(id string, buf []byte, timeoutMs int) map[string]any {
	return safeCall(func() map[string]any { return wsRead(id, buf, timeoutMs) })
}

// WsWrite writes data (frames), waiting at most timeoutMs (< 0: no limit): {"n"}, or
// as WsRead.
func WsWrite(id string, data []byte, timeoutMs int) map[string]any {
	return safeCall(func() map[string]any {
		w := lookupWs(id)
		if w == nil || w.closed.Load() {
			return map[string]any{"closed": true}
		}
		w.wmu.Lock()
		defer w.wmu.Unlock()
		_ = w.conn.SetWriteDeadline(deadline(timeoutMs))
		written, err := w.conn.Write(data)
		if err == nil {
			return map[string]any{"n": written}
		}
		out := wsError(w, err)
		out["n"] = written
		return out
	})
}

// WsClose closes the connection (a read or write blocked on it returns {"closed":
// true}) and ends the request's use of its session.
func WsClose(id string) { safeDo("ws close", func() { closeWs(id) }) }

// ResponseCookies stores cookies as a response to u stores them (the RFC 6265 storage
// model of the engine's jar: Domain matching, the public suffix list, the default
// path, deletions) in an empty jar, and returns what changed in the form of a call's
// "jarDelta", in the order of cookies. okhttp: the jar of header_style="okhttp".
func ResponseCookies(u *url.URL, cookies []*nethttp.Cookie, okhttp bool) []map[string]any {
	var out []map[string]any
	safeDo("response cookies", func() {
		for _, c := range cookies {
			if c == nil {
				continue
			}
			j := newRequestJar()
			j.httpUrl = okhttp
			j.SetCookies(u, []*fhttp.Cookie{{Name: c.Name, Value: c.Value, Path: c.Path, Domain: c.Domain,
				Expires: c.Expires, MaxAge: c.MaxAge, Secure: c.Secure, HttpOnly: c.HttpOnly,
				SameSite: fhttp.SameSite(c.SameSite)}})
			out = append(out, j.delta()...)
		}
	})
	return out
}
