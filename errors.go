package tamamo

import (
	"context"
	"fmt"
	"net/http"
)

// Error is a failed request or an invalid session configuration. Kind says what
// failed, as the Python package's errorKind: "timeout", "connect_timeout",
// "read_timeout", "write_timeout", "connect", "dns", "proxy", "tls",
// "connection_closed", "cancelled", "body_too_large", "invalid_request",
// "configuration", "session_configuration", "stream_closed", "protocol",
// "too_many_redirects", "session_closed", and for a WebSocket "websocket_handshake",
// "websocket_closed" and "websocket_protocol".
//
// A request cancelled by its context unwraps to the context's error
// (context.Canceled or context.DeadlineExceeded).
type Error struct {
	Kind      string // the kind of failure
	Stage     string // where the request was when it failed ("connect", "tls", "request", ...), or ""
	Message   string // the engine's description
	Method    string // the request method, or "" for a configuration error
	URL       string // the request URL without user information, or ""
	RequestID string // the engine's id of the request, or ""
	// Final: the engine says that sending the request again cannot succeed.
	Final bool
	// Attempts is how many times the request was sent (WithRetry), 0 for a
	// configuration error.
	Attempts int
	// CloseCode and CloseReason are the close of a WebSocket (kind "websocket_closed"):
	// 1006 when the connection ended without a close frame.
	CloseCode   int
	CloseReason string
	// Response is the server's answer to a WebSocket handshake it refused (kind
	// "websocket_handshake"); its body is readable.
	Response *http.Response
	// sent: the request may have reached a server (a redirect was followed before the
	// failure); Retry reads it with Stage
	sent   bool
	ctxErr error
}

func (e *Error) Error() string {
	if e.Method == "" {
		return "tamamo: " + e.Message
	}
	return fmt.Sprintf("tamamo: %s %s: %s", e.Method, e.URL, e.Message)
}

// Unwrap returns the context error of a request cancelled by its context, else nil.
func (e *Error) Unwrap() error { return e.ctxErr }

// Timeout reports whether a time limit ended the request (net.Error).
func (e *Error) Timeout() bool {
	switch e.Kind {
	case "timeout", "connect_timeout", "read_timeout", "write_timeout":
		return true
	}
	return e.ctxErr == context.DeadlineExceeded
}

// Temporary reports whether sending the request again may succeed: timeouts and
// connection failures the engine did not mark final (net.Error).
func (e *Error) Temporary() bool {
	if e.Final {
		return false
	}
	switch e.Kind {
	case "timeout", "connect_timeout", "read_timeout", "write_timeout", "connect", "dns", "proxy",
		"connection_closed":
		return true
	}
	return false
}

func configError(format string, args ...any) *Error {
	return &Error{Kind: "session_configuration", Message: fmt.Sprintf(format, args...)}
}

func requestError(kind, method, url, format string, args ...any) *Error {
	return &Error{Kind: kind, Stage: "request", Method: method, URL: url, Message: fmt.Sprintf(format, args...)}
}
