package tamamo

import (
	"context"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// Retry repeats failed requests (Python: tamamo.Retry). NewRetry returns the Python
// defaults; WithRetry sets it for a session and ContextWithRetry for one request.
//
// A request is repeated after an *Error that is Temporary (timeouts, connection
// failures, a closed connection, proxy and DNS errors). A failure while connecting
// (Stage "connect": the server did not process the request) is repeated for every
// method; any other failure, and a connect failure after a redirect (the request
// already reached the first server), only for Methods or a request with an
// Idempotency-Key header. Responses with one of Statuses are repeated too (same method
// rule); when the retries run out the last response is returned.
//
// Every attempt gets the full timeout. A request body is sent again only when the
// request has GetBody (http.NewRequest sets it for a bytes.Reader, bytes.Buffer or
// strings.Reader), whatever its size, as Python retries a bytes body; a request whose
// body has no GetBody is sent once, as Python does not retry an iterator body.
type Retry struct {
	// Total is how many times a request is repeated after the first attempt (0: never).
	Total int
	// Backoff: the pause before retry n is Backoff * 2^(n-1) with jitter (between half
	// of it and all of it), at most MaxBackoff. 0: no pause.
	Backoff time.Duration
	// MaxBackoff caps the pause and a Retry-After wait (a longer Retry-After ends the
	// retries and the response is returned). 0 is 30 seconds.
	MaxBackoff time.Duration
	// Methods are the methods that may be sent again once they may have reached the
	// server; nil is GET, HEAD, OPTIONS, TRACE, PUT and DELETE.
	Methods []string
	// AllMethods allows every method, POST and PATCH included: the server may then
	// process a request twice (Python: methods=None).
	AllMethods bool
	// Statuses are the response codes that are repeated, e.g. 429, 502, 503, 504.
	Statuses []int
	// IgnoreRetryAfter: the pause before a repeated status is the backoff even when the
	// response has a Retry-After header (Python: respect_retry_after=False).
	IgnoreRetryAfter bool
}

// NewRetry returns Retry with the defaults of the Python package's Retry(total=total):
// a backoff of 0.5 seconds, at most 30 seconds, the idempotent methods, Retry-After
// respected and no statuses. Prefer it to a Retry literal, whose zero values differ
// from Python's defaults (Backoff 0 is no pause; MaxBackoff 0 is 30 seconds, where
// Python's max_backoff=0 would be no pause).
func NewRetry(total int) Retry {
	return Retry{Total: total, Backoff: 500 * time.Millisecond, MaxBackoff: 30 * time.Second}
}

var idempotentMethods = []string{"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"}

// WithRetry repeats failed requests by r (Python: retries=). The default is no retries.
func WithRetry(r Retry) Option {
	return func(c *config) { c.retry = r; c.retrySet = true }
}

type retryKey struct{}

// ContextWithRetry returns a context whose requests are repeated by r instead of the
// session's Retry (Python: retries= of a request); Retry{} sends them once.
func ContextWithRetry(ctx context.Context, r Retry) context.Context {
	return context.WithValue(ctx, retryKey{}, r)
}

// checked is Retry.__post_init__: the policy with its methods in upper case, or an
// error of kind "session_configuration".
func (r Retry) checked() (Retry, *Error) {
	if r.Total < 0 {
		return r, configError("retries: total must be an int >= 0, got %d", r.Total)
	}
	if r.Backoff < 0 {
		return r, configError("retries: backoff must be a number >= 0, got %v", r.Backoff)
	}
	if r.MaxBackoff < 0 {
		return r, configError("retries: max_backoff must be a number >= 0, got %v", r.MaxBackoff)
	}
	if r.MaxBackoff == 0 {
		r.MaxBackoff = 30 * time.Second
	}
	if r.Methods == nil {
		r.Methods = idempotentMethods
	} else {
		upper := make([]string, len(r.Methods))
		for i, m := range r.Methods {
			upper[i] = strings.ToUpper(m)
		}
		r.Methods = upper
	}
	for _, code := range r.Statuses {
		if code < 100 || code > 599 {
			return r, configError("retries: status %d is not an HTTP status code", code)
		}
	}
	return r, nil
}

// allows is Retry._allows: whether a request that may have reached the server can be
// sent again (keyed: it carries an Idempotency-Key header).
func (r Retry) allows(method string, keyed bool) bool {
	return keyed || r.AllMethods || contains(r.Methods, strings.ToUpper(method))
}

func (r Retry) pause(attempt int) time.Duration {
	delay := math.Min(float64(r.MaxBackoff), float64(r.Backoff)*math.Pow(2, float64(min(attempt-1, 62))))
	if delay <= 0 {
		return 0
	}
	return time.Duration(delay/2 + rand.Float64()*delay/2)
}

// afterError is Retry._afterError: the pause before the next attempt after err, or
// false to give up.
func (r Retry) afterError(method string, err *Error, attempt int, keyed bool) (time.Duration, bool) {
	if attempt > r.Total || !err.Temporary() {
		return 0, false
	}
	if (err.sent || err.Stage != "connect") && !r.allows(method, keyed) {
		return 0, false
	}
	return r.pause(attempt), true
}

// afterResponse is Retry._afterResponse.
func (r Retry) afterResponse(method string, resp *http.Response, attempt int, keyed bool) (time.Duration, bool) {
	if attempt > r.Total || !containsInt(r.Statuses, resp.StatusCode) || !r.allows(method, keyed) {
		return 0, false
	}
	if !r.IgnoreRetryAfter {
		if wait, ok := retryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
			return wait, wait <= r.MaxBackoff
		}
	}
	return r.pause(attempt), true
}

// retryAfter is _retryAfter: the wait of a Retry-After header, delay-seconds or an
// HTTP date.
func retryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	digits := true
	for _, c := range value {
		if c < '0' || c > '9' {
			digits = false
			break
		}
	}
	if digits {
		var n float64
		for _, c := range value {
			n = n*10 + float64(c-'0')
		}
		if n > float64(math.MaxInt64)/float64(time.Second) {
			return time.Duration(math.MaxInt64), true
		}
		return time.Duration(n * float64(time.Second)), true
	}
	when, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	return max(0, when.Sub(now)), true
}

func markAttempts(resp *http.Response, err error, attempt int) {
	if e, ok := err.(*Error); ok {
		e.Attempts = attempt
	}
	if info := Info(resp); info != nil {
		info.Attempts = attempt
	}
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// keyed: the request carries an Idempotency-Key header, the session's unless the
// request removes it (an empty value slice), or its own.
func (s *Session) keyed(req *http.Request) bool {
	keyed := false
	if f, ok := s.headers.get("Idempotency-Key"); ok && !f.remove {
		keyed = true
	}
	for name, values := range req.Header {
		if strings.EqualFold(name, "Idempotency-Key") {
			keyed = len(values) > 0
		}
	}
	return keyed
}

// doRetrying is Session._syncRequest: the request sent by its Retry.
func (s *Session) doRetrying(req *http.Request) (*http.Response, error) {
	policy := s.retry
	if r, ok := req.Context().Value(retryKey{}).(Retry); ok {
		checked, err := r.checked()
		if err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, err
		}
		policy = checked
	}
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	if policy.Total == 0 || !replayable {
		resp, err := s.do(req)
		markAttempts(resp, err, 1)
		return resp, err
	}
	ctx := req.Context()
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = "GET"
	}
	keyed := s.keyed(req)
	for attempt := 1; ; attempt++ {
		r := req
		if attempt > 1 && req.Body != nil && req.Body != http.NoBody {
			body, err := req.GetBody()
			if err != nil {
				return nil, requestError("invalid_request", method, safeURL(req.URL),
					"reading the request body again: %v", err)
			}
			r = req.Clone(ctx)
			r.Body = body
		}
		resp, err := s.do(r)
		markAttempts(resp, err, attempt)
		var pause time.Duration
		var again bool
		if err != nil {
			e, ok := err.(*Error)
			if !ok {
				return nil, err
			}
			if pause, again = policy.afterError(method, e, attempt, keyed); !again || s.closed.Load() {
				return nil, e
			}
		} else {
			if pause, again = policy.afterResponse(method, resp, attempt, keyed); !again || s.closed.Load() {
				return resp, nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // a short body keeps the connection
			_ = resp.Body.Close()
		}
		if pause > 0 {
			t := time.NewTimer(pause)
			select {
			case <-t.C:
			case <-ctx.Done(): // the next attempt fails as cancelled
				t.Stop()
			case <-s.done: // the next attempt fails as session_closed
				t.Stop()
			}
		}
	}
}
