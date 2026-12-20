// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// HTTP client. See RFC 7230 through 7235.
//
// This is the high-level Client interface.
// The low-level implementation is in transport.go.

package http

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// A Client is an HTTP client. Its zero value (DefaultClient) is a
// usable client that uses DefaultTransport.
//
// The Client's Transport typically has internal state (cached TCP
// connections), so Clients should be reused instead of created as
// needed. Clients are safe for concurrent use by multiple goroutines.
//
// A Client is higher-level than a RoundTripper (such as Transport)
// and additionally handles HTTP details such as cookies and
// redirects.
//
// When following redirects, the Client will forward all headers set on the
// initial Request except:
//
// • when forwarding sensitive headers like "Authorization",
// "WWW-Authenticate", and "Cookie" to untrusted targets.
// These headers will be ignored when following a redirect to a domain
// that is not a subdomain match or exact match of the initial domain.
// For example, a redirect from "foo.com" to either "foo.com" or "sub.foo.com"
// will forward the sensitive headers, but a redirect to "bar.com" will not.
//
// • when forwarding the "Cookie" header with a non-nil cookie Jar.
// Since each redirect may mutate the state of the cookie jar,
// a redirect may possibly alter a cookie set in the initial request.
// When forwarding the "Cookie" header, any mutated cookies will be omitted,
// with the expectation that the Jar will insert those mutated cookies
// with the updated Values (assuming the origin matches).
// If Jar is nil, the initial cookies are forwarded without change.
type Client struct {
	// Transport specifies the mechanism by which individual
	// HTTP requests are made.
	// If nil, DefaultTransport is used.
	Transport RoundTripper

	// tamamo: FollowMultipleChoices follows a 300 with a Location as a 302, as
	// okhttp and HttpURLConnection do; browsers and Go return it.
	FollowMultipleChoices bool

	// CheckRedirect specifies the policy for handling redirects.
	// If CheckRedirect is not nil, the client calls it before
	// following an HTTP redirect. The arguments req and via are
	// the upcoming request and the requests made already, oldest
	// first. If CheckRedirect returns an error, the Client's Get
	// method returns both the previous Response (with its Body
	// closed) and CheckRedirect's error (wrapped in a url.Error)
	// instead of issuing the Request req.
	// As a special case, if CheckRedirect returns ErrUseLastResponse,
	// then the most recent response is returned with its body
	// unclosed, along with a nil error.
	//
	// If CheckRedirect is nil, the Client uses its default policy,
	// which is to stop after 10 consecutive requests.
	CheckRedirect func(req *Request, via []*Request) error

	// Jar specifies the cookie jar.
	//
	// The Jar is used to insert relevant cookies into every
	// outbound Request and is updated with the cookie Values
	// of every inbound Response. The Jar is consulted for every
	// redirect that the Client follows.
	//
	// If Jar is nil, cookies are only sent if they are explicitly
	// set on the Request.
	Jar CookieJar

	// Timeout specifies a time limit for requests made by this
	// Client. The timeout includes connection time, any
	// redirects, and reading the response body. The timer remains
	// running after Get, Head, Post, or Do return and will
	// interrupt reading of the Response.Body.
	//
	// A Timeout of zero means no timeout.
	//
	// The Client cancels requests to the underlying Transport
	// as if the Request's Context ended.
	//
	// For compatibility, the Client will also use the deprecated
	// CancelRequest method on Transport if found. New
	// RoundTripper implementations should use the Request's Context
	// for cancellation instead of implementing CancelRequest.
	Timeout time.Duration
}

// DefaultClient is the default Client and is used by Get, Head, and Post.
var DefaultClient = &Client{}

// RoundTripper is an interface representing the ability to execute a
// single HTTP transaction, obtaining the Response for a given Request.
//
// A RoundTripper must be safe for concurrent use by multiple
// goroutines.
type RoundTripper interface {
	// RoundTrip executes a single HTTP transaction, returning
	// a Response for the provided Request.
	//
	// RoundTrip should not attempt to interpret the response. In
	// particular, RoundTrip must return err == nil if it obtained
	// a response, regardless of the response's HTTP status code.
	// A non-nil err should be reserved for failure to obtain a
	// response. Similarly, RoundTrip should not attempt to
	// handle higher-level protocol details such as redirects,
	// authentication, or cookies.
	//
	// RoundTrip should not modify the request, except for
	// consuming and closing the Request's Body. RoundTrip may
	// read fields of the request in a separate goroutine. Callers
	// should not mutate or reuse the request until the Response's
	// Body has been closed.
	//
	// RoundTrip must always close the body, including on errors,
	// but depending on the implementation may do so in a separate
	// goroutine even after RoundTrip returns. This means that
	// callers wanting to reuse the body for subsequent requests
	// must arrange to wait for the Close call before doing so.
	//
	// The Request's URL and Header fields must be initialized.
	RoundTrip(*Request) (*Response, error)
}

// refererForURL returns a referer without any authentication info or
// an empty string if lastReq scheme is https and newReq scheme is http.
func refererForURL(lastReq, newReq *url.URL) string {
	// https://tools.ietf.org/html/rfc7231#section-5.5.2
	//   "Clients SHOULD NOT include a Referer header field in a
	//    (non-secure) HTTP request if the referring page was
	//    transferred with a secure protocol."
	if lastReq.Scheme == "https" && newReq.Scheme == "http" {
		return ""
	}
	referer := lastReq.String()
	if lastReq.User != nil {
		// This is not very efficient, but is the best we can
		// do without:
		// - introducing a new method on URL
		// - creating a race condition
		// - copying the URL struct manually, which would cause
		//   maintenance problems down the line
		auth := lastReq.User.String() + "@"
		referer = strings.Replace(referer, auth, "", 1)
	}
	return referer
}

// didTimeout is non-nil only if err != nil.
func (c *Client) send(req *Request, deadline time.Time) (resp *Response, didTimeout func() bool, err error) {
	if c.Jar != nil {
		for _, cookie := range c.Jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
	}
	resp, didTimeout, err = send(req, c.transport(), deadline)
	if err != nil {
		return nil, didTimeout, err
	}
	if c.Jar != nil {
		if rc := resp.Cookies(); len(rc) > 0 {
			c.Jar.SetCookies(req.URL, rc)
		}
	}
	return resp, nil, nil
}

func (c *Client) deadline() time.Time {
	if c.Timeout > 0 {
		return time.Now().Add(c.Timeout)
	}
	return time.Time{}
}

func (c *Client) transport() RoundTripper {
	if c.Transport != nil {
		return c.Transport
	}
	return DefaultTransport
}

// send issues an HTTP request.
// Caller should close resp.Body when done reading from it.
func send(ireq *Request, rt RoundTripper, deadline time.Time) (resp *Response, didTimeout func() bool, err error) {
	req := ireq // req is either the original request, or a modified fork

	if rt == nil {
		req.closeBody()
		return nil, alwaysFalse, errors.New("http: no Client.Transport or DefaultTransport")
	}

	if req.URL == nil {
		req.closeBody()
		return nil, alwaysFalse, errors.New("http: nil Request.URL")
	}

	if req.RequestURI != "" {
		req.closeBody()
		return nil, alwaysFalse, errors.New("http: Request.RequestURI can't be set in client requests")
	}

	// forkReq forks req into a shallow clone of ireq the first
	// time it's called.
	forkReq := func() {
		if ireq == req {
			req = new(Request)
			*req = *ireq // shallow clone
		}
	}

	// Most the callers of send (Get, Post, et al) don't need
	// Headers, leaving it uninitialized. We guarantee to the
	// Transport that this has been initialized, though.
	if req.Header == nil {
		forkReq()
		req.Header = make(Header)
	}

	// tamamo: the user info of a URL is sent by Client.do, for the first URL only

	if !deadline.IsZero() {
		forkReq()
	}
	stopTimer, didTimeout := setRequestCancel(req, rt, deadline)

	resp, err = rt.RoundTrip(req)
	if err != nil {
		stopTimer()
		if resp != nil {
			log.Printf("RoundTripper returned a response & error; ignoring response")
		}
		if tlsErr, ok := err.(tls.RecordHeaderError); ok {
			// If we get a bad TLS record header, check to see if the
			// response looks like HTTP and give a more helpful error.
			// See golang.org/issue/11111.
			if string(tlsErr.RecordHeader[:]) == "HTTP/" {
				err = errors.New("http: server gave HTTP response to HTTPS client")
			}
		}
		return nil, didTimeout, err
	}
	if resp == nil {
		return nil, didTimeout, fmt.Errorf("http: RoundTripper implementation (%T) returned a nil *Response with a nil error", rt)
	}
	if resp.Body == nil {
		// The documentation on the Body field says “The http Client and Transport
		// guarantee that Body is always non-nil, even on responses without a body
		// or responses with a zero-length body.” Unfortunately, we didn't document
		// that same constraint for arbitrary RoundTripper implementations, and
		// RoundTripper implementations in the wild (mostly in tests) assume that
		// they can use a nil Body to mean an empty one (similar to Request.Body).
		// (See https://golang.org/issue/38095.)
		//
		// If the ContentLength allows the Body to be empty, fill in an empty one
		// here to ensure that it is non-nil.
		if resp.ContentLength > 0 && req.Method != "HEAD" {
			return nil, didTimeout, fmt.Errorf("http: RoundTripper implementation (%T) returned a *Response with content length %d but a nil Body", rt, resp.ContentLength)
		}
		resp.Body = io.NopCloser(strings.NewReader(""))
	}
	if !deadline.IsZero() {
		resp.Body = &cancelTimerBody{
			stop:          stopTimer,
			rc:            resp.Body,
			reqDidTimeout: didTimeout,
		}
	}
	return resp, nil, nil
}

// timeBeforeContextDeadline reports whether the non-zero Time t is
// before ctx's deadline, if any. If ctx does not have a deadline, it
// always reports true (the deadline is considered infinite).
func timeBeforeContextDeadline(t time.Time, ctx context.Context) bool {
	d, ok := ctx.Deadline()
	if !ok {
		return true
	}
	return t.Before(d)
}

// knownRoundTripperImpl reports whether rt is a RoundTripper that's
// maintained by the Go team and known to implement the latest
// optional semantics (notably contexts). The Request is used
// to check whether this particular request is using an alternate protocol,
// in which case we need to check the RoundTripper for that protocol.
func knownRoundTripperImpl(rt RoundTripper, req *Request) bool {
	switch t := rt.(type) {
	case *Transport:
		if altRT := t.alternateRoundTripper(req); altRT != nil {
			return knownRoundTripperImpl(altRT, req)
		}
		return true
	case *http2Transport, http2noDialH2RoundTripper:
		return true
	}
	// There's a very minor chance of a false positive with this.
	// Instead of detecting our golang.org/x/net/http2.Transport,
	// it might detect a Transport type in a different http2
	// package. But I know of none, and the only problem would be
	// some temporarily leaked goroutines if the transport didn't
	// support contexts. So this is a good enough heuristic:
	if reflect.TypeOf(rt).String() == "*http2.Transport" {
		return true
	}
	return false
}

// setRequestCancel sets req.Cancel and adds a deadline context to req
// if deadline is non-zero. The RoundTripper's type is used to
// determine whether the legacy CancelRequest behavior should be used.
//
// As background, there are three ways to cancel a request:
// First was Transport.CancelRequest. (deprecated)
// Second was Request.Cancel.
// Third was Request.Context.
// This function populates the second and third, and uses the first if it really needs to.
func setRequestCancel(req *Request, rt RoundTripper, deadline time.Time) (stopTimer func(), didTimeout func() bool) {
	if deadline.IsZero() {
		return nop, alwaysFalse
	}
	knownTransport := knownRoundTripperImpl(rt, req)
	oldCtx := req.Context()

	if req.Cancel == nil && knownTransport {
		// If they already had a Request.Context that's
		// expiring sooner, do nothing:
		if !timeBeforeContextDeadline(deadline, oldCtx) {
			return nop, alwaysFalse
		}

		var cancelCtx func()
		req.ctx, cancelCtx = context.WithDeadline(oldCtx, deadline)
		return cancelCtx, func() bool { return time.Now().After(deadline) }
	}
	initialReqCancel := req.Cancel // the user's original Request.Cancel, if any

	var cancelCtx func()
	if oldCtx := req.Context(); timeBeforeContextDeadline(deadline, oldCtx) {
		req.ctx, cancelCtx = context.WithDeadline(oldCtx, deadline)
	}

	cancel := make(chan struct{})
	req.Cancel = cancel

	doCancel := func() {
		// The second way in the func comment above:
		close(cancel)
		// The first way, used only for RoundTripper
		// implementations written before Go 1.5 or Go 1.6.
		type canceler interface{ CancelRequest(*Request) }
		if v, ok := rt.(canceler); ok {
			v.CancelRequest(req)
		}
	}

	stopTimerCh := make(chan struct{})
	var once sync.Once
	stopTimer = func() {
		once.Do(func() {
			close(stopTimerCh)
			if cancelCtx != nil {
				cancelCtx()
			}
		})
	}

	timer := time.NewTimer(time.Until(deadline))
	var timedOut atomicBool

	go func() {
		select {
		case <-initialReqCancel:
			doCancel()
			timer.Stop()
		case <-timer.C:
			timedOut.setTrue()
			doCancel()
		case <-stopTimerCh:
			timer.Stop()
		}
	}()

	return stopTimer, timedOut.isSet
}

// See 2 (end of page 4) https://www.ietf.org/rfc/rfc2617.txt
// "To receive authorization, the client sends the userid and password,
// separated by a single colon (":") character, within a base64
// encoded string in the credentials."
// It is not meant to be urlencoded.
func basicAuth(username, password string) string {
	auth := username + ":" + password
	return base64.StdEncoding.EncodeToString([]byte(auth))
}

// Get issues a GET to the specified URL. If the response is one of
// the following redirect codes, Get follows the redirect, up to a
// maximum of 10 redirects:
//
//	301 (Moved Permanently)
//	302 (Found)
//	303 (See Other)
//	307 (Temporary Redirect)
//	308 (Permanent Redirect)
//
// An error is returned if there were too many redirects or if there
// was an HTTP protocol error. A non-2xx response doesn't cause an
// error. Any returned error will be of type *url.Error. The url.Error
// value's Timeout method will report true if request timed out or was
// canceled.
//
// When err is nil, resp always contains a non-nil resp.Body.
// Caller should close resp.Body when done reading from it.
//
// Get is a wrapper around DefaultClient.Get.
//
// To make a request with custom headers, use NewRequest and
// DefaultClient.Do.
func Get(url string) (resp *Response, err error) {
	return DefaultClient.Get(url)
}

// Get issues a GET to the specified URL. If the response is one of the
// following redirect codes, Get follows the redirect after calling the
// Client's CheckRedirect function:
//
//	301 (Moved Permanently)
//	302 (Found)
//	303 (See Other)
//	307 (Temporary Redirect)
//	308 (Permanent Redirect)
//
// An error is returned if the Client's CheckRedirect function fails
// or if there was an HTTP protocol error. A non-2xx response doesn't
// cause an error. Any returned error will be of type *url.Error. The
// url.Error value's Timeout method will report true if the request
// timed out.
//
// When err is nil, resp always contains a non-nil resp.Body.
// Caller should close resp.Body when done reading from it.
//
// To make a request with custom headers, use NewRequest and Client.Do.
func (c *Client) Get(url string) (resp *Response, err error) {
	req, err := NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func alwaysFalse() bool { return false }

// ErrUseLastResponse can be returned by Client.CheckRedirect hooks to
// control how redirects are processed. If returned, the next request
// is not sent and the most recent response is returned with its body
// unclosed.
var ErrUseLastResponse = errors.New("net/http: use last response")

// checkRedirect calls either the user's configured CheckRedirect
// function, or the default.
func (c *Client) checkRedirect(req *Request, via []*Request) error {
	fn := c.CheckRedirect
	if fn == nil {
		fn = defaultCheckRedirect
	}
	return fn(req, via)
}

// redirectBehavior describes what should happen when the
// client encounters a 3xx status code from the server
//
// tamamo: last is the request that got resp. A follow-up carries the body of the first
// request ireq only while the request before it did: none after a redirect that
// dropped it (a 303 to GET, then a 307), as in browsers and okhttp, where Go sent the
// first body again with the GET.
func redirectBehavior(reqMethod string, resp *Response, ireq, last *Request, multipleChoices bool) (redirectMethod string, shouldRedirect, includeBody bool) {
	code := resp.StatusCode
	if code == 300 && multipleChoices {
		code = 302 // tamamo: Client.FollowMultipleChoices
	}
	switch code {
	case 301, 302, 303:
		redirectMethod = reqMethod
		shouldRedirect = true
		includeBody = false

		// tamamo: the Fetch standard (browsers): 301/302 turn POST into GET, 303
		// turns everything but GET/HEAD into GET; other methods keep the method and
		// the body (Go turned every method into GET)
		switch {
		case code == 303 && reqMethod != "GET" && reqMethod != "HEAD", code != 303 && reqMethod == "POST":
			redirectMethod = "GET"
		case reqMethod != "GET" && reqMethod != "HEAD":
			includeBody = last.outgoingLength() != 0
			if includeBody && ireq.GetBody == nil {
				shouldRedirect = false
			}
		}
	case 307, 308:
		redirectMethod = reqMethod
		shouldRedirect = true
		includeBody = last.outgoingLength() != 0

		if includeBody && ireq.GetBody == nil {
			// We had a request body, and 307/308 require
			// re-sending it, but GetBody is not defined. So just
			// return this response to the user instead of an
			// error, like we did in Go 1.7 and earlier.
			shouldRedirect = false
		}
	}
	return redirectMethod, shouldRedirect, includeBody
}

// urlErrorOp returns the (*url.Error).Op value to use for the
// provided (*Request).Method value.
func urlErrorOp(method string) string {
	if method == "" {
		return "Get"
	}
	return method[:1] + strings.ToLower(method[1:])
}

// Do sends an HTTP request and returns an HTTP response, following
// policy (such as redirects, cookies, auth) as configured on the
// client.
//
// An error is returned if caused by client policy (such as
// CheckRedirect), or failure to speak HTTP (such as a network
// connectivity problem). A non-2xx status code doesn't cause an
// error.
//
// If the returned error is nil, the Response will contain a non-nil
// Body which the user is expected to close. If the Body is not both
// read to EOF and closed, the Client's underlying RoundTripper
// (typically Transport) may not be able to re-use a persistent TCP
// connection to the server for a subsequent "keep-alive" request.
//
// The request Body, if non-nil, will be closed by the underlying
// Transport, even on errors.
//
// On error, any Response can be ignored. A non-nil Response with a
// non-nil error only occurs when CheckRedirect fails, and even then
// the returned Response.Body is already closed.
//
// Generally Get, Post, or PostForm will be used instead of Do.
//
// If the server replies with a redirect, the Client first uses the
// CheckRedirect function to determine whether the redirect should be
// followed. If permitted, a 301, 302, or 303 redirect causes
// subsequent requests to use HTTP method GET
// (or HEAD if the original request was HEAD), with no body.
// A 307 or 308 redirect preserves the original HTTP method and body,
// provided that the Request.GetBody function is defined.
// The NewRequest function automatically sets GetBody for common
// standard library body types.
//
// Any returned error will be of type *url.Error. The url.Error
// value's Timeout method will report true if request timed out or was
// canceled.
func (c *Client) Do(req *Request) (*Response, error) {
	return c.do(req)
}

var testHookClientDoResult func(retres *Response, reterr error)

func (c *Client) do(req *Request) (retres *Response, reterr error) {
	if testHookClientDoResult != nil {
		defer func() { testHookClientDoResult(retres, reterr) }()
	}
	if req.URL == nil {
		req.closeBody()
		return nil, &url.Error{
			Op:  urlErrorOp(req.Method),
			Err: errors.New("http: nil Request.URL"),
		}
	}

	// tamamo: the user info of the first URL is the Authorization of the request, as
	// requests makes it (prepare_auth: none without a password, "http://u@host", or
	// when the name and the password are both empty, "http://:@host"), but none over an
	// Authorization header that the caller set, in any spelling (requests sends the
	// Basic instead of the caller's): kept on the redirects
	// that stay on the scheme, host, and port (a relative Location keeps the user info
	// of its base, and the okhttp profiles read via[0]), dropped for good after another
	// one, a subdomain too (requests' should_strip_auth), where the header copier keeps
	// an Authorization header that the caller set. The user info of a Location is not
	// sent: browsers and okhttp send none, requests only that of the first URL. Go made
	// Basic from the URL of every hop.
	urlAuth := false
	if _, set := headerFold(req.Header, "Authorization"); req.URL.User != nil && !set {
		u := req.URL.User
		if password, ok := u.Password(); ok && (u.Username() != "" || password != "") {
			withAuth := *req
			withAuth.Header = cloneOrMakeHeader(req.Header)
			withAuth.Header.Set("Authorization", "Basic "+basicAuth(u.Username(), password))
			req, urlAuth = &withAuth, true
		}
	}

	var (
		deadline      = c.deadline()
		reqs          []*Request
		resp          *Response
		copyHeaders   = c.makeHeadersCopier(req, urlAuth)
		reqBodyClosed = false // have we closed the current req.Body?

		// Redirect behavior:
		redirectMethod string
		includeBody    bool
	)
	uerr := func(err error) error {
		// the body may have been closed already by c.send()
		if !reqBodyClosed {
			req.closeBody()
		}
		var urlStr string
		if resp != nil && resp.Request != nil {
			urlStr = stripPassword(resp.Request.URL)
		} else {
			urlStr = stripPassword(req.URL)
		}
		return &url.Error{
			Op:  urlErrorOp(reqs[0].Method),
			URL: urlStr,
			Err: err,
		}
	}
	for {
		// For all but the first request, create the next
		// request hop and replace req.
		if len(reqs) > 0 {
			loc := resp.Header.Get("Location")
			if loc == "" {
				// While most 3xx responses include a Location, it is not
				// required and 3xx responses without a Location have been
				// observed in the wild. See issues #17773 and #49281.
				return resp, nil
			}
			ref := LocationReference(req.URL, loc)
			u, err := req.URL.Parse(ref)
			if err != nil {
				// tamamo: a CheckRedirect that does not follow a Location it
				// cannot read (okhttp: HttpUrl.resolve returns null), or any
				// redirect (allow_redirects=False), gets the follow-up without a
				// URL and returns the response with ErrUseLastResponse
				if c.CheckRedirect != nil && c.CheckRedirect(&Request{Method: redirectMethod, Response: resp,
					Header: make(Header), ctx: reqs[0].ctx}, reqs) == ErrUseLastResponse {
					return resp, nil
				}
				resp.closeBody()
				return nil, uerr(&LocationError{Location: loc, Err: err})
			}
			u.Host = CanonicalHost(u.Scheme, u.Host) // tamamo: one spelling for the header copier and the jar
			keepZone(req.URL, u)
			if specialScheme(u.Scheme) && u.Host != "" && u.Path == "" && u.Opaque == "" {
				u.Path, u.RawPath = "/", "" // as RequestReference gives the first URL its path
			}
			if httpUrlHosts(req.Context()) {
				u.Host = HttpUrlHost(u.Host)
			}
			// tamamo: a Location without a fragment has that of the request (RFC 9110
			// 10.2.2), as browsers (Fetch, HTTP-redirect fetch) and requests give it, and
			// okhttp (HttpUrl.resolve) none; one with an empty fragment ("#", "/x#") has
			// none in both, though Go's ResolveReference gives "#" that of the request
			switch i := strings.IndexByte(ref, '#'); {
			case i >= 0 && i == len(ref)-1, i < 0 && keepsLocationFragment(req.Context()):
				u.Fragment, u.RawFragment = "", ""
			case i < 0:
				u.Fragment, u.RawFragment = req.URL.Fragment, req.URL.RawFragment
			}
			ireq := reqs[0]
			host := ""
			if ireq.Host != "" && ireq.Host != ireq.URL.Host && SameAuthority(ireq.URL, u) {
				// tamamo: the Host of the first request (host_override)
				// stays while the redirects stay on its host and port, as a
				// Host header that the caller set does (makeHeadersCopier);
				// Go kept it on relative redirects only (issue #22233)
				host = ireq.Host
			}
			req = &Request{
				Method:   redirectMethod,
				Response: resp,
				URL:      u,
				Header:   make(Header),
				Host:     host,
				Cancel:   ireq.Cancel,
				ctx:      ireq.ctx,
			}
			if includeBody && ireq.GetBody != nil {
				req.Body, err = ireq.GetBody()
				if err != nil {
					resp.closeBody()
					return nil, uerr(err)
				}
				req.ContentLength = ireq.ContentLength
			}

			// Copy original headers. A Referer the caller set on the first
			// request is kept; none is added: browsers keep the request's
			// referrer across redirects (Fetch), and so does requests, while
			// Go set the redirecting URL as Referer on every hop.
			copyHeaders(req)

			// a redirect that changes the method (POST -> GET on 301, 302,
			// 303) drops the body headers and Origin, like Chromium
			// (net/url_request/redirect_util.cc) and requests, and so do the
			// redirects after it: copyHeaders gives each the headers of the
			// first request, and Chromium those of the one before it. So does
			// one that drops the body of a GET or HEAD (301, 302, 303), which
			// browsers cannot send.
			if redirectMethod != reqs[0].Method || (!includeBody && reqs[0].outgoingLength() != 0) {
				for k := range req.Header {
					switch strings.ToLower(k) {
					case "content-type", "content-encoding", "content-language", "content-location",
						"content-length", "transfer-encoding", "origin":
						delete(req.Header, k)
					}
				}
			}
			err = c.checkRedirect(req, reqs)

			// Sentinel error to let users select the
			// previous response, without closing its
			// body. See Issue 10069.
			if err == ErrUseLastResponse {
				return resp, nil
			}

			// Close the previous response's body. But
			// read at least some of the body so if it's
			// small the underlying TCP connection will be
			// re-used. No need to check for errors: if it
			// fails, the Transport won't reuse it anyway.
			const maxBodySlurpSize = 2 << 10
			if resp.ContentLength == -1 || resp.ContentLength <= maxBodySlurpSize {
				io.CopyN(io.Discard, resp.Body, maxBodySlurpSize)
			}
			resp.Body.Close()

			if err != nil {
				// Special case for Go 1 compatibility: return both the response
				// and an error if the CheckRedirect function failed.
				// See https://golang.org/issue/3795
				// The resp.Body has already been closed.
				ue := uerr(err)
				ue.(*url.Error).URL = loc
				return resp, ue
			}
		}

		reqs = append(reqs, req)
		var err error
		var didTimeout func() bool
		if resp, didTimeout, err = c.send(req, deadline); err != nil {
			// c.send() always closes req.Body
			reqBodyClosed = true
			if !deadline.IsZero() && didTimeout() {
				err = &httpError{
					// TODO: early in cycle: s/Client.Timeout exceeded/timeout or context cancellation/
					err:     err.Error() + " (Client.Timeout exceeded while awaiting headers)",
					timeout: true,
				}
			}
			return nil, uerr(err)
		}

		var shouldRedirect bool
		redirectMethod, shouldRedirect, includeBody = redirectBehavior(req.Method, resp, reqs[0], req, c.FollowMultipleChoices)
		if !shouldRedirect {
			return resp, nil
		}

		req.closeBody()
	}
}

// makeHeadersCopier makes a function that copies headers from the
// initial Request, ireq. For every redirect, this function must be called
// so that it can copy headers into the upcoming Request.
func (c *Client) makeHeadersCopier(ireq *Request, urlAuth bool) func(*Request) {
	// The headers to copy are from the very initial request.
	// We use a closured callback to keep a reference to these original headers.
	var (
		ireqhdr  = cloneOrMakeHeader(ireq.Header)
		icookies map[string][]*Cookie
	)
	if c.Jar != nil && ireq.Header.Get("Cookie") != "" {
		icookies = make(map[string][]*Cookie)
		for _, c := range ireq.Cookies() {
			icookies[c.Name] = append(icookies[c.Name], c)
		}
	}

	// tamamo: once a hop leaves the domain of the first request, the credentials
	// that the caller set (Authorization, Cookie) are not sent again, even to a
	// later hop on that domain: Go 1.23.5 (CVE-2024-45336) and Fetch drop them for
	// good, and okhttp builds each hop from the previous one. fhttp compared each hop
	// with the previous one, so A -> B -> B sent them to B. They are dropped on
	// another scheme too, as requests drops them (should_strip_auth) and as browsers
	// keep credentials to an origin: an https:// URL redirected to http:// on the same
	// port would send them in clear. The Authorization made from the user info of the
	// first URL (urlAuth) stays on its scheme, host, and port.
	stripSensitive, stripAuth := false, false
	return func(req *Request) {
		// If Jar is present and there was some initial cookies provided
		// via the request header, then we may need to alter the initial
		// cookies as we follow redirects since each redirect may end up
		// modifying a pre-existing cookie.
		//
		// Since cookies already set in the request header do not contain
		// information about the original domain and path, the logic below
		// assumes any new set cookies override the original cookie
		// regardless of domain or path.
		//
		// See https://golang.org/issue/17494
		if c.Jar != nil && icookies != nil {
			var changed bool
			resp := req.Response // The response that caused the upcoming redirect
			for _, c := range resp.Cookies() {
				if _, ok := icookies[c.Name]; ok {
					delete(icookies, c.Name)
					changed = true
				}
			}
			if changed {
				ireqhdr.Del("Cookie")
				var ss []string
				for _, cs := range icookies {
					for _, c := range cs {
						ss = append(ss, c.Name+"="+c.Value)
					}
				}
				sort.Strings(ss) // Ensure deterministic headers
				ireqhdr.Set("Cookie", strings.Join(ss, "; "))
			}
		}

		// Copy the initial request's Header Values
		// (at least the safe ones).
		sameScheme := strings.EqualFold(ireq.URL.Scheme, req.URL.Scheme)
		if !stripSensitive && (!sameScheme || !shouldCopyHeaderOnRedirect("Authorization", ireq.URL, req.URL)) {
			stripSensitive = true
		}
		if urlAuth && (!sameScheme || !SameAuthority(ireq.URL, req.URL)) {
			stripAuth = true
		}
		for k, vv := range ireqhdr {
			// tamamo: a Host header that the caller set goes only to the host
			// and port of the first request (httpx: the origin; curl: the host
			// name); elsewhere the hop names its own host (in Host and
			// :authority, matching SNI)
			if strings.EqualFold(k, "Host") && !SameAuthority(ireq.URL, req.URL) {
				continue
			}
			switch CanonicalHeaderKey(k) {
			case "Authorization", "Www-Authenticate", "Cookie", "Cookie2":
				if stripSensitive {
					continue
				}
			}
			if stripAuth && strings.EqualFold(k, "Authorization") {
				continue
			}
			req.Header[k] = vv
		}
	}
}

// LocationReference: the reference that a Location header loc of a response to base
// names, in the form url.Parse reads as browsers (the WHATWG URL parser) and okhttp
// (HttpUrl.Builder.parse) read an http or https URL:
//   - a backslash before the query or fragment is a slash ("\\host\\x" is "//host/x");
//   - after the scheme of base, fewer than two slashes make loc relative to base
//     ("http:foo", "http:/a"), where url.Parse sees a URL without a host; requests
//     (urljoin) reads these so too;
//   - after another http or https scheme, or after two or more slashes, the authority
//     comes after all of the slashes: "http:///get" and "///get" are http://get/, and
//     "https:get" from an http:// page is https://get/ (requests: /get on the same host);
//   - a first path segment with a colon that does not follow a scheme ("1abc:x") is a
//     path, which url.Parse refuses;
//   - an escape of an ASCII character in the host name is decoded ("ex%41mple.com",
//     "a%3Cb" as "a<b", which asciiURL then refuses), unless url.Parse refuses the
//     character in a host name ("a%2Fb", which then fails);
//   - the path, query, and fragment are escaped as lenientPath escapes them.
//
// Tabs and newlines are removed, and spaces and control characters at the ends. Any
// other loc, such as one with another scheme, is returned as it is.
func LocationReference(base *url.URL, loc string) string {
	if base == nil || !specialScheme(base.Scheme) {
		return loc
	}
	loc = trimURL(loc)
	scheme, rest, hasScheme := cutScheme(loc)
	if hasScheme && !specialScheme(scheme) {
		return loc
	}
	rest = backslashes(rest)
	slashes := len(rest) - len(strings.TrimLeft(rest, "/"))
	switch {
	case hasScheme && (slashes >= 2 || !strings.EqualFold(scheme, base.Scheme)):
		return scheme + "://" + lenientAuthority(rest[slashes:])
	case slashes >= 2:
		return "//" + lenientAuthority(rest[slashes:])
	case slashes == 0 && rest != "" && rest[0] != '?' && rest[0] != '#':
		if hasScheme || strings.Contains(rest[:strings.IndexAny(rest+"/", "/?#")], ":") {
			return "./" + lenientPath(rest) // "http:a:b", "1abc:x": the path, not the scheme "a"
		}
	}
	return lenientPath(rest)
}

// LocationError: the Location of a redirect is not a URL that url.Parse reads (after
// LocationReference), such as one with a port that is not digits or a host in brackets
// that is not an IPv6 address; browsers refuse these URLs too.
type LocationError struct {
	Location string
	Err      error
}

func (e *LocationError) Error() string {
	return fmt.Sprintf("failed to parse Location header %q: %v", e.Location, e.Err)
}

func (e *LocationError) Unwrap() error { return e.Err }

// trimURL: s without tabs and newlines, and without spaces and control characters at
// the ends, as the WHATWG URL parser and okhttp (HttpUrl.Builder.parse) read a URL.
func trimURL(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
}

// backslashes: s (what follows the scheme of an http or https URL) with a backslash
// before the query or fragment as a slash, as browsers and okhttp read it.
func backslashes(s string) string {
	if end := strings.IndexAny(s, "?#"); end >= 0 {
		return strings.ReplaceAll(s[:end], `\`, "/") + s[end:]
	}
	return strings.ReplaceAll(s, `\`, "/")
}

// dotNames: path (of a URL; a reference too) with a segment that is an escaped dot
// segment ("%2e", ".%2E", "%2e%2e") as "." or "..", which browsers (the WHATWG URL
// parser) and okhttp (HttpUrl.Builder) take as "." and "..", and url.URL then removes
// as it resolves a reference.
func dotNames(path string) string {
	if !strings.Contains(path, "%2e") && !strings.Contains(path, "%2E") {
		return path
	}
	segments := strings.Split(path, "/")
	for i, s := range segments {
		switch strings.ToLower(s) {
		case "%2e":
			segments[i] = "."
		case ".%2e", "%2e.", "%2e%2e":
			segments[i] = ".."
		}
	}
	return strings.Join(segments, "/")
}

// removeDots: path (a path that starts with "/") without its dot segments, as browsers
// and okhttp remove them: "." is dropped, ".." drops the segment before it too, and
// either one at the end leaves a "/" ("/a/b/.." is "/a/").
func removeDots(path string) string {
	if !strings.Contains(path, "/.") {
		return path
	}
	segments := strings.Split(path[1:], "/")
	out := make([]string, 0, len(segments))
	for i, s := range segments {
		last := i == len(segments)-1
		switch s {
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			fallthrough
		case ".":
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/")
}

// lenientAuthority: s (an authority and what follows it) with a "%" that does not start
// an escape in the user info as "%25", and the escapes of ASCII characters in the host
// name decoded (the WHATWG host parser and okhttp decode the host; url.Parse refuses an
// escaped ASCII character there), but not in the port, which is digits; then lenientPath.
func lenientAuthority(s string) string {
	end := strings.IndexAny(s, "/?#")
	if end < 0 {
		end = len(s)
	}
	at := strings.LastIndex(s[:end], "@") + 1
	userinfo, host, port := strayPercents(s[:at]), s[at:end], ""
	if !strings.HasPrefix(host, "[") {
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host, port = host[:i], host[i:]
		}
	}
	if strings.HasPrefix(host, "[") || !strings.Contains(host, "%") {
		return userinfo + host + port + lenientPath(s[end:])
	}
	var b strings.Builder
	b.WriteString(userinfo)
	for i := 0; i < len(host); i++ {
		if host[i] == '%' && i+2 < len(host) && ishex(host[i+1]) && ishex(host[i+2]) {
			c := unhex(host[i+1])<<4 | unhex(host[i+2])
			if c > ' ' && c < 0x7f && !strings.ContainsRune(`#%/:?@[\]^|`, rune(c)) {
				b.WriteByte(c)
				i += 2
				continue
			}
		}
		b.WriteByte(host[i])
	}
	return b.String() + port + lenientPath(s[end:])
}

// strayPercents: s with a "%" that does not start an escape as "%25".
func strayPercents(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && !(i+2 < len(s) && ishex(s[i+1]) && ishex(s[i+2])) {
			b.WriteString("%25")
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// lenientPath: s (a path, query, and fragment) with control characters escaped, as the
// WHATWG URL parser escapes them, and a "%" that does not start an escape in the path
// and fragment as "%25" (url.Parse refuses both; the query keeps such a "%" as it is).
//
// In the query, a space, '"', "'", "<", ">" and the bytes of a character that is not
// ASCII are escaped too, as browsers escape the query of an http or https URL and okhttp
// does (QUERY_ENCODE_SET): url.Parse keeps the query as it is, and the request line
// would carry them raw.
//
// In the path, a space, '"', "<", ">", "\\", "^", "`", "{", "|", "}" and the bytes of a
// character that is not ASCII are escaped, as okhttp escapes them (PATH_SEGMENT_ENCODE_SET):
// url.URL sends the path as it is written only when it has none of these; otherwise it
// sends the decoded path escaped again, and "a%2Fb" goes as "a/b". Browsers escape these
// too, except "\\" (a slash to them) and some of "^" and "|", which url.URL cannot send.
func lenientPath(s string) string {
	if end := strings.IndexAny(s, "?#"); end >= 0 {
		s = dotNames(s[:end]) + s[end:]
	} else {
		s = dotNames(s)
	}
	inQuery, inFragment := false, false
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '?' && !inFragment:
			inQuery = true
		case c == '#' && !inFragment:
			inQuery, inFragment = false, true
		case c < ' ' || c == 0x7f || inQuery && (c == ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c >= 0x80),
			!inQuery && !inFragment && (c == ' ' || c >= 0x80 || strings.IndexByte("\"<>\\^`{|}", c) >= 0):
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		case c == '%' && !inQuery && !(i+2 < len(s) && ishex(s[i+1]) && ishex(s[i+2])):
			b.WriteString("%25")
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func ishex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// RequestReference: the URL of a request (an http or https URL with an authority) as
// browsers (the WHATWG URL parser) and okhttp (HttpUrl) read it, in the form that
// url.Parse reads and url.URL sends as it is written:
//   - tabs and newlines are removed, and spaces and control characters at the ends;
//   - a backslash before the query or fragment is a slash ("http://h\a" is "http://h/a");
//   - the path has no dot segments (removeDots; "/a/../b" and "/a/%2e%2e/b" are "/b"),
//     and an empty one is "/" ("http://h?q" is "http://h/?q");
//   - the path, query, and fragment are escaped as lenientPath escapes them, so a space
//     in the query is not sent raw and "a%2Fb c" goes as "a%2Fb%20c".
//
// Its authority is as it is: asciiURL and CanonicalHost then give its host one form.
// Any other URL is returned as it is.
func RequestReference(raw string) string {
	scheme, rest, ok := cutScheme(trimURL(raw))
	if !ok || !specialScheme(scheme) {
		return raw
	}
	if rest = backslashes(rest); !strings.HasPrefix(rest, "//") {
		return raw
	}
	end := strings.IndexAny(rest[2:], "/?#")
	if end < 0 {
		return scheme + ":" + rest + "/"
	}
	tail := lenientPath(rest[end+2:])
	path := strings.IndexAny(tail, "?#")
	if path < 0 {
		path = len(tail)
	}
	if path == 0 { // "http://h?q": the path "/", as browsers and requests write it
		return scheme + ":" + rest[:end+2] + "/" + tail
	}
	return scheme + ":" + rest[:end+2] + removeDots(tail[:path]) + tail[path:]
}

// cutScheme: the scheme of loc (a letter, then letters, digits, "+", "-", "."; then
// ":") and the rest; otherwise loc itself.
func cutScheme(loc string) (scheme, rest string, ok bool) {
	for i := 0; i < len(loc); i++ {
		c := loc[i]
		switch {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		case i > 0 && c == ':':
			return loc[:i], loc[i+1:], true
		default:
			return "", loc, false
		}
	}
	return "", loc, false
}

func specialScheme(s string) bool {
	return strings.EqualFold(s, "http") || strings.EqualFold(s, "https")
}

// CanonicalHost: host (host[:port], as url.URL.Host) of a URL with scheme in the form
// that browsers (the WHATWG URL serializer) and okhttp (HttpUrl) give it, the one
// spelling of a URL host for the header copier, the cookie jar, the Host header, and
// the route (tamamo's asciiURL, which then encodes a name that is not ASCII by IDNA):
//   - its ASCII letters in lower case, except the zone of an IPv6 address;
//   - an IPv6 address in its short form (RFC 5952: "[0:0:0:0:0:0:0:1]" is "[::1]"), an
//     IPv4-mapped one in hexadecimal ("[::ffff:7f00:1]"), as browsers write it;
//   - a port as a number ("080" is "80"), and none for the default port of the scheme
//     or an empty one ("http://h:80/" and "http://h:/" are "http://h/").
//
// A port that is not digits is left as it is, and a host with another colon
// ("a.example:80:80") all of it, for the checks of the route.
func CanonicalHost(scheme, host string) string {
	name, port := host, ""
	if strings.HasPrefix(host, "[") {
		if i := strings.LastIndexByte(host, ']'); i >= 0 {
			name, port = host[:i+1], host[i+1:]
		}
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		name, port = host[:i], host[i:]
		if strings.Contains(name, ":") {
			return host
		}
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")); err == nil &&
		a.Is6() && strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		name = "[" + ipv6Text(a) + "]"
	} else {
		name = lowerHost(name)
	}
	if digits := strings.TrimPrefix(port, ":"); port == ":" {
		port = ""
	} else if len(digits) < len(port) && digits != "" && strings.Trim(digits, "0123456789") == "" {
		if digits = strings.TrimLeft(digits, "0"); digits == "" {
			digits = "0" // refused by the route
		}
		port = ":" + digits
		if digits == "80" && strings.EqualFold(scheme, "http") || digits == "443" && strings.EqualFold(scheme, "https") {
			port = ""
		}
	}
	return name + port
}

type httpUrlHostsKey struct{}

type locationFragmentKey struct{}

// WithLocationFragment: ctx for a request whose redirects have the fragment of their
// Location only, as okhttp's HttpUrl.resolve gives it (okhttp 4, and 2.7.5 under
// Android's HttpURLConnection), not that of the request when the Location has none.
func WithLocationFragment(ctx context.Context) context.Context {
	return context.WithValue(ctx, locationFragmentKey{}, true)
}

func keepsLocationFragment(ctx context.Context) bool {
	on, _ := ctx.Value(locationFragmentKey{}).(bool)
	return on
}

// WithHttpUrlHosts: ctx for a request whose URL and redirects have their host in the
// form of okhttp's HttpUrl (HttpUrlHost).
func WithHttpUrlHosts(ctx context.Context) context.Context {
	return context.WithValue(ctx, httpUrlHostsKey{}, true)
}

func httpUrlHosts(ctx context.Context) bool {
	on, _ := ctx.Value(httpUrlHostsKey{}).(bool)
	return on
}

// HttpUrlHost: host (host[:port], in the CanonicalHost form) as okhttp's HttpUrl holds
// it (toCanonicalHost): an IPv4-mapped address as the IPv4 address ("[::ffff:7f00:1]"
// is "127.0.0.1"; InetAddress makes an Inet4Address of it), so the Host header, the
// cookies, the redirects, and the URL of the response have that address. One with a
// zone, which HttpUrl refuses, is left as it is.
func HttpUrlHost(host string) string {
	end := strings.IndexByte(host, ']')
	if !strings.HasPrefix(host, "[") || end < 0 {
		return host
	}
	a, err := netip.ParseAddr(host[1:end])
	if err != nil || !a.Is4In6() || a.Zone() != "" {
		return host
	}
	return a.Unmap().String() + host[end+1:]
}

// keepZone: to, the URL of a redirect from from, with the zone of from when it names the
// IPv6 address of from without one: the server, which a zone does not reach (RFC 6874:
// a Host header has none), writes the address in a Location without it, and an address
// with a zone (a link-local one) needs it.
func keepZone(from, to *url.URL) {
	if from == nil || to == nil || !strings.HasPrefix(to.Host, "[") || strings.Contains(to.Host, "%") {
		return
	}
	a, errA := netip.ParseAddr(from.Hostname())
	b, errB := netip.ParseAddr(to.Hostname())
	if errA != nil || errB != nil || a.Zone() == "" || a.WithZone("") != b {
		return
	}
	to.Host = "[" + ipv6Text(a) + "]" + to.Host[strings.LastIndexByte(to.Host, ']')+1:]
}

// ipv6Text: a in the form of the WHATWG IPv6 serializer, its zone as it is: netip's
// short form, but an IPv4-mapped address in hexadecimal.
func ipv6Text(a netip.Addr) string {
	if !a.Is4In6() {
		return a.String()
	}
	b := a.As16()
	text := fmt.Sprintf("::ffff:%x:%x", uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
	if zone := a.Zone(); zone != "" {
		text += "%" + zone
	}
	return text
}

// lowerHost: host with its ASCII letters in lower case, except the zone of an IPv6
// address ("[FE80::1%Eth0]" is "[fe80::1%Eth0]").
func lowerHost(host string) string {
	end := len(host)
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "%"); i >= 0 {
			end = i
		}
	}
	b := []byte(host)
	for i := 0; i < end; i++ {
		if 'A' <= b[i] && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// SameAuthority: a and b name the same host (in any case) and port, the default port
// of their scheme if none.
func SameAuthority(a, b *url.URL) bool {
	return strings.EqualFold(canonicalAddr(a), canonicalAddr(b))
}

// tamamo: up to 20 redirects, as in the Fetch standard and Chromium; Go stopped at
// the 10th (following 9)
func defaultCheckRedirect(req *Request, via []*Request) error {
	if len(via) > 20 {
		return errors.New("stopped after 20 redirects")
	}
	return nil
}

// Post issues a POST to the specified URL.
//
// Caller should close resp.Body when done reading from it.
//
// If the provided body is an io.Closer, it is closed after the
// request.
//
// Post is a wrapper around DefaultClient.Post.
//
// To set custom headers, use NewRequest and DefaultClient.Do.
//
// See the Client.Do method documentation for details on how redirects
// are handled.
func Post(url, contentType string, body io.Reader) (resp *Response, err error) {
	return DefaultClient.Post(url, contentType, body)
}

// Post issues a POST to the specified URL.
//
// Caller should close resp.Body when done reading from it.
//
// If the provided body is an io.Closer, it is closed after the
// request.
//
// To set custom headers, use NewRequest and Client.Do.
//
// See the Client.Do method documentation for details on how redirects
// are handled.
func (c *Client) Post(url, contentType string, body io.Reader) (resp *Response, err error) {
	req, err := NewRequest("POST", url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return c.Do(req)
}

// PostForm issues a POST to the specified URL, with data's keys and
// Values URL-encoded as the request body.
//
// The Content-Type header is set to application/x-www-form-urlencoded.
// To set other headers, use NewRequest and DefaultClient.Do.
//
// When err is nil, resp always contains a non-nil resp.Body.
// Caller should close resp.Body when done reading from it.
//
// PostForm is a wrapper around DefaultClient.PostForm.
//
// See the Client.Do method documentation for details on how redirects
// are handled.
func PostForm(url string, data url.Values) (resp *Response, err error) {
	return DefaultClient.PostForm(url, data)
}

// PostForm issues a POST to the specified URL,
// with data's keys and Values URL-encoded as the request body.
//
// The Content-Type header is set to application/x-www-form-urlencoded.
// To set other headers, use NewRequest and Client.Do.
//
// When err is nil, resp always contains a non-nil resp.Body.
// Caller should close resp.Body when done reading from it.
//
// See the Client.Do method documentation for details on how redirects
// are handled.
func (c *Client) PostForm(url string, data url.Values) (resp *Response, err error) {
	return c.Post(url, "application/x-www-form-urlencoded", strings.NewReader(data.Encode()))
}

// Head issues a HEAD to the specified URL. If the response is one of
// the following redirect codes, Head follows the redirect, up to a
// maximum of 10 redirects:
//
//	301 (Moved Permanently)
//	302 (Found)
//	303 (See Other)
//	307 (Temporary Redirect)
//	308 (Permanent Redirect)
//
// Head is a wrapper around DefaultClient.Head
func Head(url string) (resp *Response, err error) {
	return DefaultClient.Head(url)
}

// Head issues a HEAD to the specified URL. If the response is one of the
// following redirect codes, Head follows the redirect after calling the
// Client's CheckRedirect function:
//
//	301 (Moved Permanently)
//	302 (Found)
//	303 (See Other)
//	307 (Temporary Redirect)
//	308 (Permanent Redirect)
func (c *Client) Head(url string) (resp *Response, err error) {
	req, err := NewRequest("HEAD", url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// CloseIdleConnections closes any connections on its Transport which
// were previously connected from previous requests but are now
// sitting idle in a "keep-alive" state. It does not interrupt any
// connections currently in use.
//
// If the Client's Transport does not have a CloseIdleConnections method
// then this method does nothing.
func (c *Client) CloseIdleConnections() {
	type closeIdler interface {
		CloseIdleConnections()
	}
	if tr, ok := c.transport().(closeIdler); ok {
		tr.CloseIdleConnections()
	}
}

// cancelTimerBody is an io.ReadCloser that wraps rc with two features:
//  1. on Read error or close, the stop func is called.
//  2. On Read failure, if reqDidTimeout is true, the error is wrapped and
//     marked as net.Error that hit its timeout.
type cancelTimerBody struct {
	stop          func() // stops the time.Timer waiting to cancel the request
	rc            io.ReadCloser
	reqDidTimeout func() bool
}

func (b *cancelTimerBody) Read(p []byte) (n int, err error) {
	n, err = b.rc.Read(p)
	if err == nil {
		return n, nil
	}
	b.stop()
	if err == io.EOF {
		return n, err
	}
	if b.reqDidTimeout() {
		err = &httpError{
			err:     err.Error() + " (Client.Timeout or context cancellation while reading body)",
			timeout: true,
		}
	}
	return n, err
}

func (b *cancelTimerBody) Close() error {
	err := b.rc.Close()
	b.stop()
	return err
}

func shouldCopyHeaderOnRedirect(headerKey string, initial, dest *url.URL) bool {
	switch CanonicalHeaderKey(headerKey) {
	case "Authorization", "Www-Authenticate", "Cookie", "Cookie2":
		// Permit sending auth/cookie headers from "foo.com"
		// to "sub.foo.com".

		// Note that we don't send all cookies to subdomains
		// automatically. This function is only used for
		// Cookies set explicitly on the initial outgoing
		// client request. Cookies automatically added via the
		// CookieJar mechanism continue to follow each
		// cookie's scope as set by Set-Cookie. But for
		// outgoing requests with the Cookie header set
		// directly, we don't know their scope, so we assume
		// it's for *.domain.com.

		ihost := canonicalAddr(initial)
		dhost := canonicalAddr(dest)
		return isDomainOrSubdomain(dhost, ihost)
	}
	// All other headers are copied:
	return true
}

// isDomainOrSubdomain reports whether sub is a subdomain (or exact
// match) of the parent domain.
//
// Both domains must already be in canonical form.
func isDomainOrSubdomain(sub, parent string) bool {
	if sub == parent {
		return true
	}
	// If sub is "foo.example.com" and parent is "example.com",
	// that means sub must end in "."+parent.
	// Do it without allocating.
	if !strings.HasSuffix(sub, parent) {
		return false
	}
	return sub[len(sub)-len(parent)-1] == '.'
}

func stripPassword(u *url.URL) string {
	_, passSet := u.User.Password()
	if passSet {
		return strings.Replace(u.String(), u.User.String()+"@", u.User.Username()+":***@", 1)
	}
	return u.String()
}
