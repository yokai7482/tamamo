// Package tamamo is an HTTP client that sends its requests as a browser or an app
// does: the TLS ClientHello, the HTTP/2 and HTTP/3 frames, the default headers and
// their order are those of a client profile ("chrome_160", "firefox_147",
// "safari_ios_27_2", ... see Profiles). It is the Go face of the engine behind the
// Python package tamamo and sends the same requests.
//
// A Session works with net/http types:
//
//	s, err := tamamo.NewSession(tamamo.WithProfile("chrome_160"))
//	if err != nil { ... }
//	defer s.Close()
//	resp, err := s.Client().Get("https://example.com/")
//
// Session.Do (and the http.Client of Session.Client) follows redirects with the
// browser's rules and keeps cookies; NewTransport returns a one-hop RoundTripper for
// an http.Client of one's own. Info returns what the engine reports about a response
// (protocol, TLS, timings, redirects, the fingerprint sent).
//
// The request headers are merged with the profile's defaults: a header the profile
// has keeps its place, others follow. ContextWithHeaderOrder and WithHeaderOrder set
// the order explicitly.
//
// Not provided (the Python package has them): body encoding for forms, JSON and
// files (pass an io.Reader), hooks, adapters, the async API (use goroutines) and the
// command line tool.
package tamamo
