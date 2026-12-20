// Command basic shows the tamamo Go package: a session with a browser profile, GET
// and POST requests through an http.Client, per-request headers and time limits,
// cookies, retries, connection details, and errors.
//
// Run it from examples/go:
//
//	go run ./basic
//
// By default the example talks to https://httpbin.org. To use another
// httpbin-compatible server, set the HTTPBIN environment variable, for example
// HTTPBIN=http://127.0.0.1:8080.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/yokai7482/tamamo"
)

func main() {
	base := os.Getenv("HTTPBIN")
	if base == "" {
		base = "https://httpbin.org"
	}

	// A session has one browser identity: the TLS ClientHello, the HTTP/2 frames, and
	// the default headers and their order are Chrome 160's on Windows. It keeps
	// connections and cookies between requests, and it is safe for concurrent use.
	s, err := tamamo.NewSession(
		tamamo.WithProfile("chrome_160"),
		tamamo.WithTimeout(tamamo.Timeouts{Total: 20 * time.Second}),
		// repeat a request up to 3 times after a connection error or a 502, 503, or 504
		tamamo.WithRetry(tamamo.Retry{Total: 3, Backoff: 200 * time.Millisecond, Statuses: []int{502, 503, 504}}),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()

	// Client returns an http.Client that sends through the session. The session
	// follows redirects with the browser's rules and keeps the cookies.
	client := s.Client()

	getJSON(client, base)
	postJSON(client, base)
	headersAndTimeouts(client, base)
	cookies(s, client, base)
	handleErrors(client, base)
}

// getJSON sends a GET request with a query string and decodes the JSON body.
func getJSON(client *http.Client, base string) {
	resp, err := client.Get(base + "/get?q=tamamo")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Args    map[string]string `json:"args"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		log.Fatal(err)
	}
	fmt.Println("GET:", resp.StatusCode, resp.Proto, body.Args["q"])
	fmt.Println("User-Agent:", body.Headers["User-Agent"])

	// Info reports what net/http's Response does not: the connection, the TLS
	// details, the timings, and the fingerprint that was sent.
	info := tamamo.Info(resp)
	fmt.Println("protocol:", info.Protocol, "TLS:", info.TLSVersion, "ALPN:", info.ALPN,
		"reused:", info.ConnectionReused, "total:", info.Timings["total"].Round(time.Millisecond))
}

// postJSON sends a JSON body. The Go package encodes no bodies: encode them with the
// standard library and set Content-Type yourself.
func postJSON(client *http.Client, base string) {
	payload, err := json.Marshal(map[string]any{"name": "tamamo", "tags": []string{"go", "http"}})
	if err != nil {
		log.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, base+"/post", strings.NewReader(string(payload)))
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		JSON map[string]any `json:"json"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		log.Fatal(err)
	}
	fmt.Println("POST:", resp.StatusCode, body.JSON["name"])

	// A form body works the same way, with url.Values.
	form := url.Values{"user": {"alice"}, "lang": {"go"}}
	resp, err = client.PostForm(base+"/post", form)
	if err != nil {
		log.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	fmt.Println("form POST:", resp.StatusCode)
}

// headersAndTimeouts adds a header to one request, sets the order of its headers,
// and gives it its own time limits through the request's context.
func headersAndTimeouts(client *http.Client, base string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = tamamo.ContextWithTimeouts(ctx, tamamo.Timeouts{Connect: 5 * time.Second, Read: 5 * time.Second})
	ctx = tamamo.ContextWithHeaderOrder(ctx, "x-request-id", "user-agent")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/headers", nil)
	if err != nil {
		log.Fatal(err)
	}
	// a header the profile has (Accept-Language) is replaced in its place; without the
	// order above, a new one (X-Request-Id) would follow the profile's headers
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	req.Header.Set("X-Request-Id", "42")
	resp, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		log.Fatal(err)
	}
	fmt.Println("headers:", body.Headers["Accept-Language"], body.Headers["X-Request-Id"])
}

// cookies reads the session's cookie jar and sets a cookie by hand.
func cookies(s *tamamo.Session, client *http.Client, base string) {
	resp, err := client.Get(base + "/cookies/set?theme=dark")
	if err != nil {
		log.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	u, err := url.Parse(base)
	if err != nil {
		log.Fatal(err)
	}
	s.SetCookies(u, []*http.Cookie{{Name: "lang", Value: "en"}})
	for _, c := range s.Cookies(u) {
		fmt.Printf("cookie: %s=%s\n", c.Name, c.Value)
	}
	s.ClearCookies()
	fmt.Println("cookies after ClearCookies:", len(s.AllCookies()))
}

// handleErrors shows a status error, which is not an error in Go, and a request
// error, which is a *tamamo.Error.
func handleErrors(client *http.Client, base string) {
	resp, err := client.Get(base + "/status/404")
	if err != nil {
		log.Fatal(err)
	}
	resp.Body.Close()
	fmt.Println("status:", resp.StatusCode)

	// a port where nothing listens: the connection is refused
	_, err = client.Get("http://127.0.0.1:9/")
	var e *tamamo.Error
	if errors.As(err, &e) {
		fmt.Println("error kind:", e.Kind, "temporary:", e.Temporary(), "attempts:", e.Attempts)
	} else {
		log.Fatalf("expected a *tamamo.Error, got %v", err)
	}
}
