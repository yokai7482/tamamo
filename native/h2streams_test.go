package native

import (
	"context"
	stdtls "crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
	"github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	src "github.com/yokai7482/tamamo/native/third_party/tls-client/cffi_src"
	xhttp2 "golang.org/x/net/http2"
)

// limitServer: an HTTP/2 server that allows mcs concurrent streams on a
// connection. /hold answers once release is closed, /slow after 300 ms, any
// other path at once; paths gives the paths in the order the server got them,
// and conns how many connections it accepted.
func limitServer(t *testing.T, mcs uint32) (addr string, release chan struct{}, paths func() []string,
	conns *atomic.Int32) {
	release = make(chan struct{})
	conns = new(atomic.Int32)
	var mu sync.Mutex
	var got []string
	srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		mu.Lock()
		got = append(got, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/hold":
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/slow":
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &stdtls.Config{NextProtos: []string{"h2"}}
	_ = xhttp2.ConfigureServer(srv.Config, &xhttp2.Server{MaxConcurrentStreams: mcs})
	srv.Config.ConnState = func(_ net.Conn, s stdhttp.ConnState) {
		if s == stdhttp.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), release, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}, conns
}

// streamGet: a GET of path that ends by ctx; its error, or nil once the body is
// read.
func streamGet(ctx context.Context, rt http.RoundTripper, addr, path string) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+addr+path, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	_, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return err
}

// Requests that wait for a stream on a connection at the server's limit take
// it in the order they came, as Chrome's (pending_create_stream_queues_) and
// Firefox's (mQueuedStreams) do, on that connection; one that ends by its
// context meanwhile leaves the queue. Before, the waiting requests all woke when
// a stream ended and the first to run took it.
func TestH2StreamQueueIsServedInOrder(t *testing.T) {
	addr, release, paths, conns := limitServer(t, 1)
	tr := pingTransport(http2.PingPolicy{})
	tr.Streams = http2.StreamPolicy{Queue: true}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := streamGet(ctx, tr, addr, "/"); err != nil { // the server's SETTINGS are in
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := func(path string, ctx context.Context, err *error) {
		wg.Add(1)
		go func() { defer wg.Done(); *err = streamGet(ctx, tr, addr, path) }()
		time.Sleep(30 * time.Millisecond)
	}
	errs := make([]error, 8)
	start("/hold", ctx, &errs[0])
	gone, leave := context.WithCancel(ctx)
	for i := 1; i < len(errs); i++ {
		c := ctx
		if i == 3 {
			c = gone
		}
		start(fmt.Sprintf("/%d", i), c, &errs[i])
	}
	leave() // the third waiting request ends
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	for i, err := range errs {
		if i == 3 && err == nil || i != 3 && err != nil {
			t.Errorf("request %d: %v", i, err)
		}
	}
	if got, want := strings.Join(paths(), " "), "/ /hold /1 /2 /4 /5 /6 /7"; got != want {
		t.Errorf("the server got %s, want %s", got, want)
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// A connection counts the browser's number of streams until the server's
// SETTINGS set one, and caps the server's at the browser's maximum: Chrome's 100
// and 256 (kInitialMaxConcurrentStreams, kMaxConcurrentStreamLimit). Before,
// Go's 1000 and no cap.
func TestH2StreamLimitBeforeSettingsAndItsCap(t *testing.T) {
	var headers atomic.Int32
	addr, send, end := rawH2FrameServer(t, nil, func(_ int32, f xhttp2.Frame) []byte {
		if _, ok := f.(*xhttp2.HeadersFrame); ok {
			headers.Add(1)
		}
		return nil // no response: every request keeps its stream
	})
	tr := pingTransport(http2.PingPolicy{})
	tr.Streams = http2.StreamPolicy{Queue: true, Before: 2, Max: 3}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	get := func() {
		wg.Add(1)
		go func() { defer wg.Done(); _ = streamGet(ctx, tr, addr, "/") }()
	}
	want := func(n int32, when string) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		if got := headers.Load(); got != n {
			t.Errorf("%s: %d streams, want %d", when, got, n)
		}
	}
	for range 3 {
		get()
	}
	want(2, "before the server's SETTINGS")
	send([]byte{0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 10}) // SETTINGS_MAX_CONCURRENT_STREAMS 10
	want(3, "after SETTINGS of 10")
	get()
	want(3, "a fourth request, at the cap")
	cancel()
	end()
	wg.Wait()
}

// A profile's requests wait for a stream on the connection at the server's
// limit as its browser's do (Chrome, Firefox), or go on another connection
// (OkHttp; Safari's conduct is not known, Go's is kept).
func TestProfileStreams(t *testing.T) {
	for _, c := range []struct {
		identifier string
		queue      bool
	}{
		{"chrome_160", true},
		{"edge_latest", true},
		{"chrome_91_android", true},
		{"firefox_147", true},
		{"tor_145", true},
		{"safari_ios_18_0", false},
		{"okhttp4_android_13", false},
	} {
		t.Run(c.identifier, func(t *testing.T) {
			addr, _, _, conns := limitServer(t, 1)
			in := map[string]any{"requestMethod": "GET", "requestUrl": "https://" + addr + "/",
				"tlsClientIdentifier": c.identifier, "sessionId": "streams-" + c.identifier,
				"headers": map[string]string{}, "headerOrder": []string{}, "timeoutMilliseconds": 5000,
				"insecureSkipVerify": true, "followRedirects": false}
			raw, _ := json.Marshal(in)
			var req src.RequestInput
			if err := json.Unmarshal(raw, &req); err != nil {
				t.Fatal(err)
			}
			client, id, _, cerr := createPatchedClient(req, raw)
			if cerr != nil {
				t.Fatal(cerr)
			}
			defer removePatchedSession(id)
			get := func(path string) error {
				r, _ := http.NewRequest("GET", "https://"+addr+path, nil)
				resp, err := client.Do(r)
				if err != nil {
					return err
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.ProtoMajor != 2 {
					return fmt.Errorf("HTTP/%d", resp.ProtoMajor)
				}
				return nil
			}
			if err := get("/"); err != nil { // the server's SETTINGS are in
				t.Fatal(err)
			}
			errs := make([]error, 3)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Add(1)
				go func() { defer wg.Done(); errs[i] = get("/slow") }()
			}
			wg.Wait()
			for _, err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
			if n := conns.Load(); c.queue && n != 1 || !c.queue && n < 2 {
				t.Errorf("%d connections, want queue=%v", n, c.queue)
			}
		})
	}
}
