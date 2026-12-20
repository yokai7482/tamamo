package native

import (
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	stdhttp "net/http"

	http "github.com/yokai7482/tamamo/native/third_party/fhttp"
)

// A request body that fails to read: its error, over plain TCP too, where the
// copy goes through the connection's ReadFrom (a body past the write buffer),
// which wraps it - not "connection broken".
func TestBodyReadErrorIsTheBodys(t *testing.T) {
	srv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer srv.Close()
	failed := errors.New("the body failed")
	body := io.MultiReader(strings.NewReader(strings.Repeat("x", 64<<10)), errReader{failed})
	req, err := http.NewRequest("POST", srv.URL, body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = 128 << 10
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	_, err = tr.RoundTrip(req)
	if !errors.Is(err, failed) || strings.Contains(err.Error(), "connection broken") {
		t.Fatalf("%T: %v", err, err)
	}
}
