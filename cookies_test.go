package tamamo

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var _ http.CookieJar = (*Session)(nil)

func cookieSession(t *testing.T) *Session {
	t.Helper()
	s, err := NewSession(WithProfile("chrome_160"), WithTrustEnv(false))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func names(cookies []*http.Cookie) string {
	var out []string
	for _, c := range cookies {
		out = append(out, c.Name+"="+c.Value)
	}
	return strings.Join(out, "; ")
}

func TestCookiesSelection(t *testing.T) {
	s := cookieSession(t)
	future := time.Now().Add(time.Hour)
	for _, c := range []Cookie{
		{Name: "a", Value: "1", Domain: ".Example.COM"},
		{Name: "host", Value: "2", Domain: "example.com", HostOnly: true},
		{Name: "deep", Value: "3", Domain: "example.com", Path: "/api"},
		{Name: "sec", Value: "4", Domain: "example.com", Secure: true, Expires: future},
		{Name: "old", Value: "5", Domain: "example.com", Expires: time.Unix(1000, 0)},
		{Name: "any", Value: "6"},
		{Name: "a", Value: "shadowed"}, // updates the domain cookie "a" in place
		{Name: "v6", Value: "7", Domain: "[::1]:8080"},
		{Name: "idn", Value: "8", Domain: "bücher.example"},
	} {
		if err := s.SetCookie(c); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := url.Parse("https://www.example.com/api/v1")
	if got := names(s.Cookies(u)); got != "deep=3; a=shadowed; sec=4; any=6" {
		t.Fatalf("www: %s", got)
	}
	u, _ = url.Parse("http://example.com/apis")
	if got := names(s.Cookies(u)); got != "a=shadowed; host=2; any=6" {
		t.Fatalf("http: %s", got)
	}
	u, _ = url.Parse("http://[0:0::1]:9/")
	if got := names(s.Cookies(u)); got != "any=6; v6=7" {
		t.Fatalf("v6: %s", got)
	}
	u, _ = url.Parse("http://xn--bcher-kva.example/")
	if got := names(s.Cookies(u)); got != "any=6; idn=8" {
		t.Fatalf("idn: %s", got)
	}
	all := s.AllCookies()
	if len(all) != 8 || all[0].Domain != "example.com" || all[0].Value != "shadowed" || all[6].Domain != "::1" ||
		all[7].Domain != "xn--bcher-kva.example" || !all[3].Expires.Equal(future.Round(time.Microsecond)) &&
		all[3].Expires.Sub(future).Abs() > time.Microsecond {
		t.Fatalf("%+v", all)
	}
	for _, bad := range []string{".", ":443", "[]", "a b", "a/b", "[::1]x", "example.com:http", "a..example",
		strings.Repeat("a", 64) + ".com"} {
		if err := s.SetCookie(Cookie{Name: "x", Domain: bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	s.ClearCookies()
	if len(s.AllCookies()) != 0 {
		t.Fatal("ClearCookies")
	}
}

func TestSetCookiesAsJar(t *testing.T) {
	s := cookieSession(t)
	u, _ := url.Parse("https://www.example.com/a/b/page")
	s.SetCookies(u, []*http.Cookie{
		{Name: "host", Value: "1"},
		{Name: "dom", Value: "2", Domain: ".example.com", Path: "/", SameSite: http.SameSiteLaxMode, MaxAge: 60},
		{Name: "other", Value: "3", Domain: "other.example"}, // not this host's domain: refused
		{Name: "gone", Value: "4", Expires: time.Unix(1, 0)},
	})
	all := s.AllCookies()
	if len(all) != 2 || all[0].Domain != "www.example.com" || !all[0].HostOnly || all[0].Path != "/a/b" ||
		all[1].Domain != "example.com" || all[1].HostOnly || all[1].SameSite != "Lax" || all[1].Expires.IsZero() {
		t.Fatalf("%+v", all)
	}
	s.SetCookies(u, []*http.Cookie{{Name: "dom", Domain: "example.com", Path: "/", MaxAge: -1}})
	if len(s.AllCookies()) != 1 {
		t.Fatalf("%+v", s.AllCookies())
	}
	// the jar's cookies go out with the session's requests, and the server's come back
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "srv", Value: "s", Path: "/"})
		_, _ = io.WriteString(w, r.Header.Get("Cookie"))
	}))
	defer srv.Close()
	su, _ := url.Parse(srv.URL)
	s.SetCookies(su, []*http.Cookie{{Name: "mine", Value: "m"}})
	body, err := getBody(t, s, srv.URL+"/")
	if err != nil || body != "mine=m" {
		t.Fatalf("%q %v", body, err)
	}
	if got := names(s.Cookies(su)); got != "mine=m; srv=s" {
		t.Fatalf("%s", got)
	}
}

func TestCookieFiles(t *testing.T) {
	dir := t.TempDir()
	s := cookieSession(t)
	exp := time.Unix(1893456000, 500000000)
	for _, c := range []Cookie{
		{Name: "a", Value: "1", Domain: "example.com", Path: "/", Expires: exp, Secure: true, SameSite: "Lax"},
		{Name: "h", Value: "x y", Domain: "www.example.com", HostOnly: true, HTTPOnly: true},
		{Name: "ip", Value: "3", Domain: "127.0.0.1"},
		{Name: "nodomain", Value: "4"},
		{Name: "expired", Value: "5", Domain: "example.com", Expires: time.Unix(100, 0)},
	} {
		if err := s.SetCookie(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"c.json", "c.txt"} {
		path := filepath.Join(dir, name)
		if err := s.SaveCookies(path); err != nil {
			t.Fatal(err)
		}
		loaded := cookieSession(t)
		if err := loaded.LoadCookies(path); err != nil {
			t.Fatal(err)
		}
		want := s.AllCookies()[:4]
		if name == "c.txt" { // no domainless cookie, no SameSite, whole seconds
			want = want[:3]
			want[0].SameSite, want[0].Expires = "", time.Unix(exp.Unix(), 0)
		}
		if got := loaded.AllCookies(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	text, _ := os.ReadFile(filepath.Join(dir, "c.txt"))
	if !strings.Contains(string(text), ".example.com\tTRUE\t/\tTRUE\t1893456000\ta\t1\n#HttpOnly_www.example.com\tFALSE\t/\tFALSE\t0\th\tx y\n127.0.0.1\tTRUE\t") {
		t.Fatalf("%s", text)
	}
	// the export formats of other tools
	files := map[string]string{
		"editor.json": `[{"name":"e","value":"1","domain":".example.com","expirationDate":"1893456000000",` +
			`"sameSite":"no_restriction","includeSubdomains":false,"HttpOnly":"true"}]`,
		"playwright.json": `{"cookies":[{"name":"p","value":"2","domain":"example.com","path":"/x","expires":-1,` +
			`"httpOnly":false,"secure":true,"sameSite":"Strict"}],"origins":[]}`,
		"object.json": `{"z":"1","b":2}`,
		"curl.txt":    "# comment\n\n#HttpOnly_.example.com TRUE / FALSE 0 sp ace d\r\nexample.com\tFALSE\t/\tFALSE\t1893456000\tsix\n",
	}
	want := map[string]string{
		"editor.json":     "e=1 example.com host=true exp=1893456000 site=None http=true",
		"playwright.json": "p=2 example.com host=false exp=0 site=Strict http=false",
		"object.json":     "z=1  host=false exp=0 site= http=false|b=2  host=false exp=0 site= http=false",
		"curl.txt":        "sp=ace d example.com host=false exp=0 site= http=true|six= example.com host=true exp=1893456000 site= http=false",
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		_ = os.WriteFile(path, []byte(content), 0o600)
		loaded := cookieSession(t)
		if err := loaded.LoadCookies(path); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, c := range loaded.AllCookies() {
			got = append(got, c.Name+"="+c.Value+" "+c.Domain+" host="+fmtBool(c.HostOnly)+" exp="+
				fmtUnix(c.Expires)+" site="+c.SameSite+" http="+fmtBool(c.HTTPOnly))
		}
		if strings.Join(got, "|") != want[name] {
			t.Errorf("%s: %s", name, strings.Join(got, "|"))
		}
	}
	for content, msg := range map[string]string{
		"a\tb\n":                               "line 1: not a Netscape cookie line",
		"example.com\tTRUE\t/\tFALSE\tx\ta\tb": "line 1: expires must be a Unix time, got 'x'",
		`[{"value":"1"}]`:                      "cookie without a name",
		`[{"name":"a","domain":"a b"}]`:        "the cookie 'a': the cookie domain 'a b' is not a host name",
	} {
		path := filepath.Join(dir, "bad")
		_ = os.WriteFile(path, []byte(content), 0o600)
		if err := cookieSession(t).LoadCookies(path); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v", content, err)
		}
	}
}

func fmtBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func fmtUnix(t time.Time) string {
	if t.IsZero() {
		return "0"
	}
	return strconv.FormatInt(t.Unix(), 10)
}

// TestCookieFilesFromPython reads the files that tests/test_go_package.py writes with
// the Python package (TAMAMO_COOKIE_DIR): each *.in file loaded must give the cookies
// of its *.want (Python's export of the same file), and is saved back as *.go.json and
// *.go.txt for Python to read.
func TestCookieFilesFromPython(t *testing.T) {
	dir := os.Getenv("TAMAMO_COOKIE_DIR")
	if dir == "" {
		t.Skip("TAMAMO_COOKIE_DIR is not set (tests/test_go_package.py sets it)")
	}
	inputs, _ := filepath.Glob(filepath.Join(dir, "*.in.*"))
	if len(inputs) == 0 {
		t.Fatal("no input files")
	}
	for _, in := range inputs {
		base := strings.SplitN(filepath.Base(in), ".in.", 2)[0]
		// the format follows the extension in Go as in Python, so the file keeps it
		s := cookieSession(t)
		if err := s.LoadCookies(in); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		wantData, err := os.ReadFile(filepath.Join(dir, base+".want.json"))
		if err != nil {
			t.Fatal(err)
		}
		var want, got []map[string]any
		_ = json.Unmarshal(wantData, &want)
		gotData, _ := s.exportJSON()
		_ = json.Unmarshal(gotData, &got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", base, gotData, wantData)
		}
		for _, ext := range []string{".go.json", ".go.txt"} {
			if err := s.SaveCookies(filepath.Join(dir, base+ext)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestSetCookiesPublicSuffix: SetCookies refuses a domain cookie for a public suffix,
// as the engine refuses one from a response; the suffix host itself keeps it host-only.
func TestSetCookiesPublicSuffix(t *testing.T) {
	s := cookieSession(t)
	for _, c := range []struct{ from, domain, victim string }{
		{"http://evil.co.uk/", "co.uk", "http://bank.co.uk/"},
		{"http://evil.com/", "com", "http://bank.com/"},
		{"https://evil.github.io/", ".github.io", "https://bank.github.io/"},
	} {
		u, _ := url.Parse(c.from)
		s.SetCookies(u, []*http.Cookie{{Name: "super", Value: "x", Domain: c.domain}})
		v, _ := url.Parse(c.victim)
		if got := s.Cookies(v); len(got) != 0 {
			t.Errorf("Domain=%s from %s reaches %s: %v", c.domain, c.from, c.victim, names(got))
		}
	}
	if all := s.AllCookies(); len(all) != 0 {
		t.Fatalf("%+v", all)
	}
	// the suffix host itself: host-only
	u, _ := url.Parse("http://github.io/")
	s.SetCookies(u, []*http.Cookie{{Name: "own", Value: "1", Domain: "github.io"}})
	if all := s.AllCookies(); len(all) != 1 || all[0].Domain != "github.io" || !all[0].HostOnly {
		t.Fatalf("%+v", all)
	}
	// a registrable domain is still a domain cookie; Domain with a trailing dot is refused
	u, _ = url.Parse("https://www.bank.co.uk/x/y")
	s.SetCookies(u, []*http.Cookie{{Name: "dom", Value: "2", Domain: "bank.co.uk", Path: "/", Secure: true},
		{Name: "dot", Value: "3", Domain: "bank.co.uk."}})
	v, _ := url.Parse("https://api.bank.co.uk/")
	if got := names(s.Cookies(v)); got != "dom=2" {
		t.Fatalf("%q", got)
	}
	// Secure: never over http://
	v, _ = url.Parse("http://api.bank.co.uk/")
	if got := s.Cookies(v); len(got) != 0 {
		t.Fatalf("%v", names(got))
	}
}

// TestClientWithSessionJar: http.Client{Transport: s, Jar: s} sends each cookie once
// and does not store a response's cookies a second time (under the first URL after a
// redirect to another host).
func TestClientWithSessionJar(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "there", Value: "t"})
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path+" "+strings.Join(r.Header.Values("Cookie"), "|"))
		mu.Unlock()
		switch r.URL.Path {
		case "/set":
			http.SetCookie(w, &http.Cookie{Name: "a", Value: "1"})
		case "/away": // to another host (localhost vs 127.0.0.1), which sets its own cookie
			http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	s := cookieSession(t)
	c := &http.Client{Transport: s, Jar: s}
	get := func(path string, cookie string) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	get("/set", "")
	get("/x", "")
	get("/y", "mine=m") // the caller's own cookie stays, the jar's goes out once
	get("/away", "")
	mu.Lock()
	got := strings.Join(seen, ", ")
	mu.Unlock()
	if want := "/set , /x a=1, /y mine=m; a=1, /away a=1"; got != want {
		t.Errorf("sent %q, want %q", got, want)
	}
	u, _ := url.Parse(srv.URL)
	if got := names(s.Cookies(u)); got != "a=1" {
		t.Errorf("cookies of %s: %q (a response cookie of the redirect's target stored under it?)", srv.URL, got)
	}
	o, _ := url.Parse(strings.Replace(other.URL, "127.0.0.1", "localhost", 1))
	if got := names(s.Cookies(o)); got != "there=t" {
		t.Errorf("cookies of %s: %q", o, got)
	}
	// without the client, SetCookies after a request of the session still stores
	s.SetCookies(u, []*http.Cookie{{Name: "b", Value: "2"}})
	if got := names(s.Cookies(u)); got != "a=1; b=2" {
		t.Errorf("%q", got)
	}
}
