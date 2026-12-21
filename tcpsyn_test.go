package tamamo

import (
	"errors"
	"net/http"
	"runtime"
	"strings"
	"testing"
)

// TestTCPSynOption: WithTCPSyn's values and refusals, as tamamo._tcpSyn checks them.
func TestTCPSynOption(t *testing.T) {
	var e *Error
	// "" is a value, as in Python and Node.js, not the option left out: refused on any OS
	_, err := NewSession(WithProfile("chrome_160"), WithTCPSyn(""))
	if !errors.As(err, &e) || e.Kind != "session_configuration" ||
		!strings.Contains(e.Message, `tcp_syn must be 'profile', one of android, ios, linux, macos, windows, or None; got ""`) {
		t.Fatalf("WithTCPSyn(\"\"): %v", err)
	}
	if runtime.GOOS != "windows" {
		_, err := NewSession(WithProfile("chrome_160"), WithTCPSyn("windows"))
		if !errors.As(err, &e) || e.Kind != "session_configuration" || !strings.Contains(e.Message, "Windows only") {
			t.Fatalf("%v", err)
		}
		return
	}
	for _, c := range []struct{ profile, value, want string }{
		{"chrome_160", "profile", "windows"},
		{"safari_ios_26_0", "Profile", "ios"},
		{"chrome_160", " LINUX ", "linux"},
		{"chrome_160", "\tMacOS\r\n", "macos"},
		{"okhttp4_android_13", "profile", "android"},
		{"chrome_160", "-", ""}, // "-": no WithTCPSyn
	} {
		opts := []Option{WithProfile(c.profile), WithTrustEnv(false)}
		if c.value != "-" {
			opts = append(opts, WithTCPSyn(c.value))
		}
		s, err := NewSession(opts...)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		req, _ := http.NewRequest("GET", "https://tamamo.test/", nil)
		plan, err := s.buildRequest(req, nil, s.timeouts, requestBody{}, "x")
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		got, has := plan.payload["tcpSyn"]
		if c.want == "" && has || c.want != "" && got != c.want {
			t.Fatalf("%+v: payload tcpSyn %v (%v)", c, got, has)
		}
		_ = s.Close()
	}
	for _, c := range []struct {
		opts []Option
		msg  string
	}{
		{[]Option{WithTCPSyn("bsd")}, "tcp_syn must be 'profile', one of android, ios, linux, macos, windows"},
		{[]Option{WithTCPSyn(" ")}, "tcp_syn must be 'profile', one of"},
		// Python and Node.js refuse these too: only space, tab, CR and LF are trimmed and
		// only A-Z lowered (strings.ToLower would make U+0130 an "i")
		{[]Option{WithTCPSyn("WİNDOWS")}, "tcp_syn must be 'profile', one of"},
		{[]Option{WithTCPSyn("\ufeffprofile")}, "tcp_syn must be 'profile', one of"},
		{[]Option{WithTCPSyn("\x1cprofile")}, "tcp_syn must be 'profile', one of"},
		{[]Option{WithTCPSyn("\u00a0linux")}, "tcp_syn must be 'profile', one of"},
		{[]Option{WithTCPSyn("windows"), WithProxy("http://127.0.0.1:9")}, "needs a direct connection"},
		{[]Option{WithJA3(CustomTLS{JA3: "771,4865,0,29,0"}), WithTCPSyn("profile")}, "tcp_syn='profile' needs a client_identifier"},
	} {
		_, err := NewSession(c.opts...)
		if !errors.As(err, &e) || e.Kind != "session_configuration" || !strings.Contains(e.Message, c.msg) {
			t.Fatalf("%q: %v", c.msg, err)
		}
	}
	// a JA3 session names the OS
	s, err := NewSession(WithJA3(CustomTLS{JA3: "771,4865,0,29,0"}), WithTCPSyn("macos"))
	if err != nil || s.tcpSyn != "macos" {
		t.Fatalf("%v %q", err, s.tcpSyn)
	}
	_ = s.Close()
}

// TestTCPSynProxyRoutes: an environment proxy is refused where it carries a request (the
// error names the variable) and in the redirect table, for the hops it would carry.
func TestTCPSynProxyRoutes(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("tcp_syn is Windows only")
	}
	s, err := NewSession(WithProfile("chrome_160"), WithTCPSyn("profile"),
		withEnviron([]string{"HTTPS_PROXY=http://127.0.0.1:9", "NO_PROXY=direct.test"}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var e *Error
	req, _ := http.NewRequest("GET", "https://tamamo.test/", nil)
	_, err = s.buildRequest(req, nil, s.timeouts, requestBody{}, "x")
	if !errors.As(err, &e) || e.Kind != "session_configuration" || !strings.Contains(e.Message, "needs a direct connection") ||
		!strings.Contains(e.Message, "the proxy comes from HTTPS_PROXY") {
		t.Fatalf("%v", err)
	}
	routes, _ := s.redirectRoutes()["routes"].(map[string]any)
	proxied, _ := routes["http://127.0.0.1:9"].(map[string]any)
	direct, _ := routes[""].(map[string]any)
	if msg, _ := proxied["error"].(string); !strings.Contains(msg, "needs a direct connection") {
		t.Fatalf("%v", routes)
	}
	if _, has := direct["error"]; direct == nil || has {
		t.Fatalf("%v", routes)
	}
}
