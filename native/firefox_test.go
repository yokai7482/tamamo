package native

import (
	"encoding/hex"
	"testing"

	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// Every entry of firefox_hellos.json parses and replaces its profile's TLS layer.
func TestFirefoxProfilesResolve(t *testing.T) {
	data, err := loadFirefoxHellos()
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Profiles) == 0 {
		t.Fatal("no profiles")
	}
	for name, entry := range data.Profiles {
		p, ok, err := firefoxProfileFor(name)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
		if got := resolveProfile(name).GetClientHelloId().Version; got != entry.Capture {
			t.Errorf("%s: resolves to hello %q, want the capture %q", name, got, entry.Capture)
		}
		spec, err := p.GetClientHelloSpec()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, _ := hex.DecodeString(data.Captures[entry.Capture].ClientHello)
		var want tls.ClientHelloSpec
		if err := want.FromRaw(raw); err != nil {
			t.Fatal(err)
		}
		if len(spec.CipherSuites) != len(want.CipherSuites) {
			t.Errorf("%s: %d cipher suites, the capture has %d", name, len(spec.CipherSuites), len(want.CipherSuites))
		}
		psk := false
		for _, e := range spec.Extensions {
			if _, ok := e.(*tls.UtlsPreSharedKeyExtension); ok {
				psk = true
			}
		}
		if psk != entry.PSK {
			t.Errorf("%s: pre_shared_key offered %v, want %v", name, psk, entry.PSK)
		}
	}
}

// A spec is never shared: uTLS writes into extension objects while it builds a hello.
func TestFirefoxSpecIsFreshEachTime(t *testing.T) {
	p, ok, err := firefoxProfileFor("firefox_159")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	a, _ := p.GetClientHelloSpec()
	b, _ := p.GetClientHelloSpec()
	if &a.Extensions[0] == &b.Extensions[0] || a.Extensions[0] == b.Extensions[0] {
		t.Fatal("two handshakes share extension objects")
	}
}
