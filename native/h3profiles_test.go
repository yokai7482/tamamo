package native

import "testing"

func TestH3ProfilesApply(t *testing.T) {
	data, err := loadH3Profiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Profiles) == 0 {
		t.Fatal("no profiles")
	}
	for name, p := range data.Profiles {
		c := data.Captures[p.Capture]
		if c == nil {
			t.Errorf("%s: capture %s missing", name, p.Capture)
			continue
		}
		base := resolveProfile("chrome_133")
		hp, err := applyH3Capture(base, c, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		fp := hp.GetHTTP3Fingerprint()
		if fp == nil || fp.QUIC == nil || fp.QUIC.ClientHello == nil {
			t.Errorf("%s: no fingerprint", name)
			continue
		}
		if _, err := fp.QUIC.ClientHello(); err != nil {
			t.Errorf("%s: client hello: %v", name, err)
		}
	}
	if resolveProfile("chrome_144").GetHTTP3Fingerprint() == nil {
		t.Error("chrome_144 has no HTTP/3 fingerprint")
	}
}

func TestNegotiableVersions(t *testing.T) {
	v1, v2, grease := "\x00\x00\x00\x01", "\x6b\x33\x43\xcf", "\xfa\x3a\x9a\xea"
	got := string(negotiableVersions([]byte(v1 + grease + v2 + v1)))
	if got != v1+grease+v1 {
		t.Fatalf("got %x", got)
	}
	if got := string(negotiableVersions([]byte(v1 + v1 + "\x0a\x0a\x0a\x0a"))); got != v1+v1+"\x0a\x0a\x0a\x0a" {
		t.Fatalf("got %x", got)
	}
}
