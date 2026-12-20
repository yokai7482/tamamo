package native

import (
	"fmt"
	"testing"

	http2 "github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// Every entry of chrome_hellos.json parses (resolveProfile would fall back to another
// profile otherwise) and has a uTLS type for every captured extension but trust_anchors.
func TestChromeProfilesResolve(t *testing.T) {
	data, err := loadChromeHellos()
	if err != nil {
		t.Fatal(err)
	}
	for name, entry := range data.Profiles {
		p, ok, err := chromeProfileFor(name)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", name, ok, err)
		}
		if got := resolveProfile(name).GetClientHelloId().Version; got != entry.Capture {
			t.Errorf("%s: resolves to hello %q, want the capture %q", name, got, entry.Capture)
		}
		if err := capturedProfileError(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// HTTP/2 is the base profile's, or the capture's (h2_from_capture) with the base's priorities
		base := resolveProfile(entry.Base)
		r := resolveProfile(name)
		want := fmt.Sprint(base.GetSettings(), base.GetSettingsOrder(), base.GetPseudoHeaderOrder(), base.GetConnectionFlow())
		if entry.H2FromCapture {
			settings, order, pseudo, flow, err := akamaiH2(data.Captures[entry.Capture].Akamai)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			want = fmt.Sprint(settings, order, pseudo, flow)
		}
		if fmt.Sprint(r.GetSettings(), r.GetSettingsOrder(), r.GetPseudoHeaderOrder(), r.GetConnectionFlow()) != want ||
			fmt.Sprint(r.GetPriorities()) != fmt.Sprint(base.GetPriorities()) {
			t.Errorf("%s: HTTP/2 differs from %s", name, entry.Base)
		}
		spec, err := p.GetClientHelloSpec()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		psk := false
		for _, e := range spec.Extensions {
			switch x := e.(type) {
			case *tls.GenericExtension:
				if x.Id != 0xca34 {
					t.Errorf("%s: extension %#04x has no uTLS type", name, x.Id)
				}
			case *tls.UtlsPreSharedKeyExtension:
				psk = true
			}
		}
		if psk != entry.PSK {
			t.Errorf("%s: pre_shared_key offered %v, want %v", name, psk, entry.PSK)
		}
	}
}

func TestCapturedProfileErrorIsNilForOtherProfiles(t *testing.T) {
	for _, name := range []string{"chrome_152", "safari_ios_26_7", "okhttp4_android_13", "no_such_profile"} {
		if err := capturedProfileError(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAkamaiH2(t *testing.T) {
	settings, order, pseudo, flow, err := akamaiH2("1:65536;3:1000;4:6291456;6:262144|15663105|0|m,a,s,p")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprint(map[http2.SettingID]uint32{http2.SettingHeaderTableSize: 65536, http2.SettingMaxConcurrentStreams: 1000,
		http2.SettingInitialWindowSize: 6291456, http2.SettingMaxHeaderListSize: 262144},
		[]http2.SettingID{http2.SettingHeaderTableSize, http2.SettingMaxConcurrentStreams, http2.SettingInitialWindowSize,
			http2.SettingMaxHeaderListSize}, []string{":method", ":authority", ":scheme", ":path"}, uint32(15663105))
	if got := fmt.Sprint(settings, order, pseudo, flow); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	for _, bad := range []string{"1:65536|15663105|0", "1:65536;1:4096|15663105|0|m,a,s,p", "1:x|15663105|0|m,a,s,p",
		"1:65536|-1|0|m,a,s,p", "1:65536|15663105|3:0:0:201|m,a,s,p", "1:65536|15663105|0|m,a,x,p"} {
		if _, _, _, _, err := akamaiH2(bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}
