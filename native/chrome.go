package native

// Chrome ClientHellos captured from Chrome for Testing builds (native/chrome_hellos.json,
// written by scripts/browser_hellos.py --browser chrome). Chrome milestones newer than
// the upstream profiles take their TLS layer from the capture of their build: the cipher
// suites, extensions and their data (the trust anchors, the ALPS and certificate
// compression lists, the GREASE ECH suite) are Chrome's own. What BoringSSL draws per
// connection is drawn anew: GREASE values, key shares, the GREASE ECH payload size
// (BoringSSL's sizes), and, as for every chrome_* profile, the extension order. The
// HTTP/2 layer comes from the base profile, which the captures confirm, HTTP/3 from
// native/h3profiles.json.

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/yokai7482/tamamo/native/third_party/tls-client/profiles"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

//go:embed chrome_hellos.json
var chromeHellosJSON []byte

var (
	chromeOnce sync.Once
	chromeData firefoxHellos
	chromeErr  error
)

func loadChromeHellos() (*firefoxHellos, error) {
	chromeOnce.Do(func() { chromeErr = json.Unmarshal(chromeHellosJSON, &chromeData) })
	return &chromeData, chromeErr
}

// chromeSpec parses a captured Chrome ClientHello into a fresh spec (one per handshake,
// see firefoxSpec). GREASE in the cipher suites, extensions, groups, key shares,
// versions and signature algorithms is replaced per connection by uTLS.
func chromeSpec(raw []byte, psk bool) (tls.ClientHelloSpec, error) {
	var spec tls.ClientHelloSpec
	// blunt mimicry: the extensions uTLS has no type for (trust_anchors 0xca34) are kept
	// as they were captured
	if err := spec.FromRaw(raw, true); err != nil {
		return spec, err
	}
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case *tls.UtlsPaddingExtension:
			x.GetPaddingLen = tls.BoringPaddingStyle
		case *tls.GREASEEncryptedClientHelloExtension:
			// the captured payload has one of BoringSSL's sizes; draw one per connection
			x.CandidatePayloadLens = tls.BoringGREASEECH().CandidatePayloadLens
		}
	}
	if psk {
		// as the upstream _PSK profiles: offered when there is a ticket to resume
		spec.Extensions = append(spec.Extensions, &tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true})
	}
	return spec, nil
}

// chromeProfileFor returns the profile rebuilt from a capture, false when the name
// has no capture.
func chromeProfileFor(name string) (profiles.ClientProfile, bool, error) {
	data, err := loadChromeHellos()
	if err != nil {
		return profiles.ClientProfile{}, false, fmt.Errorf("chrome hellos: %w", err)
	}
	return capturedProfile("chrome", "Chrome", data, name,
		func(raw []byte, _ *firefoxCapture, psk bool) (tls.ClientHelloSpec, error) {
			return chromeSpec(raw, psk)
		})
}
