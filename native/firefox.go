package main

// Firefox ClientHellos captured from stock release builds (native/firefox_hellos.json,
// written by scripts/browser_hellos.py). The TLS layer of every firefox_* profile is
// rebuilt from the capture of its version, so the cipher suites, extensions, groups and
// their parameters are the browser's own, byte for byte. The HTTP/2 and HTTP/3 layers
// come from the base profile, which the captures confirm.

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
	"github.com/bogdanfinn/utls/dicttls"
)

//go:embed firefox_hellos.json
var firefoxHellosJSON []byte

type firefoxCapture struct {
	// the first ClientHello of a fresh profile, as a TLS record (hex)
	ClientHello string `json:"client_hello"`
	// AEADs seen in the GREASE ECH extension (NSS picks one per connection)
	ECHAEADs []uint16 `json:"ech_aeads"`
}

type firefoxProfile struct {
	Capture string `json:"capture"`
	// base profile for HTTP/2 and HTTP/3 (default: the profile of the same name)
	Base string `json:"base"`
	// offer TLS 1.3 resumption with pre_shared_key (the upstream _PSK profiles)
	PSK bool `json:"psk"`
}

type firefoxHellos struct {
	Captures map[string]*firefoxCapture `json:"captures"`
	Profiles map[string]firefoxProfile  `json:"profiles"`
}

var (
	firefoxOnce sync.Once
	firefoxData firefoxHellos
	firefoxErr  error
)

func loadFirefoxHellos() (*firefoxHellos, error) {
	firefoxOnce.Do(func() { firefoxErr = json.Unmarshal(firefoxHellosJSON, &firefoxData) })
	return &firefoxData, firefoxErr
}

// firefoxSpec parses a captured ClientHello into a fresh spec. It is called for
// every handshake: uTLS mutates extension objects (key shares, padding, the GREASE
// ECH payload) while it builds a hello, so a spec is never shared between two.
func firefoxSpec(raw []byte, aeads []uint16, psk bool) (tls.ClientHelloSpec, error) {
	var spec tls.ClientHelloSpec
	if err := spec.FromRaw(raw); err != nil {
		return spec, err
	}
	for i, e := range spec.Extensions {
		switch x := e.(type) {
		case *tls.UtlsPaddingExtension:
			// NSS pads a hello of 256-511 bytes to 512 (the F5 workaround), which is
			// BoringSSL's rule too; FromRaw would pad to the captured length instead
			x.GetPaddingLen = tls.BoringPaddingStyle
		case *tls.SessionTicketExtension:
			// left out when the hello resumes a TLS 1.3 session (Firefox 162 captures)
			spec.Extensions[i] = &tls.NSSSessionTicketExtension{}
		case *tls.GREASEEncryptedClientHelloExtension:
			if len(aeads) > 0 {
				suites := make([]tls.HPKESymmetricCipherSuite, 0, len(aeads))
				for _, a := range aeads {
					suites = append(suites, tls.HPKESymmetricCipherSuite{KdfId: dicttls.HKDF_SHA256, AeadId: a})
				}
				x.CandidateCipherSuites = suites
			}
			// the payload grows with the ticket, as NSS's does
			spec.Extensions[i] = &tls.NSSGREASEEncryptedClientHelloExtension{GREASEEncryptedClientHelloExtension: x}
		}
	}
	if psk {
		// pre_shared_key must be the last extension; it is left out of a hello
		// that has no ticket to resume, so a first connection looks the same
		spec.Extensions = append(spec.Extensions, &tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true})
	}
	return spec, nil
}

// firefoxProfileFor returns the profile rebuilt from a capture, false when the
// name has no capture.
func firefoxProfileFor(name string) (profiles.ClientProfile, bool, error) {
	data, err := loadFirefoxHellos()
	if err != nil {
		return profiles.ClientProfile{}, false, fmt.Errorf("firefox hellos: %w", err)
	}
	return capturedProfile("firefox", "Firefox", data, name,
		func(raw []byte, c *firefoxCapture, psk bool) (tls.ClientHelloSpec, error) { return firefoxSpec(raw, c.ECHAEADs, psk) })
}

// capturedProfile builds the profile of a name from a capture file (firefox_hellos.json,
// chrome_hellos.json): the TLS layer from the captured hello, rebuilt by spec for every
// handshake, and HTTP/2 and HTTP/3 from the base profile. false when the name is not in
// the file.
func capturedProfile(kind, client string, data *firefoxHellos, name string,
	spec func(raw []byte, c *firefoxCapture, psk bool) (tls.ClientHelloSpec, error)) (profiles.ClientProfile, bool, error) {
	p, ok := data.Profiles[name]
	if !ok {
		return profiles.ClientProfile{}, false, nil
	}
	c := data.Captures[p.Capture]
	if c == nil {
		return profiles.ClientProfile{}, false, fmt.Errorf("%s hellos: %s: no capture %q", kind, name, p.Capture)
	}
	raw, err := hex.DecodeString(c.ClientHello)
	if err != nil {
		return profiles.ClientProfile{}, false, fmt.Errorf("%s hellos: %s: %w", kind, name, err)
	}
	if _, err := spec(raw, c, p.PSK); err != nil {
		return profiles.ClientProfile{}, false, fmt.Errorf("%s hellos: %s: %w", kind, name, err)
	}
	baseName := p.Base
	if baseName == "" {
		baseName = name
	}
	base, ok := profiles.MappedTLSClients[baseName]
	if !ok {
		return profiles.ClientProfile{}, false, fmt.Errorf("%s hellos: %s: unknown base profile %q", kind, name, baseName)
	}
	psk := p.PSK
	id := tls.ClientHelloID{
		Client: client, Version: p.Capture,
		SpecFactory: func() (tls.ClientHelloSpec, error) { return spec(raw, c, psk) },
	}
	return profiles.NewClientProfile(id, base.GetSettings(), base.GetSettingsOrder(), base.GetPseudoHeaderOrder(),
		base.GetConnectionFlow(), base.GetPriorities(), base.GetHeaderPriority(), base.GetStreamID(),
		base.GetAllowHTTP(), base.GetHttp3Settings(), base.GetHttp3SettingsOrder(), base.GetHttp3PriorityParam(),
		base.GetHttp3PseudoHeaderOrder(), base.GetHttp3SendGreaseFrames()), true, nil
}
