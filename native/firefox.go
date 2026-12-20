package native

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
	"strconv"
	"strings"
	"sync"

	http2 "github.com/yokai7482/tamamo/native/third_party/fhttp/http2"
	"github.com/yokai7482/tamamo/native/third_party/tls-client/profiles"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
	"github.com/yokai7482/tamamo/native/third_party/utls/dicttls"
)

//go:embed firefox_hellos.json
var firefoxHellosJSON []byte

type firefoxCapture struct {
	// the first ClientHello of a fresh profile, as a TLS record (hex)
	ClientHello string `json:"client_hello"`
	// AEADs seen in the GREASE ECH extension (NSS picks one per connection)
	ECHAEADs []uint16 `json:"ech_aeads"`
	// the HTTP/2 fingerprint of the capture (Akamai format)
	Akamai string `json:"akamai"`
}

type firefoxProfile struct {
	Capture string `json:"capture"`
	// base profile for HTTP/2 and HTTP/3 (default: the profile of the same name)
	Base string `json:"base"`
	// offer TLS 1.3 resumption with pre_shared_key (the upstream _PSK profiles)
	PSK bool `json:"psk"`
	// HTTP/2 SETTINGS, connection window and pseudo-header order from the capture's
	// Akamai fingerprint instead of the base profile (the priority stays the base's)
	H2FromCapture bool `json:"h2_from_capture"`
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
		func(raw []byte, c *firefoxCapture, psk bool) (tls.ClientHelloSpec, error) {
			return firefoxSpec(raw, c.ECHAEADs, psk)
		})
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
	settings, order, pseudo, flow := base.GetSettings(), base.GetSettingsOrder(), base.GetPseudoHeaderOrder(), base.GetConnectionFlow()
	if p.H2FromCapture {
		if settings, order, pseudo, flow, err = akamaiH2(c.Akamai); err != nil {
			return profiles.ClientProfile{}, false, fmt.Errorf("%s hellos: %s: %w", kind, name, err)
		}
	}
	return profiles.NewClientProfile(id, settings, order, pseudo,
		flow, base.GetPriorities(), base.GetHeaderPriority(), base.GetStreamID(),
		base.GetAllowHTTP(), base.GetHttp3Settings(), base.GetHttp3SettingsOrder(), base.GetHttp3PriorityParam(),
		base.GetHttp3PseudoHeaderOrder(), base.GetHttp3SendGreaseFrames()), true, nil
}

// akamaiH2: the SETTINGS (values and order), connection window and pseudo-header order
// of an Akamai HTTP/2 fingerprint ("1:65536;3:1000|15663105|0|m,a,s,p"); one without
// PRIORITY frames (third field "0"), which the profile cannot take from it
func akamaiH2(fp string) (map[http2.SettingID]uint32, []http2.SettingID, []string, uint32, error) {
	parts := strings.Split(fp, "|")
	if len(parts) != 4 {
		return nil, nil, nil, 0, fmt.Errorf("akamai fingerprint %q: want 4 fields", fp)
	}
	if parts[2] != "0" {
		return nil, nil, nil, 0, fmt.Errorf("akamai fingerprint %q: PRIORITY frames are not supported", fp)
	}
	settings := map[http2.SettingID]uint32{}
	var order []http2.SettingID
	for _, kv := range strings.Split(parts[0], ";") {
		k, v, ok := strings.Cut(kv, ":")
		id, err1 := strconv.ParseUint(k, 10, 16)
		val, err2 := strconv.ParseUint(v, 10, 32)
		if _, dup := settings[http2.SettingID(id)]; !ok || err1 != nil || err2 != nil || dup {
			return nil, nil, nil, 0, fmt.Errorf("akamai fingerprint %q: setting %q", fp, kv)
		}
		settings[http2.SettingID(id)] = uint32(val)
		order = append(order, http2.SettingID(id))
	}
	flow, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("akamai fingerprint %q: window %q", fp, parts[1])
	}
	names := map[string]string{"m": ":method", "a": ":authority", "s": ":scheme", "p": ":path"}
	var pseudo []string
	for _, c := range strings.Split(parts[3], ",") {
		n, ok := names[c]
		if !ok || len(pseudo) == 4 {
			return nil, nil, nil, 0, fmt.Errorf("akamai fingerprint %q: pseudo-header %q", fp, c)
		}
		pseudo = append(pseudo, n)
	}
	return settings, order, pseudo, uint32(flow), nil
}
