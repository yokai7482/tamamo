package main

// Chromium ClientHello corrections from the Android emulator captures of Chrome 109 to
// 133 (tamamo-notes/android-captures-analysis.md, section 3):
//
//   - Chromium permutes the extensions from version 110 on: Chrome 109 sends a fixed
//     order, Chrome 113 a permuted one (permutesExtensions).
//   - Over TCP, Chrome 133 offers h2 and http/1.1 in ALPN and ALPS for h2 only; h3 is
//     a QUIC protocol. Upstream's Chrome_133 lists h3 in both (TCP JA4
//     t13d1516h3_... instead of Chrome's t13d1516h2_8daaf6152771_d8a2da3f94cd).
//   - BoringSSL pads a ClientHello of 256 to 511 bytes to 512 (RFC 7685). Without a
//     post-quantum key share, a Chrome 120 hello falls in that range with the smallest
//     GREASE ECH payloads: 2 of 8 hellos on the Android 12L emulator had the padding
//     extension (17 extensions). Upstream's Chrome_120 has none.
//   - Chrome 124 on Android has no X25519Kyber768 key share (groups GREASE, X25519,
//     P-256, P-384, on TCP and QUIC, Android 15 emulator), so it pads like Chrome 120.
//     tamamo selects it as chrome_124_android for chrome_124 with client_os="android".
//
// (Not chrome_android.go: the _android suffix would limit the file to GOOS=android.)

import (
	"math"
	"strconv"
	"strings"

	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

// permutesExtensions: random_tls_extension_order applies to this profile
func permutesExtensions(identifier string) bool {
	return shufflesExtensions(identifier) && chromiumMajor(identifier) >= 110
}

// chromiumMajor: the Chromium milestone of a Chromium identifier; one without a
// number (edge_latest) is current
func chromiumMajor(identifier string) int {
	switch identifier {
	case "opera_89":
		return 103
	case "opera_90":
		return 104
	case "opera_91":
		return 105
	}
	if parts := strings.Split(identifier, "_"); len(parts) >= 2 {
		if n, err := strconv.Atoi(parts[1]); err == nil {
			return n
		}
	}
	return math.MaxInt32
}

// chromeVariant: a profile built from another one with a ClientHello change
type chromeVariant struct {
	base string
	tcp  func(*tls.ClientHelloSpec) // the TCP hello
	quic func(*tls.ClientHelloSpec) // the QUIC hello (the base's h3 capture)
}

var chromeVariants = map[string]chromeVariant{
	"chrome_124_android": {base: "chrome_124",
		tcp:  func(s *tls.ClientHelloSpec) { dropGroup(s, tls.X25519Kyber768Draft00); addBoringPadding(s) },
		quic: func(s *tls.ClientHelloSpec) { dropGroup(s, tls.X25519Kyber768Draft00) }},
}

// tcpHelloFixes: changes to the TCP hello of an upstream profile
var tcpHelloFixes = map[string]func(*tls.ClientHelloSpec){
	"chrome_120": addBoringPadding,
	// Chrome 69 on Android 7 to 9: a TLS 1.2 hello of 205 bytes with an empty session
	// ID, padded to 512 bytes and with a 32-byte session ID when it carries a session
	// ticket (the captured hello is a fresh one, without padding)
	"chrome_69_android": func(s *tls.ClientHelloSpec) { addBoringPadding(s); s.EmptySessionIDWithoutTicket = true },
	"chrome_133":        tcpALPN,
	"chrome_133_PSK":    tcpALPN,
	// Safari 18 signs with no ecdsa_sha1: the iOS 18.5 and 18.6 Simulator and macOS 15
	// send safari_ios_18_5's hello, which upstream's safari_ios_18_0 is but for 0x0203
	"safari_ios_18_0": func(s *tls.ClientHelloSpec) { dropSignatureScheme(s, tls.ECDSAWithSHA1) },
}

// dropSignatureScheme: the signature_algorithms extension without scheme
func dropSignatureScheme(s *tls.ClientHelloSpec, scheme tls.SignatureScheme) {
	for _, e := range s.Extensions {
		if x, ok := e.(*tls.SignatureAlgorithmsExtension); ok {
			kept := x.SupportedSignatureAlgorithms[:0:0]
			for _, a := range x.SupportedSignatureAlgorithms {
				if a != scheme {
					kept = append(kept, a)
				}
			}
			x.SupportedSignatureAlgorithms = kept
		}
	}
}

// chromeVariantProfile: the profile of a chromeVariants name, ok false for other names
func chromeVariantProfile(name string) (profiles.ClientProfile, bool) {
	v, ok := chromeVariants[name]
	if !ok {
		return profiles.ClientProfile{}, false
	}
	base, ok := profiles.MappedTLSClients[v.base]
	if !ok {
		return profiles.ClientProfile{}, false
	}
	return withSpecFix(base, v.tcp), true
}

// h3CaptureName: the h3profiles.json profile whose capture a profile uses
func h3CaptureName(name string) string {
	if v, ok := chromeVariants[name]; ok {
		return v.base
	}
	return name
}

// quicHelloFix: the change to the captured QUIC hello of a profile, nil for none
func quicHelloFix(name string) func(*tls.ClientHelloSpec) {
	var fixes []func(*tls.ClientHelloSpec)
	if data, err := loadH3Profiles(); err == nil {
		if e, ok := data.Profiles[h3CaptureName(name)]; ok && e.ALPSCodepoint == 17613 {
			fixes = append(fixes, newALPSCodepoint)
		}
	}
	if v, ok := chromeVariants[name]; ok && v.quic != nil {
		fixes = append(fixes, v.quic)
	}
	if len(fixes) == 0 {
		return nil
	}
	return func(s *tls.ClientHelloSpec) {
		for _, f := range fixes {
			f(s)
		}
	}
}

// withSpecFix: p with fix applied to every ClientHelloSpec it builds
func withSpecFix(p profiles.ClientProfile, fix func(*tls.ClientHelloSpec)) profiles.ClientProfile {
	id := p.GetClientHelloId()
	orig := id.SpecFactory
	if orig == nil || fix == nil {
		return p
	}
	id.SpecFactory = func() (tls.ClientHelloSpec, error) {
		s, err := orig()
		if err == nil {
			fix(&s)
		}
		return s, err
	}
	q := profiles.NewClientProfile(id, p.GetSettings(), p.GetSettingsOrder(), p.GetPseudoHeaderOrder(),
		p.GetConnectionFlow(), p.GetPriorities(), p.GetHeaderPriority(), p.GetStreamID(), p.GetAllowHTTP(),
		p.GetHttp3Settings(), p.GetHttp3SettingsOrder(), p.GetHttp3PriorityParam(), p.GetHttp3PseudoHeaderOrder(),
		p.GetHttp3SendGreaseFrames())
	if fp := p.GetHTTP3Fingerprint(); fp != nil {
		q = q.WithHTTP3Fingerprint(fp)
	}
	return q
}

func withoutProtocol(list []string, proto string) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		if p != proto {
			out = append(out, p)
		}
	}
	return out
}

// tcpALPN: no h3 in the ALPN and ALPS lists of a TCP hello
func tcpALPN(spec *tls.ClientHelloSpec) {
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case *tls.ALPNExtension:
			x.AlpnProtocols = withoutProtocol(x.AlpnProtocols, "h3")
		case *tls.ApplicationSettingsExtension:
			x.SupportedProtocols = withoutProtocol(x.SupportedProtocols, "h3")
		case *tls.ApplicationSettingsExtensionNew:
			x.SupportedProtocols = withoutProtocol(x.SupportedProtocols, "h3")
		}
	}
}

// newALPSCodepoint: ALPS under the new codepoint (17613). Chrome 133 switched to it
// through a field trial: on the Android 16 emulator, the first launch (no trial seed
// yet) used 17513 over TCP and QUIC, every later one 17613 over both.
func newALPSCodepoint(spec *tls.ClientHelloSpec) {
	for i, e := range spec.Extensions {
		if x, ok := e.(*tls.ApplicationSettingsExtension); ok {
			spec.Extensions[i] = &tls.ApplicationSettingsExtensionNew{SupportedProtocols: x.SupportedProtocols}
		}
	}
}

// dropGroup: group leaves supported_groups and key_share
func dropGroup(spec *tls.ClientHelloSpec, group tls.CurveID) {
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case *tls.SupportedCurvesExtension:
			kept := make([]tls.CurveID, 0, len(x.Curves))
			for _, c := range x.Curves {
				if c != group {
					kept = append(kept, c)
				}
			}
			x.Curves = kept
		case *tls.KeyShareExtension:
			kept := make([]tls.KeyShare, 0, len(x.KeyShares))
			for _, k := range x.KeyShares {
				if k.Group != group {
					kept = append(kept, k)
				}
			}
			x.KeyShares = kept
		}
	}
}

// addBoringPadding: BoringSSL's padding extension, after the last GREASE extension and
// before pre_shared_key (BoringSSL writes it last but for the PSK)
func addBoringPadding(spec *tls.ClientHelloSpec) {
	for _, e := range spec.Extensions {
		if _, ok := e.(*tls.UtlsPaddingExtension); ok {
			return
		}
	}
	pad := &tls.UtlsPaddingExtension{GetPaddingLen: tls.BoringPaddingStyle}
	n := len(spec.Extensions)
	if n > 0 {
		if _, ok := spec.Extensions[n-1].(tls.PreSharedKeyExtension); ok {
			spec.Extensions = append(spec.Extensions[:n-1], pad, spec.Extensions[n-1])
			return
		}
	}
	spec.Extensions = append(spec.Extensions, pad)
}
