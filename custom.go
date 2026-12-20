package tamamo

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// The names the engine's JA3 mapper takes (tamamo/__init__.py _CURVE_NAMES,
// _VERSION_NAMES, _CERT_COMPRESSION_NAMES, _SIGALG_NAMES, _H2_SETTING_IDS).
var (
	curveNames = map[int]string{23: "P256", 24: "P384", 25: "P521", 29: "X25519", 4588: "X25519MLKEM768",
		0x6399: "X25519Kyber768", 0xFE30: "X25519Kyber512D", 0xFE31: "X25519Kyber768Old", 0xFE32: "P256Kyber768"}
	versionNames         = map[int]string{772: "1.3", 771: "1.2", 770: "1.1", 769: "1.0"}
	certCompressionNames = map[int]string{1: "zlib", 2: "brotli", 3: "zstd"}
	sigAlgNames          = []string{"PKCS1WithSHA256", "PKCS1WithSHA384", "PKCS1WithSHA512", "PSSWithSHA256",
		"PSSWithSHA384", "PSSWithSHA512", "ECDSAWithP256AndSHA256", "ECDSAWithP384AndSHA384",
		"ECDSAWithP521AndSHA512", "PKCS1WithSHA1", "ECDSAWithSHA1", "Ed25519", "SHA224_RSA", "SHA224_ECDSA"}
	h2SettingIDs = []string{"HEADER_TABLE_SIZE", "ENABLE_PUSH", "MAX_CONCURRENT_STREAMS", "INITIAL_WINDOW_SIZE",
		"MAX_FRAME_SIZE", "MAX_HEADER_LIST_SIZE", "ENABLE_CONNECT_PROTOCOL", "NO_RFC7540_PRIORITIES"}
	pseudoHeaders = []string{":method", ":authority", ":scheme", ":path"}
)

// isGrease: an RFC 8701 GREASE value.
func isGrease(v int) bool { return v&0x0F0F == 0x0A0A && v>>8 == v&0xFF }

// mapperName is _mapperName: a list value as the mapper's name, from the name itself
// or a numeric id (decimal or 0x-hex); GREASE values are "GREASE".
func mapperName(option, value string, names map[int]string) (string, error) {
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	if option != "cert_compression_algos" {
		known["GREASE"] = true
	}
	if known[value] {
		return value, nil
	}
	text := strings.TrimSpace(value)
	number, ok := -1, false
	if strings.HasPrefix(strings.ToLower(text), "0x") {
		if n, err := strconv.ParseInt(text[2:], 16, 64); err == nil {
			number, ok = int(n), true
		}
	} else if text != "" && strings.Trim(text, "0123456789") == "" {
		if n, err := strconv.ParseInt(text, 10, 64); err == nil {
			number, ok = int(n), true
		}
	}
	if ok {
		if option != "cert_compression_algos" && number >= 0 && number <= 0xFFFF && isGrease(number) {
			return "GREASE", nil
		}
		if n, found := names[number]; found {
			return n, nil
		}
	}
	list := make([]string, 0, len(known))
	for n := range known {
		list = append(list, n)
	}
	sort.Strings(list)
	return "", configError("%s: unsupported value %q; use one of %s or its numeric id", option, value,
		strings.Join(list, ", "))
}

// mapperNames maps every value of a list option; nil stays nil.
func mapperNames(option string, values []string, names map[int]string) ([]string, error) {
	if values == nil {
		return nil, nil
	}
	out := make([]string, len(values))
	for i, v := range values {
		n, err := mapperName(option, v, names)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// sigAlg is _sigAlg: a signature scheme by name, or its IANA id as hex ("0403",
// "0x0403") or decimal of up to four digits.
func sigAlg(value string) (string, error) {
	normalized := value
	if strings.HasPrefix(strings.ToLower(value), "0x") {
		normalized = value[2:]
	} else if value != "" && len(value) < 5 && value[0] != '0' && strings.Trim(value, "0123456789") == "" {
		n, _ := strconv.Atoi(value)
		normalized = strconv.FormatInt(int64(n), 16)
	}
	if contains(sigAlgNames, normalized) {
		return normalized, nil
	}
	if n, err := strconv.ParseInt(normalized, 16, 64); err == nil && n >= 0 && n <= 0xFFFF {
		return normalized, nil
	}
	sorted := append([]string(nil), sigAlgNames...)
	sort.Strings(sorted)
	return "", configError("unknown signature algorithm %q; use a name (%s) or the IANA id", value,
		strings.Join(sorted, ", "))
}

// h2SettingName is _h2SettingName: a setting name, or the numeric id as a string.
func h2SettingName(value string) (string, error) {
	text := strings.TrimSpace(value)
	if contains(h2SettingIDs, strings.ToUpper(text)) {
		return strings.ToUpper(text), nil
	}
	digits := strings.TrimPrefix(strings.ToUpper(text), "UNKNOWN_SETTING_")
	n, err := strconv.ParseInt(strings.ToLower(digits), 0, 64)
	if err != nil {
		return "", configError("unknown HTTP/2 setting %q; use one of %s or a numeric id", value,
			strings.Join(h2SettingIDs, ", "))
	}
	if n <= 0 || n > 0xFFFF {
		return "", configError("HTTP/2 setting id %q out of range 1..65535", value)
	}
	return strconv.FormatInt(n, 10), nil
}

// checkJA3 is _checkJa3: five comma-separated fields of decimal numbers.
func checkJA3(value string) error {
	type field struct {
		name     string
		limit    int
		optional bool
	}
	fields := []field{{"TLSVersion", 0xFFFF, false}, {"Ciphers", 0xFFFF, false}, {"Extensions", 0xFFFF, false},
		{"EllipticCurves", 0xFFFF, true}, {"EllipticCurvePointFormats", 0xFF, true}}
	if value == "" {
		return configError("ja3_string must not be empty (omit it for a client_identifier session)")
	}
	parts := strings.Split(value, ",")
	if len(parts) != len(fields) {
		return configError("ja3_string must have 5 comma-separated fields (TLSVersion,Ciphers,Extensions,"+
			"EllipticCurves,EllipticCurvePointFormats), got %d", len(parts))
	}
	for i, part := range parts {
		f := fields[i]
		where := fmt.Sprintf("ja3_string field %d (%s)", i+1, f.name)
		if part == "" {
			if f.optional {
				continue
			}
			return configError("%s must not be empty", where)
		}
		items := []string{part}
		if i > 0 {
			items = strings.Split(part, "-")
		}
		for _, item := range items {
			if item == "" {
				return configError("%s: empty value in %q", where, part)
			}
			if strings.Trim(item, "0123456789") != "" {
				return configError("%s: %q is not a decimal number", where, item)
			}
			if n, err := strconv.ParseUint(item, 10, 64); err != nil || n > uint64(f.limit) {
				return configError("%s: %s out of range 0..%d", where, item, f.limit)
			}
		}
	}
	return nil
}

// ja3Extensions: the extension ids of a JA3 string.
func ja3Extensions(ja3 string) []string {
	parts := strings.Split(ja3, ",")
	if len(parts) < 3 {
		return nil
	}
	return strings.Split(parts[2], "-")
}

// customData builds the "customTlsClient" object of a ja3 session (_Core.__init__).
// httpVersion is the normalized http_version.
func customData(c *CustomTLS, httpVersion string) (map[string]any, error) {
	if err := checkJA3(c.JA3); err != nil {
		return nil, err
	}
	out := map[string]any{"ja3String": c.JA3}
	if c.SignatureAlgorithms != nil {
		algs := make([]string, len(c.SignatureAlgorithms))
		for i, v := range c.SignatureAlgorithms {
			a, err := sigAlg(v)
			if err != nil {
				return nil, err
			}
			algs[i] = a
		}
		out["supportedSignatureAlgorithms"] = algs
	}
	curves, err := mapperNames("key_share_curves", c.KeyShareCurves, curveNames)
	if err != nil {
		return nil, err
	}
	if curves != nil {
		out["keyShareCurves"] = curves
	}
	versions, err := mapperNames("supported_versions", c.SupportedVersions, versionNames)
	if err != nil {
		return nil, err
	}
	if versions != nil {
		out["supportedVersions"] = versions
	}
	if c.ALPNProtocols != nil {
		out["alpnProtocols"] = c.ALPNProtocols
	}
	if c.ALPSProtocols != nil {
		out["alpsProtocols"] = c.ALPSProtocols
	}
	certs, err := mapperNames("cert_compression_algos", c.CertCompressionAlgos, certCompressionNames)
	if err != nil {
		return nil, err
	}
	if certs != nil {
		out["certCompressionAlgos"] = certs
	}
	if c.TrustAnchorsPayload != nil {
		data := c.TrustAnchorsPayload
		if len(data) < 2 || int(data[0])<<8|int(data[1]) != len(data)-2 {
			return nil, configError("trust_anchors_payload must be a TrustAnchorIdentifier list: a 2-byte " +
				"length followed by that many bytes")
		}
		if !contains(ja3Extensions(c.JA3), "51764") {
			return nil, configError("trust_anchors_payload needs extension 51764 (trust_anchors) in ja3_string")
		}
		out["trustAnchorsPayload"] = hex.EncodeToString(data)
	}
	if c.H2Settings != nil {
		settings := map[string]any{}
		order := []string{}
		for _, s := range c.H2Settings {
			name, err := h2SettingName(s.ID)
			if err != nil {
				return nil, err
			}
			if _, dup := settings[name]; !dup {
				order = append(order, name)
			}
			settings[name] = s.Value
		}
		out["h2Settings"] = settings
		if len(order) > 0 {
			out["h2SettingsOrder"] = order
		}
	}
	if c.ConnectionFlow != 0 {
		out["connectionFlow"] = c.ConnectionFlow
	}
	if c.PseudoHeaderOrder != nil {
		order, err := pseudoOrder(c.PseudoHeaderOrder)
		if err != nil {
			return nil, err
		}
		out["pseudoHeaderOrder"] = order
	}
	if c.PriorityFrames != nil {
		out["priorityFrames"] = c.PriorityFrames
	}
	if c.HeaderPriority != nil {
		out["headerPriority"] = c.HeaderPriority
	}
	if !c.NoChromeDefaults {
		out["chromeDefaultsProfile"] = latestChrome
	}
	if len(c.ExtensionOrder) > 0 {
		out["tlsExtensionOrder"] = c.ExtensionOrder
	}
	if c.ECHConfigList != nil {
		ech := c.ECHConfigList
		if len(ech) < 2 || int(ech[0])<<8|int(ech[1]) != len(ech)-2 {
			return nil, configError("ech_config_list must be a serialized ECHConfigList (2-byte length prefix)")
		}
		if !contains(ja3Extensions(c.JA3), "65037") {
			return nil, configError("ech_config_list needs extension 65037 (encrypted_client_hello) in ja3_string")
		}
		if httpVersion == "3" {
			return nil, configError("ech_config_list works over TCP only (HTTP/1.1, HTTP/2), not with http_version='3'")
		}
		out["echConfigList"] = base64.StdEncoding.EncodeToString(ech)
	}
	if c.GREASE != nil {
		out["grease"] = *c.GREASE
	}
	if c.PSKMode != "" {
		if c.PSKMode != "psk" && c.PSKMode != "no_psk" {
			return nil, configError("psk_mode must be 'psk' or 'no_psk'")
		}
		out["pskMode"] = c.PSKMode
	}
	if len(c.KeyShareData) > 0 {
		data := map[string]string{}
		for group, b := range c.KeyShareData {
			data[strconv.Itoa(int(group))] = base64.StdEncoding.EncodeToString(b)
		}
		out["keyShareData"] = data
	}
	return out, nil
}

// pseudoOrder is _pseudoOrder: the four pseudo-headers as ":method", "method" or "m".
func pseudoOrder(order []string) ([]string, error) {
	out := make([]string, len(order))
	seen := map[string]bool{}
	for i, name := range order {
		n := strings.ToLower(strings.TrimSpace(name))
		for _, p := range pseudoHeaders {
			if n == p || n == p[1:] || n == p[1:2] {
				out[i] = p
			}
		}
		seen[out[i]] = true
	}
	if len(order) != 4 || seen[""] || len(seen) != 4 {
		return nil, configError("pseudo_header_order %q: list all four of :method, :authority, :scheme, :path once", order)
	}
	return out, nil
}
