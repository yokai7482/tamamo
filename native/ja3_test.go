package native

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testJa3 = "771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-13-51-45-43,29-23-24,0"

func TestValidateJa3String(t *testing.T) {
	for _, ja3 := range []string{testJa3, "771,4865,0-10,29,0", "771,4865,0-10,,", "0771,4865,0,65535,255"} {
		if err := validateJa3String(ja3); err != nil {
			t.Errorf("%q: %v", ja3, err)
		}
	}
	for ja3, want := range map[string]string{
		"garbage":                         "must have 5 comma-separated fields",
		"771,4865,0-10,29":                "got 4",
		"771,4865,0-10,29,0,0":            "got 6",
		",4865,0-10,29,0":                 "field 1 (TLSVersion) must not be empty",
		"771,,0-10,29,0":                  "field 2 (Ciphers) must not be empty",
		"771,4865,,29,0":                  "field 3 (Extensions) must not be empty",
		"771-772,4865,0-10,29,0":          "field 1 (TLSVersion): '771-772' is not a decimal number",
		"771,4865-x,0-10,29,0":            "field 2 (Ciphers): 'x' is not a decimal number",
		"771,4865,0--10,29,0":             "field 3 (Extensions): empty value in '0--10'",
		"771,4865,0-10,29, 0":             "field 5 (EllipticCurvePointFormats): ' 0' is not a decimal number",
		"771,4865,0-10,+29,0":             "field 4 (EllipticCurves): '+29' is not a decimal number",
		"65536,4865,0-10,29,0":            "field 1 (TLSVersion): 65536 out of range 0..65535",
		"771,4865,0-70000,29,0":           "field 3 (Extensions): 70000 out of range 0..65535",
		"771,4865,0-10,29,256":            "field 5 (EllipticCurvePointFormats): 256 out of range 0..255",
		"771,99999999999999999999,0,29,0": "field 2 (Ciphers): 99999999999999999999 out of range 0..65535",
	} {
		err := validateJa3String(ja3)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", ja3, err, want)
		}
	}
}

// TestMalformedJa3IsAConfigurationError: a JA3 the Python side would reject, sent
// to the native layer directly, fails the call as a configuration error (upstream's
// parser panicked on it and took the host process down).
func TestMalformedJa3IsAConfigurationError(t *testing.T) {
	for i, ja3 := range []string{"garbage", "771,4865", "771,4865,0-10,29,0-x"} {
		session := fmt.Sprintf("ja3-malformed-%d", i)
		payload, _ := json.Marshal(map[string]any{
			"requestMethod": "GET", "requestUrl": "https://127.0.0.1:9/", "tlsClientIdentifier": "",
			"sessionId": session, "headers": map[string]string{}, "headerOrder": []string{},
			"timeoutMilliseconds": 2000, "isByteResponse": true,
			"customTlsClient": map[string]any{"ja3String": ja3},
		})
		out := runCall(payload)
		if out["status"] != 0 || out["errorKind"] != "configuration" || !strings.Contains(fmt.Sprint(out["body"]), "ja3_string") {
			t.Errorf("%q: %v", ja3, out)
		}
		removePatchedSession(session)
	}
}

func TestPanicBecomesInternalError(t *testing.T) {
	out := safeCall(func() map[string]any {
		var parts []string
		return map[string]any{"value": parts[1]} // index out of range
	})
	if out["status"] != 0 || out["errorKind"] != "request" || !strings.HasPrefix(fmt.Sprint(out["body"]), "internal error: ") {
		t.Fatalf("%v", out)
	}
	if out := safeCall(func() map[string]any { return map[string]any{"status": 1} }); out["status"] != 1 {
		t.Fatalf("%v", out)
	}
	reported := captureReports(t)
	ran := false
	safeDo("test", func() { ran = true; panic("boom") })
	if !ran {
		t.Fatal("work did not run")
	}
	if got, want := reported.String(), "tamamo: test: internal error: boom\n"; got != want {
		t.Fatalf("reported %q, want %q", got, want)
	}
}
