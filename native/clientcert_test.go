package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testClientPair: a self-signed certificate and its PKCS #8 key, in PEM.
func testClientPair(t *testing.T, name string) (certPEM, keyPEM []byte) {
	certPEM, keyPEM, _ = testClientKey(t, name)
	return certPEM, keyPEM
}

func testClientKey(t *testing.T, name string) (certPEM, keyPEM []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), key
}

func TestParseClientCert(t *testing.T) {
	cert, key, ecKey := testClientKey(t, "a")
	other, _ := testClientPair(t, "b")
	_, otherKey := testClientPair(t, "b")
	both := append(append([]byte{}, cert...), key...)
	sec1DER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	sec1 := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER})
	for _, tc := range []struct {
		name      string
		cert, key []byte
		file, msg string // file "" for no error
	}{
		{"pair", cert, key, "", ""},
		{"one file", both, both, "", ""},
		{"key first", append(append([]byte{}, key...), cert...), both, "", ""},
		{"bom and blank lines", append([]byte("\xef\xbb\xbf\r\n  "), both...), both, "", ""},
		{"sec1 key", cert, sec1, "", ""},
		{"chain", append(append([]byte{}, cert...), other...), key, "", ""}, // the leaf, then an intermediate
		{"no certificate", key, key, "cert", "holds no PEM certificate"},
		{"not pem", []byte("hello"), key, "cert", "holds no PEM certificate"},
		{"no key", cert, cert, "key", "holds no PEM private key"},
		{"other key", cert, otherKey, "key", "holds a private key that does not match the certificate"},
		{"pkcs8 encrypted", cert, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"),
			"key", "holds an encrypted private key; give the key without a password"},
		{"legacy encrypted", cert, []byte("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END EC PRIVATE KEY-----\n"),
			"key", "holds an encrypted private key; give the key without a password"},
		{"broken key", cert, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
			"key", "holds a private key that cannot be read ("},
		{"broken certificate", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), key,
			"cert", "holds a certificate that cannot be read ("},
	} {
		got, err := parseClientCert(tc.cert, tc.key)
		if tc.file == "" {
			want := 1
			if tc.name == "chain" {
				want = 2
			}
			if err != nil || got == nil || len(got.Certificate) != want || got.PrivateKey == nil {
				t.Errorf("%s: %v %v", tc.name, got, err)
			}
			continue
		}
		fe, ok := err.(*certFileError)
		if !ok || fe.file != tc.file || !strings.HasPrefix(fe.msg, tc.msg) {
			t.Errorf("%s: got %#v, want %s %q", tc.name, err, tc.file, tc.msg)
		}
	}
}

func TestClientCertIds(t *testing.T) {
	cert, key := testClientPair(t, "a")
	both := append(append([]byte{}, cert...), key...)
	id1, err1 := addClientCert(cert, key)
	id2, err2 := addClientCert(cert, key)
	id3, err3 := addClientCert(both, both)
	if err1 != nil || err2 != nil || err3 != nil || id1 != id2 || id1 == id3 || len(id1) != 64 {
		t.Fatalf("ids %q %q %q: %v %v %v", id1, id2, id3, err1, err2, err3)
	}
	if got, err := clientCert(id1, "cert"); err != nil || got == nil {
		t.Fatalf("known id: %v %v", got, err)
	}
	if got, err := clientCert("", "cert"); err != nil || got != nil {
		t.Fatalf("no id: %v %v", got, err)
	}
	if _, err := clientCert("0123", "proxy_cert"); err == nil || !strings.HasPrefix(err.Error(), `proxy_cert: unknown certificate "0123"`) {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := serverCertFrom([]byte(`{"certId":`)); err == nil || !strings.HasPrefix(err.Error(), "cert: ") {
		t.Fatalf("broken payload: %v", err)
	}
	if got := stdCerts(nil); got != nil {
		t.Fatalf("stdCerts(nil) = %v", got)
	}
	known, _ := clientCert(id1, "cert")
	if got := stdCerts(known); len(got) != 1 || got[0].PrivateKey != known.PrivateKey {
		t.Fatalf("stdCerts: %v", got)
	}
}

// A payload with a certificate never connects without it: an unknown id, and the
// upstream client (no identifier, no ja3String), which cannot take one, fail first.
func TestCallsWithACertificateFailClosed(t *testing.T) {
	cert, key := testClientPair(t, "a")
	id, err := addClientCert(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		identifier string
		extra      map[string]any
		want       string
	}{
		{"chrome_152", map[string]any{"certId": "0123"}, `cert: unknown certificate "0123"`},
		{"chrome_152", map[string]any{"proxyUrl": "http://127.0.0.1:9", "proxyCertId": "0123"},
			`proxy_cert: unknown certificate "0123"`},
		{"", map[string]any{"certId": id}, "cert: a client certificate needs tls_client_identifier or ja3_string"},
	} {
		session := fmt.Sprintf("cert-fail-closed-%d", i)
		fields := map[string]any{
			"requestMethod": "GET", "requestUrl": "https://127.0.0.1:9/", "tlsClientIdentifier": tc.identifier,
			"sessionId": session, "headers": map[string]string{}, "headerOrder": []string{},
			"timeoutMilliseconds": 2000, "isByteResponse": true,
		}
		for k, v := range tc.extra {
			fields[k] = v
		}
		payload, _ := json.Marshal(fields)
		out := runCall(payload)
		if !strings.Contains(fmt.Sprint(out), tc.want) {
			t.Errorf("%q %v: %v", tc.identifier, tc.extra, out)
		}
		removePatchedSession(session)
	}
}
