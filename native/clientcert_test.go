package native

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	stdhttp "net/http"
	"net/http/httptest"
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

// testChain: a root CA, an intermediate CA it issued and a leaf the intermediate
// issued, in PEM, and the leaf's PKCS #8 key.
func testChain(t *testing.T) (root, intermediate, leaf, leafKey []byte) {
	t.Helper()
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	var pems [3][]byte
	for i, name := range []string{"root", "intermediate", "leaf"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: name != "leaf", BasicConstraintsValid: true}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		pems[i] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if parent, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		parentKey = key
		if name == "leaf" {
			pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			leafKey = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
		}
	}
	return pems[0], pems[1], pems[2], leafKey
}

// A file that lists the CAs first, in any order: the leaf goes first, then its
// issuer, then the root.
func TestClientCertChainOrder(t *testing.T) {
	root, intermediate, leaf, key := testChain(t)
	want := []string{"leaf", "intermediate", "root"}
	for _, order := range [][][]byte{
		{root, intermediate, leaf}, {root, leaf, intermediate}, {intermediate, root, leaf},
		{leaf, intermediate, root}, {intermediate, leaf, root},
	} {
		cert, err := parseClientCert(bytes.Join(order, nil), key)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, der := range cert.Certificate {
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, c.Subject.CommonName)
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%v, want %v", got, want)
		}
	}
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
		{"ca first", append(append([]byte{}, other...), cert...), key, "", ""},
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
			if tc.name == "chain" || tc.name == "ca first" {
				want = 2
			}
			if err != nil || got == nil || len(got.Certificate) != want || got.PrivateKey == nil {
				t.Errorf("%s: %v %v", tc.name, got, err)
			} else if leaf, _ := pem.Decode(cert); !bytes.Equal(got.Certificate[0], leaf.Bytes) {
				t.Errorf("%s: the certificate of the key is not first", tc.name)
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
	if id4, _ := addClientCert(cert, key); id4 != id1 {
		t.Fatalf("the same files, another id: %q %q", id1, id4)
	}
	plain := sha256.Sum256(append(append([]byte{}, cert...), key...))
	if strings.Contains(id1, hex.EncodeToString(plain[:])[:16]) {
		t.Fatal("the id is a plain hash of the files")
	}
}

// stdClientCert (the TLS leg to an https:// proxy) sends the certificate when the
// proxy names CAs that did not issue it, as OpenSSL does, but not when the proxy
// cannot check its signature.
func TestStdClientCertIgnoresTheCAList(t *testing.T) {
	if stdClientCert(nil) != nil {
		t.Fatal("stdClientCert(nil) is not nil")
	}
	certPEM, keyPEM := testClientPair(t, "a")
	cert, err := parseClientCert(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	get := stdClientCert(cert)
	for _, tc := range []struct {
		name    string
		schemes []stdtls.SignatureScheme
		want    int
	}{
		{"ecdsa", []stdtls.SignatureScheme{stdtls.ECDSAWithP256AndSHA256}, 1},
		{"rsa only", []stdtls.SignatureScheme{stdtls.PSSWithSHA256}, 0},
	} {
		got, err := get(&stdtls.CertificateRequestInfo{AcceptableCAs: [][]byte{[]byte("0\x00")},
			SignatureSchemes: tc.schemes, Version: stdtls.VersionTLS13})
		if err != nil || len(got.Certificate) != tc.want {
			t.Errorf("%s: %d certificates, want %d (%v)", tc.name, len(got.Certificate), tc.want, err)
		}
	}
}

// a Chrome-like JA3, with ALPN (HTTP/2), for the ja3_string client
const chromeLikeJa3 = "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," +
	"0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037-21,4588-29-23-24,0"

// A server that names CAs in its CertificateRequest and none of them issued the
// certificate (often the root above an intermediate the file lacks) still gets it,
// as from requests and curl (OpenSSL); utls and crypto/tls alone send nothing.
func TestClientCertDespiteTheCAList(t *testing.T) {
	certPEM, keyPEM := testClientPair(t, "tamamo-client")
	id, err := addClientCert(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedPEM, _ := testClientPair(t, "unrelated CA")
	block, _ := pem.Decode(unrelatedPEM)
	unrelated, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	cas := x509.NewCertPool()
	cas.AddCert(unrelated)
	for _, version := range []uint16{stdtls.VersionTLS12, stdtls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			peer := "none"
			if len(r.TLS.PeerCertificates) > 0 {
				peer = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			fmt.Fprintf(w, "%s %s", r.Proto, peer)
		}))
		srv.EnableHTTP2 = true
		srv.TLS = &stdtls.Config{
			MaxVersion:   version,
			Certificates: []stdtls.Certificate{selfSigned(t, "localhost")},
			ClientAuth:   stdtls.RequestClientCert,
			ClientCAs:    cas,
		}
		srv.StartTLS()
		for i, client := range []struct {
			identifier string
			custom     map[string]any
			want       string
		}{
			{"chrome_152", nil, "HTTP/2.0 tamamo-client"},
			{"okhttp4_android_13", nil, "HTTP/2.0 tamamo-client"},
			{"", map[string]any{"ja3String": chromeLikeJa3, "chromeDefaultsProfile": "chrome_152"}, "HTTP/2.0 tamamo-client"},
		} {
			session := fmt.Sprintf("cert-ca-list-%d-%d", version, i)
			fields := map[string]any{
				"requestMethod": "GET", "requestUrl": srv.URL + "/", "tlsClientIdentifier": client.identifier,
				"sessionId": session, "headers": map[string]string{}, "headerOrder": []string{},
				"insecureSkipVerify": true, "timeoutMilliseconds": 5000, "isByteResponse": true, "certId": id,
			}
			if client.custom != nil {
				fields["customTlsClient"] = client.custom
			}
			payload, _ := json.Marshal(fields)
			out := runCall(payload)
			body, _ := base64.StdEncoding.DecodeString(fmt.Sprint(out["body"]))
			if out["status"] != 200 || string(body) != client.want {
				t.Errorf("TLS %x %q: %v %q", version, client.identifier, out, body)
			}
			removePatchedSession(session)
		}
		srv.Close()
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
		// the client of a ja3_string, and the strict HTTP/1.1 transport of keep_alpn
		{"", map[string]any{"certId": "0123", "customTlsClient": map[string]any{"ja3String": chromeLikeJa3}},
			`cert: unknown certificate "0123"`},
		{"okhttp4_android_13", map[string]any{"certId": "0123", "forceHttp1": true, "keepAlpn": true},
			`cert: unknown certificate "0123"`},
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
