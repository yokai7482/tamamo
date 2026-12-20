package native

// Client certificates: cert= (mutual TLS with the servers) and proxy_cert= (with an
// https:// proxy). The Python side reads the files when the session is created and
// passes their bytes to tamamo_cert_add, which keeps the certificate and its key
// under an id that the payloads name ("certId", "proxyCertId").

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	crandtls "crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"

	tls_client "github.com/yokai7482/tamamo/native/third_party/tls-client"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// clientCerts: the certificates of cert= and proxy_cert=, read once when the session
// is created, so a file changed or removed later changes nothing. Named by an HMAC
// of the certificate and key files under a key of this process (an id says nothing
// about the files outside it), kept for the life of the process: a closed session
// can still send, and the same files share one entry.
var clientCerts = struct {
	sync.Mutex
	m map[string]*tls.Certificate
}{m: map[string]*tls.Certificate{}}

var certIdKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return key
}()

// certFileError: why the certificate file ("cert") or the key file ("key") cannot
// be used; the message follows the file's name ("'client.pem' holds no ...").
type certFileError struct {
	file, msg string
}

func (e *certFileError) Error() string { return e.msg }

// addClientCert: the id of a certificate chain and its private key, or why they
// cannot be used (a *certFileError). key is the certificate file again for
// cert='client.pem'.
func addClientCert(certPEM, keyPEM []byte) (string, error) {
	cert, err := parseClientCert(certPEM, keyPEM)
	if err != nil {
		return "", err
	}
	sum := hmac.New(sha256.New, certIdKey)
	for _, part := range [][]byte{certPEM, keyPEM} {
		var n [8]byte
		for i, l := 0, len(part); i < 8; i, l = i+1, l>>8 {
			n[i] = byte(l)
		}
		sum.Write(n[:]) // the lengths too: the boundary of the two files is part of the id
		sum.Write(part)
	}
	id := hex.EncodeToString(sum.Sum(nil))
	clientCerts.Lock()
	clientCerts.m[id] = cert
	clientCerts.Unlock()
	return id, nil
}

// parseClientCert: the certificate chain, in the order of the file, and the private
// key that matches its first certificate. The errors say what to change in the files.
func parseClientCert(certPEM, keyPEM []byte) (*tls.Certificate, error) {
	certPEM, keyPEM = trimPEM(certPEM), trimPEM(keyPEM)
	if !hasPEMBlock(certPEM, func(t string) bool { return t == "CERTIFICATE" }) {
		return nil, &certFileError{"cert", "holds no PEM certificate"}
	}
	if hasPEMBlock(keyPEM, func(t string) bool { return t == "ENCRYPTED PRIVATE KEY" }) || bytes.Contains(keyPEM, []byte("Proc-Type: 4,ENCRYPTED")) {
		return nil, &certFileError{"key", "holds an encrypted private key; give the key without a password"}
	}
	isKey := func(t string) bool { return t == "PRIVATE KEY" || strings.HasSuffix(t, " PRIVATE KEY") }
	if !hasPEMBlock(keyPEM, isKey) {
		return nil, &certFileError{"key", "holds no PEM private key"}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil && strings.Contains(err.Error(), "does not match") {
		if leafFirst, ok := keyCertFirst(certPEM, keyPEM); ok {
			cert, err = leafFirst, nil
		}
	}
	if err != nil {
		msg := strings.TrimPrefix(err.Error(), "tls: ")
		switch {
		case strings.Contains(msg, "does not match"):
			return nil, &certFileError{"key", "holds a private key that does not match the certificate"}
		case strings.Contains(msg, "private key"):
			return nil, &certFileError{"key", fmt.Sprintf("holds a private key that cannot be read (%s)", msg)}
		}
		return nil, &certFileError{"cert", fmt.Sprintf("holds a certificate that cannot be read (%s)", msg)}
	}
	return &cert, nil
}

// keyCertFirst: for a file that lists the CAs first, the chain from the certificate
// of the key: then its issuer, that one's issuer and so on, then the rest in the
// order of the file.
func keyCertFirst(certPEM, keyPEM []byte) (tls.Certificate, bool) {
	var blocks []*pem.Block
	for rest := certPEM; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			blocks = append(blocks, block)
		}
	}
	certs := make([]*x509.Certificate, len(blocks)) // nil: one x509 cannot read
	for i, block := range blocks {
		certs[i], _ = x509.ParseCertificate(block.Bytes)
	}
	for i := 1; i < len(blocks); i++ {
		var chain bytes.Buffer
		for _, j := range chainOrder(certs, i) {
			_ = pem.Encode(&chain, blocks[j])
		}
		if cert, err := tls.X509KeyPair(chain.Bytes(), keyPEM); err == nil {
			return cert, true
		}
	}
	return tls.Certificate{}, false
}

// chainOrder: the indexes of certs from leaf, each followed by its issuer while
// one is left, then the rest in their order.
func chainOrder(certs []*x509.Certificate, leaf int) []int {
	order, used := []int{leaf}, map[int]bool{leaf: true}
	for cur := certs[leaf]; cur != nil; {
		next := -1
		for j, c := range certs {
			if !used[j] && c != nil && bytes.Equal(cur.RawIssuer, c.RawSubject) {
				next = j
				break
			}
		}
		if next < 0 {
			break
		}
		order, used[next], cur = append(order, next), true, certs[next]
	}
	for j := range certs {
		if !used[j] {
			order = append(order, j)
		}
	}
	return order
}

// trimPEM: a block must start the input or a line: after Notepad's UTF-8 BOM or a
// leading space, pem.Decode would skip the first block (as in parseCAs)
func trimPEM(data []byte) []byte {
	return bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), " \t\r\n")
}

func hasPEMBlock(data []byte, typeOK func(string) bool) bool {
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return false
		}
		if typeOK(block.Type) {
			return true
		}
	}
}

// clientCert: the certificate that a payload names; nil for none. An id that is not
// known is an error: never connect without the certificate that was asked for.
func clientCert(id, option string) (*tls.Certificate, error) {
	if id == "" {
		return nil, nil
	}
	clientCerts.Lock()
	cert := clientCerts.m[id]
	clientCerts.Unlock()
	if cert == nil {
		return nil, fmt.Errorf("%s: unknown certificate %q", option, id)
	}
	return cert, nil
}

// serverCertFrom: cert= - the certificate that the client presents to the servers
// that ask for one; nil for none.
func serverCertFrom(rawPayload []byte) (*tls.Certificate, error) {
	var env struct {
		CertId string `json:"certId"`
	}
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		return nil, fmt.Errorf("cert: %w", err) // fail closed: never connect without it
	}
	return clientCert(env.CertId, "cert")
}

// withClientCert: the transport options that carry cert= to every TLS connection
// tls-client opens (HTTP/1.1, HTTP/2, HTTP/3).
func withClientCert(opts *tls_client.TransportOptions, cert *tls.Certificate) *tls_client.TransportOptions {
	if cert == nil {
		return opts
	}
	if opts == nil {
		opts = &tls_client.TransportOptions{}
	}
	opts.Certificates = []tls.Certificate{*cert}
	return opts
}

// utlsCerts: the certificate list of a utls config; nil for none.
func utlsCerts(cert *tls.Certificate) []tls.Certificate {
	if cert == nil {
		return nil
	}
	return []tls.Certificate{*cert}
}

// stdClientCert: GetClientCertificate of a crypto/tls config (the TLS leg to an
// https:// proxy); nil for none. Like the utls copy, it sends the certificate even
// when the proxy names CAs and none of them issued it, as OpenSSL does; crypto/tls
// alone would send nothing.
func stdClientCert(cert *tls.Certificate) func(*crandtls.CertificateRequestInfo) (*crandtls.Certificate, error) {
	if cert == nil {
		return nil
	}
	chain := &crandtls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf}
	return func(cri *crandtls.CertificateRequestInfo) (*crandtls.Certificate, error) {
		anyCA := *cri
		anyCA.AcceptableCAs = nil
		if anyCA.SupportsCertificate(chain) != nil {
			return new(crandtls.Certificate), nil
		}
		return chain, nil
	}
}
