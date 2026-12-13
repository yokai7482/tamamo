package main

// Client certificates: cert= (mutual TLS with the servers) and proxy_cert= (with an
// https:// proxy). The Python side reads the files when the session is created and
// passes their bytes to tamamo_cert_add, which keeps the certificate and its key
// under an id that the payloads name ("certId", "proxyCertId").

import (
	"bytes"
	"crypto/sha256"
	crandtls "crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"

	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"
)

// clientCerts: the certificates of cert= and proxy_cert=, read once when the session
// is created, so a file changed or removed later changes nothing. Named by the
// SHA-256 of the certificate and key files, kept for the life of the process.
var clientCerts = struct {
	sync.Mutex
	m map[string]*tls.Certificate
}{m: map[string]*tls.Certificate{}}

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
	sum := sha256.New()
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

// utlsCerts and stdCerts: the certificate list of a TLS config; nil for none.
func utlsCerts(cert *tls.Certificate) []tls.Certificate {
	if cert == nil {
		return nil
	}
	return []tls.Certificate{*cert}
}

func stdCerts(cert *tls.Certificate) []crandtls.Certificate {
	if cert == nil {
		return nil
	}
	return []crandtls.Certificate{{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey, Leaf: cert.Leaf}}
}
