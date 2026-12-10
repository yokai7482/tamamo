package tls

import (
	"crypto/rand"
	"io"
)

// tamamo: two extensions as NSS (Firefox) writes them when it resumes a session, from
// captures of Firefox 162 over TCP and QUIC (tamamo-notes/resumption-captures.md).

// NSSSessionTicketExtension is session_ticket (35) left out of a hello that resumes a
// TLS 1.3 session, as NSS does; BoringSSL (Chrome) keeps it empty. A TLS 1.2 ticket
// is sent in it as usual.
type NSSSessionTicketExtension struct {
	SessionTicketExtension
	uc *UConn
}

func (e *NSSSessionTicketExtension) writeToUConn(uc *UConn) error {
	e.uc = uc
	return e.SessionTicketExtension.writeToUConn(uc)
}

// resumes13: the hello carries a TLS 1.3 session in pre_shared_key.
func (e *NSSSessionTicketExtension) resumes13() bool {
	if e.uc == nil || e.uc.sessionController == nil {
		return false
	}
	st := e.uc.sessionController.state
	return st == PskExtInitialized || st == PskExtAllSet
}

func (e *NSSSessionTicketExtension) Len() int {
	if e.resumes13() {
		return 0
	}
	return e.SessionTicketExtension.Len()
}

func (e *NSSSessionTicketExtension) Read(b []byte) (int, error) {
	if e.resumes13() {
		return 0, io.EOF
	}
	return e.SessionTicketExtension.Read(b)
}

// NSSGREASEEncryptedClientHelloExtension is the GREASE ECH extension (65037) of NSS:
// its payload stands for the inner hello, so it grows by pre_shared_key without its
// binders and by early_data, padded to 32 bytes the way NSS pads the inner hello
// (Firefox 162: 282 bytes without a ticket; over TCP 538 with a 208-byte ticket and 378
// with a 32-byte one and early_data; over QUIC 378 with tickets of 40 to 62 bytes and
// early_data, 410 with 63 bytes and more).
type NSSGREASEEncryptedClientHelloExtension struct {
	*GREASEEncryptedClientHelloExtension
	uc    *UConn
	extra []byte // random bytes for the growth, kept for a HelloRetryRequest
}

func (e *NSSGREASEEncryptedClientHelloExtension) writeToUConn(uc *UConn) error {
	e.uc = uc
	uc.ech = e
	return uc.MarshalClientHelloNoECH()
}

// growth: what the session extensions add to the payload.
func (e *NSSGREASEEncryptedClientHelloExtension) growth() int {
	if e.uc == nil {
		return 0
	}
	n, psk := 0, false
	for _, ext := range e.uc.Extensions {
		switch x := ext.(type) {
		case PreSharedKeyExtension:
			if l := x.Len(); l > 0 {
				psk = true
				n += l
				for _, b := range x.GetPreSharedKeyCommon().Binders {
					n -= 1 + len(b)
				}
			}
		case *EarlyDataExtension:
			n += x.Len()
		case *GenericExtension:
			if x.Id == ExtensionEarlyData {
				n += x.Len()
			}
		}
	}
	if !psk {
		return 0
	}
	// NSS sizes the payload before it writes the binders; the rule fits every
	// capture (binders of 32 bytes over TCP, 48 over QUIC, with and without early_data)
	return (n + 47) / 32 * 32
}

func (e *NSSGREASEEncryptedClientHelloExtension) Len() int {
	return e.GREASEEncryptedClientHelloExtension.Len() + e.growth()
}

func (e *NSSGREASEEncryptedClientHelloExtension) Read(b []byte) (int, error) {
	grow := e.growth()
	if grow == 0 {
		return e.GREASEEncryptedClientHelloExtension.Read(b)
	}
	g := e.GREASEEncryptedClientHelloExtension
	g.init()
	if len(e.extra) < grow {
		more := make([]byte, grow-len(e.extra))
		if _, err := rand.Read(more); err != nil {
			return 0, err
		}
		e.extra = append(e.extra, more...)
	}
	base := g.payload
	g.payload = append(append(make([]byte, 0, len(base)+grow), base...), e.extra[:grow]...)
	defer func() { g.payload = base }()
	return g.Read(b)
}
