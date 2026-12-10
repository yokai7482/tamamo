package tls

import "io"

// tamamo: early_data (42) as browsers send it, empty and only in a hello that offers
// 0-RTT: one that resumes a QUIC session whose ticket allows early data. In any other
// hello the extension is left out. Chrome 160 and Firefox 162 over QUIC
// (tamamo-notes/resumption-captures.md).

// EarlyDataExtension is early_data in a ClientHello, written only while the hello
// offers early data (HandshakeState.Hello.EarlyData, set when the session is loaded).
type EarlyDataExtension struct {
	uc *UConn
}

func (e *EarlyDataExtension) writeToUConn(uc *UConn) error {
	e.uc = uc
	return nil
}

// offered: the hello carries 0-RTT data.
func (e *EarlyDataExtension) offered() bool {
	return e.uc != nil && e.uc.HandshakeState.Hello != nil && e.uc.HandshakeState.Hello.EarlyData
}

func (e *EarlyDataExtension) Len() int {
	if e.offered() {
		return 4
	}
	return 0
}

func (e *EarlyDataExtension) Read(b []byte) (int, error) {
	if !e.offered() {
		return 0, io.EOF
	}
	if len(b) < 4 {
		return 0, io.ErrShortBuffer
	}
	b[0], b[1], b[2], b[3] = byte(ExtensionEarlyData>>8), byte(ExtensionEarlyData), 0, 0
	return 4, io.EOF
}

// specOffersEarlyData: the extensions include early_data, so a resumed hello may offer
// 0-RTT. Without it the hello never does, whatever the ticket allows.
func specOffersEarlyData(exts []TLSExtension) bool {
	for _, e := range exts {
		if _, ok := e.(*EarlyDataExtension); ok {
			return true
		}
	}
	return false
}
