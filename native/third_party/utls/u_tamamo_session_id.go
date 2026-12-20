package tls

// applyEmptySessionID: a TLS 1.2 client sends a session ID only to resume. With a
// ticket (RFC 5077) the random ID stays: the server echoes it to accept the
// ticket, as the resumed hellos of Conscrypt carry 32 bytes. Without one the ID
// is empty, and a server ID in the ServerHello cannot be taken for a resumption.
func (uconn *UConn) applyEmptySessionID() {
	if !uconn.emptySessionIDWithoutTicket || uconn.quic != nil {
		return
	}
	if len(uconn.HandshakeState.Hello.SessionTicket) == 0 {
		uconn.HandshakeState.Hello.SessionId = nil
	}
}
