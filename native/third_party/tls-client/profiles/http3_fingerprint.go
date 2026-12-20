package profiles

import (
	"time"

	quic "github.com/yokai7482/tamamo/native/third_party/quic-go-utls"
	"github.com/yokai7482/tamamo/native/third_party/quic-go-utls/http3"
	tls "github.com/yokai7482/tamamo/native/third_party/utls"
)

// HTTP3Fingerprint is how a client looks over QUIC and HTTP/3: its ClientHello,
// transport parameters and packet layout, the flow control it announces, and its
// control and QPACK streams.
type HTTP3Fingerprint struct {
	QUIC              *quic.Fingerprint
	InitialPacketSize uint16
	// SrcConnIDLen is the length of the client's connection IDs; every connection
	// gets its own UDP socket (0 is only possible that way).
	SrcConnIDLen int

	StreamReceiveWindow     uint64
	ConnectionReceiveWindow uint64
	MaxIncomingStreams      int64
	MaxIncomingUniStreams   int64
	MaxIdleTimeout          time.Duration
	// Datagrams: max_datagram_frame_size is announced; H3Datagram: SETTINGS_H3_DATAGRAM.
	Datagrams  bool
	H3Datagram bool

	// GreaseSetting appends a reserved setting to SETTINGS.
	GreaseSetting bool
	Control       *http3.ClientFingerprint
	QPACK         *http3.QPACKStreams

	// Hellos: the QUIC ClientHello without and with session resumption, nil when the
	// fingerprint has one hello only (tamamo). QUIC.ClientHello is one of the two.
	Hellos *HTTP3Hellos
	// EarlyData: requests of a safe method go out as 0-RTT data on a connection that
	// resumes a session whose ticket allows it (http3.Transport.EarlyData).
	EarlyData bool
}

// HTTP3Hellos are the two QUIC ClientHellos of a browser (tamamo).
type HTTP3Hellos struct {
	// First never resumes: no pre_shared_key, no early_data.
	First func() (*tls.ClientHelloSpec, error)
	// Resumable carries pre_shared_key when there is a ticket of the host, and
	// early_data when ResumableEarlyData and the ticket allows 0-RTT; without a
	// ticket it is the same as First.
	Resumable          func() (*tls.ClientHelloSpec, error)
	ResumableEarlyData bool
}

// WithResumption returns the fingerprint with the resumable ClientHello (on) or the
// first one (off); the fingerprint itself when it has one hello only (tamamo).
func (fp *HTTP3Fingerprint) WithResumption(on bool) *HTTP3Fingerprint {
	if fp == nil || fp.QUIC == nil || fp.Hellos == nil {
		return fp
	}
	n, q := *fp, *fp.QUIC
	q.ClientHello, n.EarlyData = fp.Hellos.First, false
	if on {
		q.ClientHello, n.EarlyData = fp.Hellos.Resumable, fp.Hellos.ResumableEarlyData
	}
	n.QUIC = &q
	return &n
}

// WithHTTP3Fingerprint returns the profile with an HTTP/3 fingerprint.
func (c ClientProfile) WithHTTP3Fingerprint(fp *HTTP3Fingerprint) ClientProfile {
	c.http3Fingerprint = fp
	return c
}

// GetHTTP3Fingerprint returns the profile's HTTP/3 fingerprint, nil without one.
func (c ClientProfile) GetHTTP3Fingerprint() *HTTP3Fingerprint {
	return c.http3Fingerprint
}
