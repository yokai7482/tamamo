package main

// HTTP/3 fingerprints of real browsers (native/h3profiles.json, built from
// captures by scripts/h3_profiles.py): the QUIC ClientHello, transport
// parameters, packet layout, SETTINGS, control stream and QPACK streams.

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

//go:embed h3profiles.json
var h3ProfilesJSON []byte

type h3TransportParameter struct {
	ID     uint64 `json:"id"`
	Kind   string `json:"kind"`
	Value  uint64 `json:"value"`
	Hex    string `json:"hex"`
	MaxLen int    `json:"max_len"`
	// Pinned stays at its place while the others rotate
	Pinned bool `json:"pinned"`
}

type h3Capture struct {
	QUIC struct {
		ClientHello                string                 `json:"client_hello"`
		ECHGreasePayloadLens       []uint16               `json:"ech_grease_payload_lens"`
		ShuffleExtensions          bool                   `json:"shuffle_extensions"`
		ShuffleFixedTail           int                    `json:"shuffle_fixed_tail"` // left at the end by the shuffle (Firefox: 57, 65037)
		TransportParameters        []h3TransportParameter `json:"transport_parameters"`
		ShuffleTransportParameters bool                   `json:"shuffle_transport_parameters"`
		RotateTransportParameters  bool                   `json:"rotate_transport_parameters"`
		MaxInitialCryptoData       int                    `json:"max_initial_crypto_data"`
		InitialPacketNumberLen     int                    `json:"initial_packet_number_len"`
		InitialPaddingLast         bool                   `json:"initial_padding_last"`
		InitialPacketSize          uint16                 `json:"initial_packet_size"`
		DestConnIDLen              int                    `json:"dcid_len"`
		SrcConnIDLen               int                    `json:"scid_len"`
		FirstPacketNumber          int64                  `json:"first_packet_number"`
		Chaos                      string                 `json:"chaos"`
		PadWithZeros               bool                   `json:"pad_with_zeros"`
	} `json:"quic"`
	H3 struct {
		Settings          [][]json.RawMessage `json:"settings"`
		GreaseFrame       bool                `json:"grease_frame"`
		GreaseFrameMaxLen int                 `json:"grease_frame_max_len"`
		PriorityUpdates   bool                `json:"priority_updates"`
		Priority          string              `json:"priority"`
		PriorityHeader    bool                `json:"priority_header"`
		PriorityAfter     string              `json:"priority_after"`
		PseudoHeaderOrder []string            `json:"pseudo_header_order"`
		MaxPushID         *uint64             `json:"max_push_id"`
		HeaderOrders      [][]string          `json:"header_orders"`
		QPACK             *struct {
			Open         bool `json:"open"`
			DecoderFirst bool `json:"decoder_first"`
			Eager        bool `json:"eager"`
			ZeroCapacity bool `json:"zero_capacity"`
		} `json:"qpack"`
	} `json:"h3"`

	name string // the key in captures
}

type h3Profiles struct {
	Captures map[string]*h3Capture `json:"captures"`
	Profiles map[string]struct {
		Capture string `json:"capture"`
		// ALPSCodepoint: 17613 turns the capture's ALPS (17513) into the new codepoint
		ALPSCodepoint uint16 `json:"alps_codepoint"`
	} `json:"profiles"`
}

var (
	h3Once sync.Once
	h3Data h3Profiles
	h3Err  error
)

func loadH3Profiles() (*h3Profiles, error) {
	h3Once.Do(func() {
		if h3Err = json.Unmarshal(h3ProfilesJSON, &h3Data); h3Err == nil {
			for name, c := range h3Data.Captures {
				c.name = name
			}
		}
	})
	return &h3Data, h3Err
}

// h3Capture returns the captured HTTP/3 fingerprint for a profile name, nil if
// there is none.
// negotiableVersions keeps, of a version_information value, the chosen version
// and the GREASE versions among the available ones. Firefox 159 and later also
// offer QUIC v2, and a server that supports it switches the connection to v2
// during the handshake (compatible version negotiation, RFC 9368); quic-go cannot
// follow, so the handshake would fail. Without v2 the server stays on v1.
func negotiableVersions(b []byte) []byte {
	if len(b) < 4 || len(b)%4 != 0 {
		return b
	}
	out := append([]byte(nil), b[:4]...)
	for i := 4; i < len(b); i += 4 {
		w := b[i : i+4]
		grease := w[0]&0x0f == 0x0a && w[1]&0x0f == 0x0a && w[2]&0x0f == 0x0a && w[3]&0x0f == 0x0a
		if grease || string(w) == string(b[:4]) {
			out = append(out, w...)
		}
	}
	return out
}

func h3CaptureFor(name string) *h3Capture {
	data, err := loadH3Profiles()
	if err != nil {
		return nil
	}
	p, ok := data.Profiles[name]
	if !ok {
		return nil
	}
	return data.Captures[p.Capture]
}

var chaosModes = map[string]quic.ChaosMode{
	"off": quic.ChaosOff, "single_packet": quic.ChaosSinglePacket,
	"last_packet": quic.ChaosLastPacket, "multi_packet": quic.ChaosMultiPacket,
	"sni_slice": quic.ChaosSNISlice,
}

// where a resumable QUIC hello puts early_data (42)
type earlyDataPlace int

const (
	earlyDataNone          earlyDataPlace = iota // no 0-RTT: pre_shared_key only
	earlyDataShuffled                            // among the shuffled extensions
	earlyDataAfterKeyShare                       // right after key_share (NSS's order)
)

// quicEarlyData: how a browser's resumed QUIC hello offers 0-RTT. Chrome 160 shuffles
// early_data with the other extensions, Firefox 162 with the shuffled ones, before the
// fixed quic_transport_parameters and ECH (tamamo-notes/resumption-captures.md); NSS
// before Firefox shuffled QUIC extensions puts it after key_share, as it does over TCP.
// Apple's clients were not captured resuming over QUIC: their hello gets pre_shared_key
// and no 0-RTT.
func quicEarlyData(c *h3Capture) earlyDataPlace {
	switch {
	case c.QUIC.ShuffleExtensions:
		return earlyDataShuffled
	case strings.HasPrefix(c.name, "firefox"):
		return earlyDataAfterKeyShare
	}
	return earlyDataNone
}

// quicHelloExtensions orders the extensions of a QUIC hello for one connection: the
// shuffled ones (all but the fixed tail), and for a resumable hello early_data and
// pre_shared_key last. Both are left out of a hello without a ticket, so a resumable
// hello is the first one until the session holds a ticket of the host.
func quicHelloExtensions(exts []tls.TLSExtension, shuffle bool, tail int, resumable bool, early earlyDataPlace) []tls.TLSExtension {
	if tail < 0 || tail > len(exts) {
		tail = 0
	}
	head := append([]tls.TLSExtension(nil), exts[:len(exts)-tail]...)
	if resumable && early != earlyDataNone {
		at := len(head)
		if early == earlyDataAfterKeyShare {
			for i, e := range head {
				if _, ok := e.(*tls.KeyShareExtension); ok {
					at = i + 1
				}
			}
		}
		head = append(head[:at], append([]tls.TLSExtension{&tls.EarlyDataExtension{}}, head[at:]...)...)
	}
	if shuffle {
		head = tls.ShuffleChromeTLSExtensions(head)
	}
	out := append(head, exts[len(exts)-tail:]...)
	if resumable {
		out = append(out, &tls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true})
	}
	return out
}

// applyH3Capture gives a profile the HTTP/3 layer of a real browser.
// fix, if not nil, changes the captured QUIC hello (quicHelloFix).
func applyH3Capture(p profiles.ClientProfile, c *h3Capture, fix func(*tls.ClientHelloSpec)) (profiles.ClientProfile, error) {
	hs, err := hex.DecodeString(c.QUIC.ClientHello)
	if err != nil {
		return p, fmt.Errorf("h3 profile: client hello: %w", err)
	}
	// uTLS parses a ClientHello in a TLS record
	raw := append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	shuffle := c.QUIC.ShuffleExtensions
	tail := c.QUIC.ShuffleFixedTail
	echLens := c.QUIC.ECHGreasePayloadLens
	nss := strings.HasPrefix(c.name, "firefox")
	early := quicEarlyData(c)
	hello := func(resumable bool) func() (*tls.ClientHelloSpec, error) {
		return func() (*tls.ClientHelloSpec, error) {
			spec := &tls.ClientHelloSpec{}
			if err := spec.FromRaw(raw, true); err != nil {
				return nil, err
			}
			if fix != nil {
				fix(spec)
			}
			for i, e := range spec.Extensions {
				if g, ok := e.(*tls.GREASEEncryptedClientHelloExtension); ok {
					if len(echLens) > 0 {
						g.CandidatePayloadLens = echLens
					}
					if nss && resumable {
						// the payload grows with the ticket (Firefox 162: 282 -> 410)
						spec.Extensions[i] = &tls.NSSGREASEEncryptedClientHelloExtension{GREASEEncryptedClientHelloExtension: g}
					}
				}
			}
			spec.Extensions = quicHelloExtensions(spec.Extensions, shuffle, tail, resumable, early)
			return spec, nil
		}
	}
	first := hello(false)
	if _, err := first(); err != nil {
		return p, fmt.Errorf("h3 profile: client hello: %w", err)
	}

	fp := &profiles.HTTP3Fingerprint{
		InitialPacketSize:     c.QUIC.InitialPacketSize,
		SrcConnIDLen:          c.QUIC.SrcConnIDLen,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	}
	var tps []quic.TransportParameter
	for _, t := range c.QUIC.TransportParameters {
		tp := quic.TransportParameter{ID: t.ID}
		switch t.Kind {
		case "varint":
			tp.Kind, tp.Value = quic.TransportParameterVarint, t.Value
			switch t.ID {
			case 0x01:
				fp.MaxIdleTimeout = time.Duration(t.Value) * time.Millisecond
			case 0x04:
				fp.ConnectionReceiveWindow = t.Value
			case 0x05:
				fp.StreamReceiveWindow = t.Value
			case 0x08:
				fp.MaxIncomingStreams = int64(t.Value)
			case 0x09:
				fp.MaxIncomingUniStreams = int64(t.Value)
			}
		case "initial_rtt":
			tp.Kind, tp.Optional = quic.TransportParameterVarint, true
		case "bytes":
			b, err := hex.DecodeString(t.Hex)
			if err != nil {
				return p, fmt.Errorf("h3 profile: transport parameter %#x: %w", t.ID, err)
			}
			tp.Kind, tp.Bytes = quic.TransportParameterBytes, b
		case "scid":
			tp.Kind = quic.TransportParameterSourceConnectionID
		case "grease":
			tp.Kind, tp.Len = quic.TransportParameterGrease, -t.MaxLen
		case "version_information":
			b, err := hex.DecodeString(t.Hex)
			if err != nil {
				return p, fmt.Errorf("h3 profile: version information: %w", err)
			}
			tp.Kind, tp.Bytes, tp.Shuffle = quic.TransportParameterVersionInformation, negotiableVersions(b), true
		default:
			return p, fmt.Errorf("h3 profile: unknown transport parameter kind %q", t.Kind)
		}
		if t.ID == 0x20 {
			fp.Datagrams = true
		}
		tp.Pinned = t.Pinned
		tps = append(tps, tp)
	}
	fp.Hellos = &profiles.HTTP3Hellos{First: first, Resumable: hello(true), ResumableEarlyData: early != earlyDataNone}
	fp.QUIC = &quic.Fingerprint{
		ClientHello:                first,
		TransportParameters:        tps,
		ShuffleTransportParameters: c.QUIC.ShuffleTransportParameters,
		RotateTransportParameters:  c.QUIC.RotateTransportParameters,
		MaxInitialCryptoData:       c.QUIC.MaxInitialCryptoData,
		InitialPacketNumberLen1:    c.QUIC.InitialPacketNumberLen == 1,
		InitialPaddingLast:         c.QUIC.InitialPaddingLast,
		DestConnIDLen:              c.QUIC.DestConnIDLen,
		FirstPacketNumber:          c.QUIC.FirstPacketNumber,
		Chaos:                      chaosModes[c.QUIC.Chaos],
		PadWithZeros:               c.QUIC.PadWithZeros,
	}
	if _, ok := chaosModes[c.QUIC.Chaos]; !ok {
		return p, fmt.Errorf("h3 profile: unknown chaos mode %q", c.QUIC.Chaos)
	}

	settings := map[uint64]uint64{}
	var order []uint64
	h3Datagram := false
	for _, s := range c.H3.Settings {
		var name string
		if len(s) == 1 && json.Unmarshal(s[0], &name) == nil && name == "GREASE" {
			fp.GreaseSetting = true
			continue
		}
		if len(s) != 2 {
			return p, fmt.Errorf("h3 profile: bad setting %s", s)
		}
		var id, value uint64
		if err := json.Unmarshal(s[0], &id); err != nil {
			return p, fmt.Errorf("h3 profile: setting id: %w", err)
		}
		if err := json.Unmarshal(s[1], &value); err != nil {
			return p, fmt.Errorf("h3 profile: setting value: %w", err)
		}
		order = append(order, id)
		if id == 0x33 {
			h3Datagram = value == 1
			continue // sent by the transport's datagram support
		}
		settings[id] = value
	}
	fp.H3Datagram = h3Datagram
	fp.Control = &http3.ClientFingerprint{
		GreaseFrame:       c.H3.GreaseFrame,
		GreaseFrameMaxLen: c.H3.GreaseFrameMaxLen,
		PriorityUpdates:   c.H3.PriorityUpdates,
		DefaultPriority:   c.H3.Priority,
		PriorityHeader:    c.H3.PriorityHeader,
		PriorityAfter:     c.H3.PriorityAfter,
		HeaderOrders:      c.H3.HeaderOrders,
	}
	if c.H3.MaxPushID != nil {
		fp.Control.SendMaxPushID, fp.Control.MaxPushID = true, *c.H3.MaxPushID
	}
	if q := c.H3.QPACK; q != nil {
		fp.QPACK = &http3.QPACKStreams{Open: q.Open, DecoderFirst: q.DecoderFirst, Eager: q.Eager, ZeroCapacity: q.ZeroCapacity}
	}
	pseudo := c.H3.PseudoHeaderOrder
	if len(pseudo) == 0 {
		pseudo = p.GetHttp3PseudoHeaderOrder()
	}
	np := profiles.NewClientProfile(p.GetClientHelloId(), p.GetSettings(), p.GetSettingsOrder(), p.GetPseudoHeaderOrder(),
		p.GetConnectionFlow(), p.GetPriorities(), p.GetHeaderPriority(), p.GetStreamID(), p.GetAllowHTTP(),
		settings, order, 0, pseudo, false)
	return np.WithHTTP3Fingerprint(fp), nil
}
