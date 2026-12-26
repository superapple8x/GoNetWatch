package models

import "time"

// PacketData holds the extracted information from a network packet.
type PacketData struct {
	Timestamp time.Time
	SrcIP     string
	DstIP     string
	SrcMAC    string // Ethernet or SLL source (lowercase), used for device identity and MITM target IPv6 learning
	SrcPort   int
	DstPort   int
	Protocol  string
	Length    int

	// L3/L4 fingerprint scalars (inline, pointer-free so normal frames add zero heap allocations).
	TTL       uint8
	DF        bool
	TCPFlags  uint16
	TCPWindow uint16

	// Layer 7 / Passive Fingerprint Metadata
	DNS           *DNSMessage
	DNSInvalid    bool
	SNI, HTTPHost string
	Hostname      string // Best available hostname (SNI > DNS > HTTP)
	IsBroadcast   bool   // True when destination MAC is Ethernet broadcast (ff:ff:ff:ff:ff:ff)
	FP            *FingerprintData
}

// FingerprintData holds optional handshake, option, and broadcast metadata
// extracted by the passive fingerprint capture layout.
type FingerprintData struct {
	TCPOptions      [40]byte
	TCPOptionsLen   uint8
	JA4, JA3        string
	UserAgent       string
	HTTPServer      string
	DHCPMsgType     uint8
	DHCPClientMAC   string
	DHCPVendorClass string
	DHCPHostname    string
	NBNSName        string
	// NBNSNetbiosName carries the NBSTAT RDATA names table (tshark field
	// nbns.netbios_name): the responder's own registered names. NBNSName is
	// the echoed query name, which active probes turn into wildcard garbage.
	NBNSNetbiosName string
}

// IsInitialSYN reports whether the packet is a TCP initial SYN (SYN=1, ACK=0).
func (p PacketData) IsInitialSYN() bool {
	return p.Protocol == "TCP" && (p.TCPFlags&0x0012) == 0x0002
}

// IsSYN reports whether the packet is TCP with the SYN flag set (initial SYN,
// SYN-ACK, or any other SYN-flagged combination).
func (p PacketData) IsSYN() bool {
	return p.Protocol == "TCP" && (p.TCPFlags&0x0002) != 0
}

// IsSYNACK reports whether the packet is a TCP SYN-ACK reply (SYN=1, ACK=1).
func (p PacketData) IsSYNACK() bool {
	return p.Protocol == "TCP" && (p.TCPFlags&0x0012) == 0x0012
}

// DNSMessage represents one decoded standard DNS question or reply.
type DNSMessage struct {
	Name                string
	ID, Type, Class     uint16
	Response, Truncated bool
	Code                uint8
}
