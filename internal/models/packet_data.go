package models

import "time"

// PacketData holds the extracted information from a network packet.
type PacketData struct {
	Timestamp time.Time
	SrcIP     string
	DstIP     string
	SrcMAC    string // Ethernet source (lowercase), used to learn MITM target IPv6 addresses
	SrcPort   int
	DstPort   int
	Protocol  string
	Length    int

	// Layer 7 Metadata (Phase 5)
	DNS           *DNSMessage
	DNSInvalid    bool
	SNI, HTTPHost string
	Hostname      string // Best available hostname (SNI > DNS > HTTP)
	IsBroadcast   bool   // True when destination MAC is Ethernet broadcast (ff:ff:ff:ff:ff:ff)
}

// DNSMessage represents one decoded standard DNS question or reply.
type DNSMessage struct {
	Name                string
	ID, Type, Class     uint16
	Response, Truncated bool
	Code                uint8
}
