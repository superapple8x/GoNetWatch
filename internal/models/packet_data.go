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
	Hostname    string // Best available hostname (SNI > DNS > HTTP)
	IsBroadcast bool   // True when destination MAC is Ethernet broadcast (ff:ff:ff:ff:ff:ff)
}
