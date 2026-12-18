// Package arpcap centralizes lightweight libpcap handle setup and zero-alloc
// Ethernet/802.1Q ARP frame parsing shared by network discovery and MITM ARP resolution.
package arpcap

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const (
	// ARP frames are 42-60 bytes (64 with 802.1Q VLAN); 128 B avoids 64 KiB kernel copies.
	SnapLen = 128

	OpRequest uint16 = 1
	OpReply   uint16 = 2
)

// OpenHandle opens an immediate-mode libpcap handle filtered to ARP traffic.
func OpenHandle(interfaceName string, promisc bool, bufferSize int, pollTimeout time.Duration) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("create pcap handle: %w", err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(SnapLen); err != nil {
		return nil, fmt.Errorf("set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(promisc); err != nil {
		return nil, fmt.Errorf("set promiscuous mode: %w", err)
	}
	if err := inactive.SetTimeout(pollTimeout); err != nil {
		return nil, fmt.Errorf("set read timeout: %w", err)
	}
	if err := inactive.SetBufferSize(bufferSize); err != nil {
		return nil, fmt.Errorf("set buffer size: %w", err)
	}
	// Immediate mode ensures Linux libpcap (TPACKET_V3) delivers ARP replies
	// as soon as they arrive instead of buffering them in kernel ring blocks.
	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("enable immediate mode: %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("open pcap handle: %w", err)
	}
	if err := handle.SetBPFFilter("arp"); err != nil {
		handle.Close()
		return nil, fmt.Errorf("set BPF filter: %w", err)
	}
	return handle, nil
}

// ARPFrame holds zero-copy slices parsed from an Ethernet/802.1Q IPv4 ARP packet.
// Returned slices alias the input packet buffer.
type ARPFrame struct {
	Op     uint16
	EthSrc []byte // 6-byte Ethernet source MAC when LinkTypeEthernet, nil otherwise
	SHA    []byte // 6-byte ARP sender hardware address
	SPA    []byte // 4-byte ARP sender protocol address
	THA    []byte // 6-byte ARP target hardware address
	TPA    []byte // 4-byte ARP target protocol address
}

// ParseARPFrame extracts the full Ethernet source and ARP sender/target fields
// directly from raw Ethernet (including optional 802.1Q VLAN) bytes without heap
// allocation; non-Ethernet link types fall back to gopacket.
func ParseARPFrame(data []byte, linkType layers.LinkType) (ARPFrame, bool) {
	if linkType == layers.LinkTypeEthernet {
		off := 14
		if len(data) < 42 {
			return ARPFrame{}, false
		}
		ethType := binary.BigEndian.Uint16(data[12:14])
		if ethType == 0x8100 { // 802.1Q VLAN
			if len(data) < 46 {
				return ARPFrame{}, false
			}
			ethType = binary.BigEndian.Uint16(data[16:18])
			off = 18
		}
		if ethType != 0x0806 {
			return ARPFrame{}, false
		}
		arp := data[off:]
		if binary.BigEndian.Uint16(arp[0:2]) != 1 || // Ethernet
			binary.BigEndian.Uint16(arp[2:4]) != 0x0800 || // IPv4
			arp[4] != 6 || arp[5] != 4 {
			return ARPFrame{}, false
		}
		return ARPFrame{
			Op:     binary.BigEndian.Uint16(arp[6:8]),
			EthSrc: data[6:12],
			SHA:    arp[8:14],
			SPA:    arp[14:18],
			THA:    arp[18:24],
			TPA:    arp[24:28],
		}, true
	}

	packet := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
	arpLayer := packet.Layer(layers.LayerTypeARP)
	if arpLayer == nil {
		return ARPFrame{}, false
	}
	arp := arpLayer.(*layers.ARP)
	if len(arp.SourceProtAddress) != 4 || len(arp.SourceHwAddress) != 6 ||
		len(arp.DstProtAddress) != 4 || len(arp.DstHwAddress) != 6 {
		return ARPFrame{}, false
	}
	var ethSrc []byte
	if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		if src := ethLayer.(*layers.Ethernet).SrcMAC; len(src) == 6 {
			ethSrc = src
		}
	}
	return ARPFrame{
		Op:     arp.Operation,
		EthSrc: ethSrc,
		SHA:    arp.SourceHwAddress,
		SPA:    arp.SourceProtAddress,
		THA:    arp.DstHwAddress,
		TPA:    arp.DstProtAddress,
	}, true
}

// ParseFrame extracts the ARP opcode, sender IPv4, and sender MAC directly from
// raw Ethernet (including optional 802.1Q VLAN) bytes without heap allocation;
// non-Ethernet link types fall back to gopacket. Returned slices alias data.
func ParseFrame(data []byte, linkType layers.LinkType) (op uint16, srcIP, srcMAC []byte, ok bool) {
	f, ok := ParseARPFrame(data, linkType)
	if !ok {
		return 0, nil, nil, false
	}
	return f.Op, f.SPA, f.SHA, true
}

// IsValidUnicastMAC reports whether mac is a 6-byte non-zero unicast MAC address.
func IsValidUnicastMAC(mac []byte) bool {
	if len(mac) != 6 || mac[0]&1 != 0 {
		return false
	}
	for _, b := range mac {
		if b != 0 {
			return true
		}
	}
	return false
}
