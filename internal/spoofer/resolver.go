package spoofer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const (
	resolverPollTimeout   = 50 * time.Millisecond
	resolverRetryInterval = 400 * time.Millisecond
	// ARP frames are 42-60 bytes (64 with 802.1Q VLAN); 128 B avoids 64 KiB kernel copies.
	arpSnapLen        = 128
	resolverBufSize   = 256 * 1024
	staleReplySlack   = 5 * time.Millisecond
)

var (
	// ErrARPTimeout is returned when no matching ARP reply arrives before the deadline.
	ErrARPTimeout   = errors.New("timeout waiting for ARP reply")
	broadcastEthMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	zeroEthMAC      = net.HardwareAddr{0, 0, 0, 0, 0, 0}
)

type arpHandle interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	WritePacketData([]byte) error
	LinkType() layers.LinkType
	Close()
}

func openARPResolverHandle(interfaceName string) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("failed to create pcap handle: %w", err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(arpSnapLen); err != nil {
		return nil, fmt.Errorf("failed to set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(true); err != nil {
		return nil, fmt.Errorf("failed to set promiscuous mode: %w", err)
	}
	if err := inactive.SetTimeout(resolverPollTimeout); err != nil {
		return nil, fmt.Errorf("failed to set read timeout: %w", err)
	}
	if err := inactive.SetBufferSize(resolverBufSize); err != nil {
		return nil, fmt.Errorf("failed to set buffer size: %w", err)
	}
	// Immediate mode ensures Linux libpcap (TPACKET_V3) delivers ARP replies
	// as soon as they arrive instead of buffering them in kernel ring blocks.
	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("failed to enable immediate mode: %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("failed to open handle: %w", err)
	}
	if err := handle.SetBPFFilter("arp"); err != nil {
		handle.Close()
		return nil, fmt.Errorf("failed to set BPF filter: %w", err)
	}
	return handle, nil
}

func interfaceIPv4Identity(interfaceName string) (net.HardwareAddr, net.IP, error) {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get interface %s: %v", interfaceName, err)
	}
	if len(iface.HardwareAddr) != 6 {
		return nil, nil, fmt.Errorf("interface %s has no Ethernet MAC address", interfaceName)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get interface addresses: %v", err)
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return iface.HardwareAddr, ip4, nil
			}
		}
	}
	return nil, nil, errors.New("could not determine source IP for interface")
}

// ARPResolver reuses a single lightweight ARP pcap handle across repeated
// liveness probes instead of opening, compiling BPF, and closing a handle on
// every probe interval. Not safe for concurrent use by multiple goroutines.
type ARPResolver struct {
	iface  string
	srcMAC net.HardwareAddr
	srcIP  net.IP
	handle arpHandle
}

// NewARPResolver opens a reusable ARP resolver handle on interfaceName.
func NewARPResolver(interfaceName string) (*ARPResolver, error) {
	srcMAC, srcIP, err := interfaceIPv4Identity(interfaceName)
	if err != nil {
		return nil, err
	}
	handle, err := openARPResolverHandle(interfaceName)
	if err != nil {
		return nil, err
	}
	return &ARPResolver{
		iface:  interfaceName,
		srcMAC: srcMAC,
		srcIP:  srcIP,
		handle: handle,
	}, nil
}

// Close releases the underlying pcap handle. Safe to call multiple times.
func (r *ARPResolver) Close() {
	if r == nil || r.handle == nil {
		return
	}
	r.handle.Close()
	r.handle = nil
}

// Resolve sends an ARP request for ipStr using the persistent handle and waits
// up to timeout for a fresh reply.
func (r *ARPResolver) Resolve(ipStr string, timeout time.Duration) (net.HardwareAddr, error) {
	if r == nil || r.handle == nil {
		return nil, errors.New("ARP resolver is closed")
	}
	targetIP := net.ParseIP(ipStr)
	if targetIP == nil || targetIP.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	return resolveMACWithHandle(r.handle, r.srcMAC, r.srcIP, targetIP.To4(), timeout, resolverRetryInterval)
}

// GetMAC resolves the MAC address for a given IP on the specified network interface.
// It sends an ARP broadcast request and waits for a reply (3s timeout).
func GetMAC(ipStr string, interfaceName string) (net.HardwareAddr, error) {
	return GetMACWithTimeout(ipStr, interfaceName, 3*time.Second)
}

// GetMACWithTimeout resolves the MAC address with a caller-controlled timeout.
// A short timeout (e.g. 2s) is suitable for periodic liveness probes.
func GetMACWithTimeout(ipStr string, interfaceName string, timeout time.Duration) (net.HardwareAddr, error) {
	targetIP := net.ParseIP(ipStr)
	if targetIP == nil || targetIP.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ipStr)
	}
	targetIP = targetIP.To4()

	srcMAC, srcIP, err := interfaceIPv4Identity(interfaceName)
	if err != nil {
		return nil, err
	}

	handle, err := openARPResolverHandle(interfaceName)
	if err != nil {
		return nil, err
	}
	defer handle.Close()

	return resolveMACWithHandle(handle, srcMAC, srcIP, targetIP, timeout, resolverRetryInterval)
}

func resolveMACWithHandle(
	handle arpHandle,
	srcMAC net.HardwareAddr,
	srcIP, targetIP net.IP,
	timeout, retryInterval time.Duration,
) (net.HardwareAddr, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if retryInterval <= 0 {
		retryInterval = resolverRetryInterval
	}
	targetIP4 := targetIP.To4()
	if targetIP4 == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %v", targetIP)
	}

	reqFrame, err := buildARPFrame(1, srcMAC, srcIP, broadcastEthMAC, zeroEthMAC, targetIP4)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize packet: %v", err)
	}

	linkType := handle.LinkType()
	if linkType == layers.LinkTypeNull {
		linkType = layers.LinkTypeEthernet
	}

	// Record probeStart before transmission so reused handles ignore any
	// stale ARP replies that were already queued in the kernel ring buffer.
	probeStart := time.Now().Add(-staleReplySlack)
	if err := handle.WritePacketData(reqFrame[:]); err != nil {
		return nil, fmt.Errorf("failed to write packet: %v", err)
	}

	deadline := time.Now().Add(timeout)
	nextRetry := time.Now().Add(retryInterval)

	for time.Now().Before(deadline) {
		data, ci, err := handle.ReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				if time.Now().After(nextRetry) && time.Now().Before(deadline) {
					_ = handle.WritePacketData(reqFrame[:])
					nextRetry = time.Now().Add(retryInterval)
				}
				continue
			}
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read ARP reply: %w", err)
		}

		if !ci.Timestamp.IsZero() && ci.Timestamp.Before(probeStart) {
			continue
		}

		if mac := extractARPReplyMAC(data, linkType, targetIP4); mac != nil {
			return mac, nil
		}

		if time.Now().After(nextRetry) && time.Now().Before(deadline) {
			_ = handle.WritePacketData(reqFrame[:])
			nextRetry = time.Now().Add(retryInterval)
		}
	}

	return nil, ErrARPTimeout
}

// extractARPReplyMAC parses an Ethernet+ARP reply directly from raw bytes
// (supporting an optional 802.1Q VLAN tag) to avoid per-packet gopacket
// allocations; non-Ethernet link types fall back to gopacket.
func extractARPReplyMAC(data []byte, linkType layers.LinkType, targetIP4 net.IP) net.HardwareAddr {
	if linkType == layers.LinkTypeEthernet {
		off := 14
		if len(data) < 42 {
			return nil
		}
		ethType := binary.BigEndian.Uint16(data[12:14])
		if ethType == 0x8100 { // 802.1Q VLAN
			if len(data) < 46 {
				return nil
			}
			ethType = binary.BigEndian.Uint16(data[16:18])
			off = 18
		}
		if ethType != 0x0806 {
			return nil
		}
		arp := data[off:]
		if binary.BigEndian.Uint16(arp[0:2]) != 1 || // Ethernet
			binary.BigEndian.Uint16(arp[2:4]) != 0x0800 || // IPv4
			arp[4] != 6 || arp[5] != 4 ||
			binary.BigEndian.Uint16(arp[6:8]) != 2 { // ARPReply
			return nil
		}
		if !bytes.Equal(arp[14:18], targetIP4) {
			return nil
		}
		mac := make(net.HardwareAddr, 6)
		copy(mac, arp[8:14])
		return mac
	}

	packet := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
	if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
		arpPacket := arpLayer.(*layers.ARP)
		if arpPacket.Operation == layers.ARPReply &&
			len(arpPacket.SourceHwAddress) == 6 &&
			bytes.Equal(arpPacket.SourceProtAddress, targetIP4) {
			return net.HardwareAddr(append([]byte(nil), arpPacket.SourceHwAddress...))
		}
	}
	return nil
}

func serializeARPRequest(srcMAC net.HardwareAddr, srcIP, targetIP net.IP) ([]byte, error) {
	frame, err := buildARPFrame(1, srcMAC, srcIP, broadcastEthMAC, zeroEthMAC, targetIP)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(frame))
	copy(out, frame[:])
	return out, nil
}
