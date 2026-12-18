package spoofer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"gonetwatch/internal/arpcap"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const (
	resolverPollTimeout    = 50 * time.Millisecond
	resolverRetryInterval  = 400 * time.Millisecond
	resolverConflictWindow = 30 * time.Millisecond
	resolverBufSize        = 256 * 1024
	staleReplySlack        = 5 * time.Millisecond
)

var (
	// ErrARPTimeout is returned when no matching ARP reply arrives before the deadline.
	ErrARPTimeout = errors.New("timeout waiting for ARP reply")
	// ErrARPConflict is returned when multiple distinct MAC addresses claim the same IP.
	ErrARPConflict  = errors.New("conflicting ARP replies received")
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
	return arpcap.OpenHandle(interfaceName, true, resolverBufSize, resolverPollTimeout)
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

	srcIP4 := srcIP.To4()
	if srcIP4 == nil {
		return nil, fmt.Errorf("invalid source IPv4 address: %v", srcIP)
	}
	if !arpcap.IsValidUnicastMAC(srcMAC) {
		return nil, fmt.Errorf("invalid source MAC address: %v", srcMAC)
	}

	reqFrame, err := buildARPFrame(1, srcMAC, srcIP4, broadcastEthMAC, zeroEthMAC, targetIP4)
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
	var resolved net.HardwareAddr
	var confirmUntil time.Time

	for {
		now := time.Now()
		if resolved != nil && !now.Before(confirmUntil) {
			return resolved, nil
		}
		if !now.Before(deadline) {
			break
		}

		data, ci, err := handle.ReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				if resolved == nil && time.Now().After(nextRetry) && time.Now().Before(deadline) {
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

		if mac := extractARPReplyMAC(data, linkType, srcMAC, srcIP4, targetIP4); mac != nil {
			if resolved == nil {
				resolved = mac
				confirmUntil = time.Now().Add(resolverConflictWindow)
				if confirmUntil.After(deadline) {
					confirmUntil = deadline
				}
				continue
			}
			if !bytes.Equal(resolved, mac) {
				return nil, fmt.Errorf("%w for %s: %s and %s", ErrARPConflict, targetIP4, resolved, mac)
			}
		}

		if resolved == nil && time.Now().After(nextRetry) && time.Now().Before(deadline) {
			_ = handle.WritePacketData(reqFrame[:])
			nextRetry = time.Now().Add(retryInterval)
		}
	}

	if resolved != nil {
		return resolved, nil
	}
	return nil, ErrARPTimeout
}

// extractARPReplyMAC parses and validates an Ethernet+ARP reply directly from
// raw bytes (supporting an optional 802.1Q VLAN tag). It rejects non-unicast
// MACs, self-MAC reflections, Ethernet-source/ARP-SHA mismatches, and replies
// not addressed to our probe identity.
func extractARPReplyMAC(data []byte, linkType layers.LinkType, srcMAC net.HardwareAddr, srcIP4, targetIP4 net.IP) net.HardwareAddr {
	f, ok := arpcap.ParseARPFrame(data, linkType)
	if !ok || f.Op != arpcap.OpReply || !bytes.Equal(f.SPA, targetIP4) {
		return nil
	}
	if !arpcap.IsValidUnicastMAC(f.SHA) {
		return nil
	}
	if len(srcMAC) == 6 && bytes.Equal(f.SHA, srcMAC) {
		return nil
	}
	if len(f.EthSrc) == 6 && !bytes.Equal(f.EthSrc, f.SHA) {
		return nil
	}
	if len(srcIP4) == 4 && !bytes.Equal(f.TPA, srcIP4) {
		return nil
	}
	if len(srcMAC) == 6 && !bytes.Equal(f.THA, srcMAC) {
		return nil
	}
	mac := make(net.HardwareAddr, 6)
	copy(mac, f.SHA)
	return mac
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
