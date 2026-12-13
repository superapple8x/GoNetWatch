package spoofer

import (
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

	if err := inactive.SetSnapLen(65536); err != nil {
		return nil, fmt.Errorf("failed to set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(true); err != nil {
		return nil, fmt.Errorf("failed to set promiscuous mode: %w", err)
	}
	if err := inactive.SetTimeout(resolverPollTimeout); err != nil {
		return nil, fmt.Errorf("failed to set read timeout: %w", err)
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

	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("failed to get interface %s: %v", interfaceName, err)
	}
	if len(iface.HardwareAddr) != 6 {
		return nil, fmt.Errorf("interface %s has no Ethernet MAC address", interfaceName)
	}

	var srcIP net.IP
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("failed to get interface addresses: %v", err)
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				srcIP = ip4
				break
			}
		}
	}
	if srcIP == nil {
		return nil, errors.New("could not determine source IP for interface")
	}

	handle, err := openARPResolverHandle(interfaceName)
	if err != nil {
		return nil, err
	}
	defer handle.Close()

	return resolveMACWithHandle(handle, iface.HardwareAddr, srcIP, targetIP, timeout, resolverRetryInterval)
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

	reqBytes, err := serializeARPRequest(srcMAC, srcIP, targetIP)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize packet: %v", err)
	}

	linkType := handle.LinkType()
	if linkType == layers.LinkTypeNull {
		linkType = layers.LinkTypeEthernet
	}

	if err := handle.WritePacketData(reqBytes); err != nil {
		return nil, fmt.Errorf("failed to write packet: %v", err)
	}

	deadline := time.Now().Add(timeout)
	nextRetry := time.Now().Add(retryInterval)

	for time.Now().Before(deadline) {
		data, _, err := handle.ReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				if time.Now().After(nextRetry) && time.Now().Before(deadline) {
					_ = handle.WritePacketData(reqBytes)
					nextRetry = time.Now().Add(retryInterval)
				}
				continue
			}
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("failed to read ARP reply: %w", err)
		}

		packet := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
		if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
			arpPacket := arpLayer.(*layers.ARP)
			if arpPacket.Operation == layers.ARPReply &&
				len(arpPacket.SourceHwAddress) == 6 &&
				net.IP(arpPacket.SourceProtAddress).Equal(targetIP) {
				return net.HardwareAddr(append([]byte(nil), arpPacket.SourceHwAddress...)), nil
			}
		}

		if time.Now().After(nextRetry) && time.Now().Before(deadline) {
			_ = handle.WritePacketData(reqBytes)
			nextRetry = time.Now().Add(retryInterval)
		}
	}

	return nil, errors.New("timeout waiting for ARP reply")
}

func serializeARPRequest(srcMAC net.HardwareAddr, srcIP, targetIP net.IP) ([]byte, error) {
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: []byte(srcIP.To4()),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    []byte(targetIP.To4()),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &arp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
