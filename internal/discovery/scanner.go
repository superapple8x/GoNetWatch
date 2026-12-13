package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const (
	defaultRateLimit = 1 * time.Millisecond
	defaultIdleWait  = 1 * time.Second
	defaultMaxHosts  = 4096
	defaultPasses    = 3
	defaultRetryWait = 300 * time.Millisecond
	pcapPollTimeout  = 50 * time.Millisecond
	// ARP frames are 42-60 bytes (64 with 802.1Q VLAN); 128 B avoids 64 KiB kernel copies.
	arpSnapLen    = 128
	arpBufferSize = 512 * 1024
)

// ScanConfig controls the scanning behavior.
type ScanConfig struct {
	// RateLimit introduces a delay between ARP requests to avoid overrunning buffers.
	// Defaults to 1ms if unset or <= 0.
	RateLimit time.Duration
	// IdleWait is how long to wait for late replies after the final probe pass.
	// Defaults to 1s if unset or <= 0.
	IdleWait time.Duration
	// MaxHosts caps how many hosts we will probe in large subnets to avoid long scans.
	// Defaults to 4096 if unset. Set to 0 or a negative number to disable the cap.
	MaxHosts int
	// Passes is how many ARP probe passes to run (retrying only unanswered hosts).
	// Defaults to 3 if unset or <= 0.
	Passes int
	// Promisc controls whether we open the interface in promiscuous mode.
	// Defaults to true if unset.
	Promisc *bool
}

func applyDefaults(cfg *ScanConfig) ScanConfig {
	if cfg == nil {
		return ScanConfig{
			RateLimit: defaultRateLimit,
			IdleWait:  defaultIdleWait,
			MaxHosts:  defaultMaxHosts,
			Passes:    defaultPasses,
			Promisc:   ptrBool(true),
		}
	}

	out := *cfg
	if out.RateLimit <= 0 {
		out.RateLimit = defaultRateLimit
	}
	if out.IdleWait <= 0 {
		out.IdleWait = defaultIdleWait
	}
	if out.MaxHosts <= 0 {
		// Explicitly disable cap when zero or negative.
		out.MaxHosts = -1
	} else if out.MaxHosts < 512 {
		// Keep a sane minimum if capped.
		out.MaxHosts = 512
	}
	if out.Passes <= 0 {
		out.Passes = defaultPasses
	}
	if out.Promisc == nil {
		out.Promisc = ptrBool(true)
	}
	return out
}

// arpTransport abstracts the pcap handle for unit testing.
type arpTransport interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	WritePacketData([]byte) error
	LinkType() layers.LinkType
	Close()
}

func openARPHandle(interfaceName string, promisc bool) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("could not create pcap handle: %w", err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(arpSnapLen); err != nil {
		return nil, fmt.Errorf("could not set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(promisc); err != nil {
		return nil, fmt.Errorf("could not set promiscuous mode: %w", err)
	}
	if err := inactive.SetTimeout(pcapPollTimeout); err != nil {
		return nil, fmt.Errorf("could not set read timeout: %w", err)
	}
	if err := inactive.SetBufferSize(arpBufferSize); err != nil {
		return nil, fmt.Errorf("could not set buffer size: %w", err)
	}
	// Immediate mode ensures Linux libpcap (TPACKET_V3) delivers ARP replies
	// as soon as they arrive instead of buffering them until the block fills
	// or a long timeout expires.
	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("could not enable immediate mode: %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("could not open handle: %w", err)
	}
	if err := handle.SetBPFFilter("arp"); err != nil {
		handle.Close()
		return nil, fmt.Errorf("could not set BPF filter: %w", err)
	}
	return handle, nil
}

// Scan performs an ARP scan on the specified interface to discover hosts.
// It returns a list of discovered hosts.
func Scan(ctx context.Context, interfaceName string, cfg *ScanConfig) ([]Host, error) {
	config := applyDefaults(cfg)

	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("could not get interface: %v", err)
	}
	if len(iface.HardwareAddr) != 6 {
		return nil, fmt.Errorf("interface %s has no Ethernet MAC address", interfaceName)
	}

	var localIP net.IP
	var localNet *net.IPNet
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("could not get interface addresses: %v", err)
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				localIP = ip4
				localNet = ipnet
				break
			}
		}
	}
	if localIP == nil {
		return nil, errors.New("no IPv4 address found on interface")
	}

	handle, err := openARPHandle(interfaceName, *config.Promisc)
	if err != nil {
		return nil, err
	}
	defer handle.Close()

	return scanWithTransport(ctx, handle, iface.HardwareAddr, localIP, localNet, config)
}

func scanWithTransport(
	ctx context.Context,
	transport arpTransport,
	localMAC net.HardwareAddr,
	localIP net.IP,
	localNet *net.IPNet,
	config ScanConfig,
) ([]Host, error) {
	doneChan := make(chan struct{})
	discoveredHosts := make(map[uint32]Host)
	var mu sync.Mutex
	var wgReader sync.WaitGroup

	localIP4 := localIP.To4()
	if localIP4 == nil {
		return nil, errors.New("local IP is not IPv4")
	}
	localIPU32 := binary.BigEndian.Uint32(localIP4)

	linkType := transport.LinkType()
	if linkType == layers.LinkTypeNull {
		linkType = layers.LinkTypeEthernet
	}

	wgReader.Add(1)
	go func() {
		defer wgReader.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-doneChan:
				return
			default:
			}

			data, _, err := transport.ReadPacketData()
			if err != nil {
				if errors.Is(err, pcap.NextErrorTimeoutExpired) {
					continue
				}
				if errors.Is(err, io.EOF) {
					return
				}
				return
			}

			srcIPBytes, srcMACBytes, ok := parseARPReply(data, linkType)
			if !ok {
				continue
			}

			ipKey := binary.BigEndian.Uint32(srcIPBytes)
			if ipKey == localIPU32 || !localNet.Contains(net.IP(srcIPBytes)) {
				continue
			}

			mu.Lock()
			if _, exists := discoveredHosts[ipKey]; !exists {
				ip := make(net.IP, 4)
				copy(ip, srcIPBytes)
				mac := make(net.HardwareAddr, 6)
				copy(mac, srcMACBytes)
				discoveredHosts[ipKey] = Host{IP: ip, MAC: mac}
			}
			mu.Unlock()
		}
	}()

	var stopOnce sync.Once
	stopReader := func() {
		stopOnce.Do(func() {
			close(doneChan)
			wgReader.Wait()
		})
	}
	defer stopReader()

	start, end, ok := scanRange(localIP4, localNet, config.MaxHosts)
	if !ok {
		return nil, nil
	}

	passes := config.Passes
	if passes <= 0 {
		passes = defaultPasses
	}
	rateLimit := config.RateLimit
	totalHosts := uint64(end) - uint64(start) + 1
	// Keep large-subnet scans within typical 10-20s scan timeouts.
	if totalHosts > 1024 {
		if passes > 2 {
			passes = 2
		}
		if rateLimit > 500*time.Microsecond {
			rateLimit = 500 * time.Microsecond
		}
	}

	retryWait := defaultRetryWait
	if config.IdleWait < retryWait {
		retryWait = config.IdleWait
	}

	ticker := time.NewTicker(rateLimit)
	defer ticker.Stop()

	// Pre-build a single 60-byte Ethernet+ARP request template and mutate only
	// the 4-byte target IPv4 address (bytes 38..41) for each probe.
	var frame [60]byte
	if err := initARPRequestTemplate(&frame, localMAC, localIP4); err != nil {
		return nil, err
	}

	var (
		sent        int
		lastSendErr error
	)

	isDiscovered := func(ipKey uint32) bool {
		mu.Lock()
		_, exists := discoveredHosts[ipKey]
		mu.Unlock()
		return exists
	}

	for pass := 0; pass < passes; pass++ {
		passProbed := 0
		for cur := uint64(start); cur <= uint64(end); cur++ {
			ipKey := uint32(cur)
			if ipKey == localIPU32 {
				continue
			}
			if pass > 0 && isDiscovered(ipKey) {
				continue
			}

			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ticker.C:
			}

			passProbed++
			binary.BigEndian.PutUint32(frame[38:42], ipKey)
			if err := transport.WritePacketData(frame[:]); err != nil {
				lastSendErr = err
				continue
			}
			sent++
		}

		if sent == 0 && lastSendErr != nil {
			return nil, fmt.Errorf("failed to send ARP requests: %w", lastSendErr)
		}
		if passProbed == 0 {
			break
		}

		if pass < passes-1 && retryWait > 0 {
			gap := time.NewTimer(retryWait)
			select {
			case <-ctx.Done():
				gap.Stop()
				return nil, ctx.Err()
			case <-gap.C:
			}
		}
	}

	waitTimer := time.NewTimer(config.IdleWait)
	defer waitTimer.Stop()

	select {
	case <-ctx.Done():
	case <-waitTimer.C:
	}

	stopReader()

	mu.Lock()
	defer mu.Unlock()

	result := make([]Host, 0, len(discoveredHosts))
	for _, host := range discoveredHosts {
		result = append(result, host)
	}

	sort.Slice(result, func(i, j int) bool {
		return bytes.Compare(result[i].IP, result[j].IP) < 0
	})

	return result, nil
}

// scanRange computes the inclusive IPv4 host range [start, end] to probe within
// localNet. When the subnet has more hosts than maxHosts, the window is centered
// around localIP so nearby hosts (such as the local /24 and gateway) are probed.
func scanRange(localIP net.IP, localNet *net.IPNet, maxHosts int) (start, end uint32, ok bool) {
	ip4 := localIP.To4()
	if ip4 == nil || localNet == nil {
		return 0, 0, false
	}
	ones, bits := localNet.Mask.Size()
	if bits == 128 && ones >= 96 {
		ones -= 96
	}
	mask := net.CIDRMask(ones, 32)
	netIP := ip4.Mask(mask).To4()
	if netIP == nil {
		return 0, 0, false
	}
	netU := binary.BigEndian.Uint32(netIP)
	maskU := binary.BigEndian.Uint32(mask)
	bcastU := netU | ^maskU

	if bcastU <= netU+1 {
		return 0, 0, false
	}

	firstHost := uint64(netU) + 1
	lastHost := uint64(bcastU) - 1
	total := lastHost - firstHost + 1

	if maxHosts > 0 && total > uint64(maxHosts) {
		localU := uint64(binary.BigEndian.Uint32(ip4))
		half := uint64(maxHosts) / 2
		winStart := firstHost
		if localU > firstHost+half {
			winStart = localU - half
		}
		if winStart+uint64(maxHosts)-1 > lastHost {
			winStart = lastHost - uint64(maxHosts) + 1
		}
		return uint32(winStart), uint32(winStart + uint64(maxHosts) - 1), true
	}

	return uint32(firstHost), uint32(lastHost), true
}

func ptrBool(v bool) *bool {
	return &v
}

func initARPRequestTemplate(frame *[60]byte, srcMAC net.HardwareAddr, srcIP4 net.IP) error {
	if len(srcMAC) != 6 || len(srcIP4) != 4 {
		return errors.New("invalid local MAC or IPv4 address")
	}
	// Ethernet header (14 bytes): broadcast dst, local src, EtherType ARP (0x0806).
	for i := 0; i < 6; i++ {
		frame[i] = 0xff
	}
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], 0x0806)
	// ARP header (28 bytes): Ethernet(1), IPv4(0x0800), hw=6, proto=4, op=Request(1).
	binary.BigEndian.PutUint16(frame[14:16], 1)
	binary.BigEndian.PutUint16(frame[16:18], 0x0800)
	frame[18] = 6
	frame[19] = 4
	binary.BigEndian.PutUint16(frame[20:22], 1)
	copy(frame[22:28], srcMAC)
	copy(frame[28:32], srcIP4)
	// Bytes 32..37 (target MAC) and 42..59 (Ethernet padding) stay zero.
	return nil
}

// parseARPReply extracts source IPv4 and MAC slices from an ARP reply without
// allocating a gopacket.Packet on the common Ethernet path (including 802.1Q).
func parseARPReply(data []byte, linkType layers.LinkType) (srcIP, srcMAC []byte, ok bool) {
	if linkType == layers.LinkTypeEthernet {
		off := 14
		if len(data) < 42 {
			return nil, nil, false
		}
		ethType := binary.BigEndian.Uint16(data[12:14])
		if ethType == 0x8100 { // 802.1Q VLAN
			if len(data) < 46 {
				return nil, nil, false
			}
			ethType = binary.BigEndian.Uint16(data[16:18])
			off = 18
		}
		if ethType != 0x0806 {
			return nil, nil, false
		}
		arp := data[off:]
		if binary.BigEndian.Uint16(arp[0:2]) != 1 ||
			binary.BigEndian.Uint16(arp[2:4]) != 0x0800 ||
			arp[4] != 6 || arp[5] != 4 ||
			binary.BigEndian.Uint16(arp[6:8]) != 2 {
			return nil, nil, false
		}
		return arp[14:18], arp[8:14], true
	}

	packet := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
	arpLayer := packet.Layer(layers.LayerTypeARP)
	if arpLayer == nil {
		return nil, nil, false
	}
	arp := arpLayer.(*layers.ARP)
	if arp.Operation != layers.ARPReply || len(arp.SourceProtAddress) != 4 || len(arp.SourceHwAddress) != 6 {
		return nil, nil, false
	}
	return arp.SourceProtAddress, arp.SourceHwAddress, true
}
