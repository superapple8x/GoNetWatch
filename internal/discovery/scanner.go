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

	if err := inactive.SetSnapLen(65536); err != nil {
		return nil, fmt.Errorf("could not set snaplen: %w", err)
	}
	if err := inactive.SetPromisc(promisc); err != nil {
		return nil, fmt.Errorf("could not set promiscuous mode: %w", err)
	}
	if err := inactive.SetTimeout(pcapPollTimeout); err != nil {
		return nil, fmt.Errorf("could not set read timeout: %w", err)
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
	discoveredHosts := make(map[string]Host)
	var mu sync.Mutex
	var wgReader sync.WaitGroup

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

			packet := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
			arpLayer := packet.Layer(layers.LayerTypeARP)
			if arpLayer == nil {
				continue
			}
			arp := arpLayer.(*layers.ARP)
			if arp.Operation != layers.ARPReply {
				continue
			}
			if len(arp.SourceProtAddress) != 4 || len(arp.SourceHwAddress) != 6 {
				continue
			}

			ip := net.IP(append([]byte(nil), arp.SourceProtAddress...))
			if !localNet.Contains(ip) || ip.Equal(localIP) {
				continue
			}
			mac := net.HardwareAddr(append([]byte(nil), arp.SourceHwAddress...))

			mu.Lock()
			if _, exists := discoveredHosts[ip.String()]; !exists {
				discoveredHosts[ip.String()] = Host{IP: ip, MAC: mac}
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

	start, end, ok := scanRange(localIP, localNet, config.MaxHosts)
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

	var (
		sent        int
		lastSendErr error
		probeIP     = make(net.IP, 4)
	)

	isDiscovered := func(ip net.IP) bool {
		mu.Lock()
		_, exists := discoveredHosts[ip.String()]
		mu.Unlock()
		return exists
	}

	for pass := 0; pass < passes; pass++ {
		passProbed := 0
		for cur := uint64(start); cur <= uint64(end); cur++ {
			binary.BigEndian.PutUint32(probeIP, uint32(cur))
			if probeIP.Equal(localIP) {
				continue
			}
			if pass > 0 && isDiscovered(probeIP) {
				continue
			}

			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ticker.C:
			}

			passProbed++
			if err := sendARPRequest(transport, localMAC, localIP, probeIP); err != nil {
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

// sendARPRequest sends a single ARP request.
func sendARPRequest(transport arpTransport, srcMAC net.HardwareAddr, srcIP, dstIP net.IP) error {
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
		DstProtAddress:    []byte(dstIP.To4()),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &arp); err != nil {
		return err
	}
	return transport.WritePacketData(buf.Bytes())
}
