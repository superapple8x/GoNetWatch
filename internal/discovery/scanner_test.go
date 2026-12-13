package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type fakeTransport struct {
	mu          sync.Mutex
	replies     map[string]net.HardwareAddr // target IP -> replying MAC
	dropFirst   map[string]int              // target IP -> number of initial probes to drop
	probeCounts map[string]int              // target IP -> probes seen so far
	extra       [][]byte                    // extra packets injected on first read
	extraOut    bool
	inbox       chan []byte
	writeErr    error
	sentIPs     []string
	closed      bool
}

func newFakeTransport(replies map[string]net.HardwareAddr, extra ...[]byte) *fakeTransport {
	return &fakeTransport{
		replies:     replies,
		dropFirst:   make(map[string]int),
		probeCounts: make(map[string]int),
		extra:       extra,
		inbox:       make(chan []byte, 512),
	}
}

func (f *fakeTransport) LinkType() layers.LinkType {
	return layers.LinkTypeEthernet
}

func (f *fakeTransport) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

func (f *fakeTransport) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	f.mu.Lock()
	if !f.extraOut && len(f.extra) > 0 {
		pkt := f.extra[0]
		f.extra = f.extra[1:]
		if len(f.extra) == 0 {
			f.extraOut = true
		}
		f.mu.Unlock()
		return pkt, gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}, nil
	}
	f.mu.Unlock()

	select {
	case pkt := <-f.inbox:
		return pkt, gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}, nil
	case <-time.After(10 * time.Millisecond):
		return nil, gopacket.CaptureInfo{}, pcap.NextErrorTimeoutExpired
	}
}

func (f *fakeTransport) WritePacketData(data []byte) error {
	f.mu.Lock()
	writeErr := f.writeErr
	f.mu.Unlock()
	if writeErr != nil {
		return writeErr
	}

	pkt := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.Default)
	arpLayer := pkt.Layer(layers.LayerTypeARP)
	if arpLayer == nil {
		return nil
	}
	req := arpLayer.(*layers.ARP)
	dstIP := net.IP(req.DstProtAddress).String()

	f.mu.Lock()
	f.sentIPs = append(f.sentIPs, dstIP)
	f.probeCounts[dstIP]++
	attempt := f.probeCounts[dstIP]
	drop := f.dropFirst[dstIP]
	mac, ok := f.replies[dstIP]
	f.mu.Unlock()

	if ok && attempt > drop {
		replyBytes := buildARPPacket(layers.ARPReply, mac, net.IP(req.DstProtAddress), net.HardwareAddr(req.SourceHwAddress), net.IP(req.SourceProtAddress))
		// Send duplicate replies to verify deduplication.
		f.inbox <- replyBytes
		f.inbox <- replyBytes
	}
	return nil
}

func buildARPPacket(op uint16, srcMAC net.HardwareAddr, srcIP net.IP, dstMAC net.HardwareAddr, dstIP net.IP) []byte {
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeARP,
	}
	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         op,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: []byte(srcIP.To4()),
		DstHwAddress:      []byte(dstMAC),
		DstProtAddress:    []byte(dstIP.To4()),
	}
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, &eth, &arp)
	return buf.Bytes()
}

func TestScanWithTransportDiscoversAndFiltersHosts(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/29") // hosts .9 .. .14

	mac1 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	mac2 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	otherMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}

	// Inject noise: an ARP request, an out-of-subnet reply, and a reply from our own IP.
	noiseRequest := buildARPPacket(layers.ARPRequest, otherMAC, net.IPv4(192, 168, 1, 13), net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, localIP)
	noiseOutOfSubnet := buildARPPacket(layers.ARPReply, otherMAC, net.IPv4(10, 0, 0, 5), localMAC, localIP)
	noiseSelf := buildARPPacket(layers.ARPReply, localMAC, localIP, localMAC, localIP)

	tr := newFakeTransport(map[string]net.HardwareAddr{
		"192.168.1.14": mac2,
		"192.168.1.9":  mac1,
	}, noiseRequest, noiseOutOfSubnet, noiseSelf)

	cfg := ScanConfig{
		RateLimit: time.Millisecond,
		IdleWait:  40 * time.Millisecond,
		MaxHosts:  512,
		Promisc:   ptrBool(true),
	}

	hosts, err := scanWithTransport(context.Background(), tr, localMAC, localIP, localNet, cfg)
	if err != nil {
		t.Fatalf("scanWithTransport returned error: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts, want 2: %+v", len(hosts), hosts)
	}
	if hosts[0].IP.String() != "192.168.1.9" || hosts[0].MAC.String() != mac1.String() {
		t.Fatalf("hosts[0] = %+v, want 192.168.1.9 / %s", hosts[0], mac1)
	}
	if hosts[1].IP.String() != "192.168.1.14" || hosts[1].MAC.String() != mac2.String() {
		t.Fatalf("hosts[1] = %+v, want 192.168.1.14 / %s", hosts[1], mac2)
	}
}

func TestScanWithTransportReturnsSendErrorWhenAllProbesFail(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/29")

	tr := newFakeTransport(nil)
	tr.writeErr = errors.New("network is down")

	cfg := ScanConfig{
		RateLimit: time.Millisecond,
		IdleWait:  20 * time.Millisecond,
		MaxHosts:  512,
		Promisc:   ptrBool(true),
	}

	_, err := scanWithTransport(context.Background(), tr, localMAC, localIP, localNet, cfg)
	if err == nil {
		t.Fatal("expected error when all ARP sends fail, got nil")
	}
}

func TestScanWithTransportRespectsContextCancellation(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/24")

	tr := newFakeTransport(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cfg := ScanConfig{
		RateLimit: 10 * time.Millisecond,
		IdleWait:  50 * time.Millisecond,
		MaxHosts:  512,
		Promisc:   ptrBool(true),
	}

	_, err := scanWithTransport(ctx, tr, localMAC, localIP, localNet, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got err %v, want context.Canceled", err)
	}
}

func TestScanWithTransportRetriesUnansweredHosts(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/29") // hosts .9 .. .14

	fastMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	sleepyMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}

	tr := newFakeTransport(map[string]net.HardwareAddr{
		"192.168.1.9":  fastMAC,
		"192.168.1.14": sleepyMAC,
	})
	// Simulate a Wi-Fi / power-saving host that drops the first 2 probes.
	tr.dropFirst["192.168.1.14"] = 2

	cfg := ScanConfig{
		RateLimit: time.Millisecond,
		IdleWait:  40 * time.Millisecond,
		MaxHosts:  512,
		Passes:    3,
		Promisc:   ptrBool(true),
	}

	hosts, err := scanWithTransport(context.Background(), tr, localMAC, localIP, localNet, cfg)
	if err != nil {
		t.Fatalf("scanWithTransport returned error: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts, want 2: %+v", len(hosts), hosts)
	}
	if tr.probeCounts["192.168.1.9"] != 1 {
		t.Fatalf("fast host was probed %d times, want 1 (should be skipped on retries)", tr.probeCounts["192.168.1.9"])
	}
	if tr.probeCounts["192.168.1.14"] != 3 {
		t.Fatalf("sleepy host was probed %d times, want 3", tr.probeCounts["192.168.1.14"])
	}
}

func ipToStr(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return net.IP(b[:]).String()
}

func TestScanRange(t *testing.T) {
	cases := []struct {
		name      string
		cidr      string
		maxHosts  int
		wantStart string
		wantEnd   string
		wantOK    bool
	}{
		{
			name:      "full /24",
			cidr:      "192.168.1.42/24",
			maxHosts:  4096,
			wantStart: "192.168.1.1",
			wantEnd:   "192.168.1.254",
			wantOK:    true,
		},
		{
			name:      "large /16 centered around localIP",
			cidr:      "10.0.50.10/16",
			maxHosts:  4096,
			wantStart: "10.0.42.10",
			wantEnd:   "10.0.58.9",
			wantOK:    true,
		},
		{
			name:      "large /16 clamped at start",
			cidr:      "10.0.1.5/16",
			maxHosts:  4096,
			wantStart: "10.0.0.1",
			wantEnd:   "10.0.16.0",
			wantOK:    true,
		},
		{
			name:      "large /16 clamped at end",
			cidr:      "10.0.255.250/16",
			maxHosts:  4096,
			wantStart: "10.0.239.255",
			wantEnd:   "10.0.255.254",
			wantOK:    true,
		},
		{
			name:     "/31 has no host range",
			cidr:     "192.168.1.0/31",
			maxHosts: 4096,
			wantOK:   false,
		},
		{
			name:     "/32 has no host range",
			cidr:     "192.168.1.1/32",
			maxHosts: 4096,
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, ipnet, err := net.ParseCIDR(tc.cidr)
			if err != nil {
				t.Fatalf("ParseCIDR(%q): %v", tc.cidr, err)
			}
			start, end, ok := scanRange(ip, ipnet, tc.maxHosts)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got := ipToStr(start); got != tc.wantStart {
				t.Fatalf("start = %s, want %s", got, tc.wantStart)
			}
			if got := ipToStr(end); got != tc.wantEnd {
				t.Fatalf("end = %s, want %s", got, tc.wantEnd)
			}
		})
	}
}

func TestParseARPReplyVLAN(t *testing.T) {
	srcMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	dstMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcIP := net.IPv4(192, 168, 1, 9).To4()
	dstIP := net.IPv4(192, 168, 1, 10).To4()
	base := buildARPPacket(layers.ARPReply, srcMAC, srcIP, dstMAC, dstIP)
	vlan := make([]byte, 0, len(base)+4)
	vlan = append(vlan, base[:12]...)
	vlan = append(vlan, 0x81, 0x00, 0x00, 0x0a)
	vlan = append(vlan, base[12:]...)

	gotIP, gotMAC, ok := parseARPReply(vlan, layers.LinkTypeEthernet)
	if !ok || net.IP(gotIP).String() != "192.168.1.9" || net.HardwareAddr(gotMAC).String() != srcMAC.String() {
		t.Fatalf("VLAN parse failed: ok=%v ip=%v mac=%v", ok, net.IP(gotIP), net.HardwareAddr(gotMAC))
	}
}

func BenchmarkARPProbeTemplateAndParse(b *testing.B) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	reply := buildARPPacket(layers.ARPReply, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}, net.IPv4(192, 168, 1, 9).To4(), localMAC, localIP)

	var frame [60]byte
	if err := initARPRequestTemplate(&frame, localMAC, localIP); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint32(frame[38:42], uint32(0xc0a80101+i%254))
		ip, mac, ok := parseARPReply(reply, layers.LinkTypeEthernet)
		if !ok || len(ip) != 4 || len(mac) != 6 {
			b.Fatal("parse failed")
		}
	}
}
