package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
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
	unicastTo   map[string][]string         // target IP -> Ethernet dst MACs seen on probes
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
		unicastTo:   make(map[string][]string),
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
	ethLayer := pkt.Layer(layers.LayerTypeEthernet)
	arpLayer := pkt.Layer(layers.LayerTypeARP)
	if arpLayer == nil {
		return nil
	}
	req := arpLayer.(*layers.ARP)
	dstIP := net.IP(req.DstProtAddress).String()

	f.mu.Lock()
	f.sentIPs = append(f.sentIPs, dstIP)
	f.probeCounts[dstIP]++
	if ethLayer != nil {
		eth := ethLayer.(*layers.Ethernet)
		if !bytes.Equal(eth.DstMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
			f.unicastTo[dstIP] = append(f.unicastTo[dstIP], eth.DstMAC.String())
		}
	}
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
	mac3 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03}
	otherMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	mcastMAC := net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}

	// Inject noise that must all be rejected:
	// an ARP request (cannot poison discovery), an RFC 5227 ARP probe (0.0.0.0),
	// multicast sender MAC, out-of-subnet reply, unsolicited reply to another host,
	// Ethernet-source/ARP-SHA mismatch, and self reply.
	noiseRequest := buildARPPacket(layers.ARPRequest, mac3, net.IPv4(192, 168, 1, 13), net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, localIP)
	noiseProbe := buildARPPacket(layers.ARPRequest, otherMAC, net.IPv4(0, 0, 0, 0), net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, net.IPv4(192, 168, 1, 12))
	noiseMulticastMAC := buildARPPacket(layers.ARPReply, mcastMAC, net.IPv4(192, 168, 1, 11), localMAC, localIP)
	noiseOutOfSubnet := buildARPPacket(layers.ARPReply, otherMAC, net.IPv4(10, 0, 0, 5), localMAC, localIP)
	noiseThirdParty := buildARPPacket(layers.ARPReply, mac3, net.IPv4(192, 168, 1, 13), otherMAC, net.IPv4(192, 168, 1, 12))
	noiseSelf := buildARPPacket(layers.ARPReply, localMAC, localIP, localMAC, localIP)

	// Forged reply where Ethernet source MAC differs from ARP SHA.
	forgedEth := buildARPPacket(layers.ARPReply, mac3, net.IPv4(192, 168, 1, 13), localMAC, localIP)
	copy(forgedEth[6:12], otherMAC)

	tr := newFakeTransport(map[string]net.HardwareAddr{
		"192.168.1.14": mac2,
		"192.168.1.9":  mac1,
	}, noiseRequest, noiseProbe, noiseMulticastMAC, noiseOutOfSubnet, noiseThirdParty, forgedEth, noiseSelf)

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
	if hosts[0].IP.String() != "192.168.1.9" || hosts[0].MAC.String() != mac1.String() || hosts[0].Conflict {
		t.Fatalf("hosts[0] = %+v, want 192.168.1.9 / %s (no conflict)", hosts[0], mac1)
	}
	if hosts[1].IP.String() != "192.168.1.14" || hosts[1].MAC.String() != mac2.String() || hosts[1].Conflict {
		t.Fatalf("hosts[1] = %+v, want 192.168.1.14 / %s (no conflict)", hosts[1], mac2)
	}
}

func TestScanWithTransportFlagsARPConflict(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/29")

	realMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	spoofMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x99}

	// Competing solicited ARP reply for 192.168.1.9 from a different MAC.
	competing := buildARPPacket(layers.ARPReply, spoofMAC, net.IPv4(192, 168, 1, 9), localMAC, localIP)
	tr := newFakeTransport(map[string]net.HardwareAddr{
		"192.168.1.9": realMAC,
	}, competing)

	cfg := ScanConfig{
		RateLimit: time.Millisecond,
		IdleWait:  40 * time.Millisecond,
		MaxHosts:  512,
		Passes:    1,
		Promisc:   ptrBool(true),
	}

	// Inject the legitimate reply after the competing reply arrives so both are observed.
	tr.extra = append(tr.extra, buildARPPacket(layers.ARPReply, realMAC, net.IPv4(192, 168, 1, 9), localMAC, localIP))

	hosts, err := scanWithTransport(context.Background(), tr, localMAC, localIP, localNet, cfg)
	if err != nil {
		t.Fatalf("scanWithTransport returned error: %v", err)
	}
	if len(hosts) != 1 || hosts[0].IP.String() != "192.168.1.9" {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}
	if !hosts[0].Conflict {
		t.Fatalf("expected Conflict=true when two MACs answer for 192.168.1.9, got %+v", hosts[0])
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

	gotIP, gotMAC, ok := parseARPHost(vlan, layers.LinkTypeEthernet, dstMAC, dstIP)
	if !ok || net.IP(gotIP).String() != "192.168.1.9" || net.HardwareAddr(gotMAC).String() != srcMAC.String() {
		t.Fatalf("VLAN parse failed: ok=%v ip=%v mac=%v", ok, net.IP(gotIP), net.HardwareAddr(gotMAC))
	}
}

func TestParseARPCache(t *testing.T) {
	fixture := strings.Join([]string{
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.168.100.1    0x1         0x2         aa:bb:cc:dd:ee:01     *        wlp147s0",
		"192.168.100.240  0x1         0x2         aa:bb:cc:dd:ee:f0     *        wlp147s0",
		"192.168.100.55   0x1         0x0         00:00:00:00:00:00     *        wlp147s0",
		"192.168.100.99   0x1         0x2         01:00:5e:00:00:01     *        wlp147s0",
		"10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:99     *        eth0",
	}, "\n")

	hosts := parseARPCache(strings.NewReader(fixture), "wlp147s0")
	if len(hosts) != 2 {
		t.Fatalf("got %d cached hosts, want 2: %+v", len(hosts), hosts)
	}
	if hosts[0].IP.String() != "192.168.100.1" || hosts[1].IP.String() != "192.168.100.240" {
		t.Fatalf("unexpected cached hosts: %+v", hosts)
	}
}

func TestPassStrideAndOffsetCoversAllHosts(t *testing.T) {
	for _, n := range []uint64{1, 6, 14, 254, 1022, 4096} {
		for pass := 0; pass < 6; pass++ {
			stride, offset := passStrideAndOffset(pass, n)
			seen := make([]bool, n)
			pos := offset % n
			var first, last uint64
			for i := uint64(0); i < n; i++ {
				if i == 0 {
					first = pos
				}
				if i == n-1 {
					last = pos
				}
				if seen[pos] {
					t.Fatalf("n=%d pass=%d revisited index %d", n, pass, pos)
				}
				seen[pos] = true
				pos += stride
				if pos >= n {
					pos -= n
				}
			}
			if n > 1 && pass == 0 && (first != 0 || last != n-1) {
				t.Fatalf("pass 0 should be ascending: first=%d last=%d", first, last)
			}
			if n > 1 && pass == 1 && (first != n-1 || last != 0) {
				t.Fatalf("pass 1 should be descending: first=%d last=%d", first, last)
			}
		}
	}
}

func TestScanWithTransportUnicastProbesKnownHosts(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/29")
	knownMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09}

	tr := newFakeTransport(map[string]net.HardwareAddr{
		"192.168.1.14": knownMAC,
	})
	cfg := ScanConfig{
		RateLimit: time.Millisecond,
		IdleWait:  30 * time.Millisecond,
		Passes:    2,
		KnownHosts: []Host{
			{IP: net.IPv4(192, 168, 1, 14).To4(), MAC: knownMAC},
		},
		Promisc: ptrBool(true),
	}

	hosts, err := scanWithTransport(context.Background(), tr, localMAC, localIP, localNet, cfg)
	if err != nil {
		t.Fatalf("scanWithTransport error: %v", err)
	}
	if len(hosts) != 1 || hosts[0].IP.String() != "192.168.1.14" {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}
	if dsts := tr.unicastTo["192.168.1.14"]; len(dsts) == 0 || dsts[0] != knownMAC.String() {
		t.Fatalf("expected unicast probe to %s, got %v", knownMAC, dsts)
	}
}

func TestScanWithTransportReturnsPartialResultsOnDeadline(t *testing.T) {
	localMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	localIP := net.IPv4(192, 168, 1, 10).To4()
	_, localNet, _ := net.ParseCIDR("192.168.1.10/24")
	mac1 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}

	tr := newFakeTransport(map[string]net.HardwareAddr{
		"192.168.1.1": mac1,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	cfg := ScanConfig{
		RateLimit: 2 * time.Millisecond,
		IdleWait:  100 * time.Millisecond,
		Passes:    5,
		Promisc:   ptrBool(true),
	}
	hosts, err := scanWithTransport(ctx, tr, localMAC, localIP, localNet, cfg)
	if err != nil {
		t.Fatalf("expected partial results without error on deadline, got err=%v", err)
	}
	if len(hosts) != 1 || hosts[0].IP.String() != "192.168.1.1" {
		t.Fatalf("got hosts=%+v, want [192.168.1.1]", hosts)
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
		ip, mac, ok := parseARPHost(reply, layers.LinkTypeEthernet, localMAC, localIP)
		if !ok || len(ip) != 4 || len(mac) != 6 {
			b.Fatal("parse failed")
		}
	}
}
