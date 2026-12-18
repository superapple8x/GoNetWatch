package spoofer

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type fakeARPHandle struct {
	dropProbes int
	probesSent int
	replyMAC   net.HardwareAddr
	replyIP    net.IP
	inbox      chan []byte
}

func newFakeARPHandle(replyIP net.IP, replyMAC net.HardwareAddr, dropProbes int) *fakeARPHandle {
	return &fakeARPHandle{
		dropProbes: dropProbes,
		replyMAC:   replyMAC,
		replyIP:    replyIP,
		inbox:      make(chan []byte, 16),
	}
}

func (f *fakeARPHandle) LinkType() layers.LinkType { return layers.LinkTypeEthernet }
func (f *fakeARPHandle) Close()                    {}

func (f *fakeARPHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	select {
	case pkt := <-f.inbox:
		return pkt, gopacket.CaptureInfo{CaptureLength: len(pkt), Length: len(pkt)}, nil
	case <-time.After(10 * time.Millisecond):
		return nil, gopacket.CaptureInfo{}, pcap.NextErrorTimeoutExpired
	}
}

func (f *fakeARPHandle) WritePacketData(data []byte) error {
	f.probesSent++
	if f.replyMAC == nil || f.probesSent <= f.dropProbes {
		return nil
	}
	pkt := gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.Default)
	req := pkt.Layer(layers.LayerTypeARP).(*layers.ARP)

	eth := layers.Ethernet{
		SrcMAC:       f.replyMAC,
		DstMAC:       net.HardwareAddr(req.SourceHwAddress),
		EthernetType: layers.EthernetTypeARP,
	}
	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPReply,
		SourceHwAddress:   []byte(f.replyMAC),
		SourceProtAddress: []byte(f.replyIP.To4()),
		DstHwAddress:      req.SourceHwAddress,
		DstProtAddress:    req.SourceProtAddress,
	}
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, &eth, &arp)
	f.inbox <- buf.Bytes()
	return nil
}

func TestResolveMACWithHandleRetriesAndResolves(t *testing.T) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	targetIP := net.IPv4(192, 168, 100, 240).To4()
	wantMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}

	h := newFakeARPHandle(targetIP, wantMAC, 2)
	got, err := resolveMACWithHandle(h, srcMAC, srcIP, targetIP, 300*time.Millisecond, 25*time.Millisecond)
	if err != nil {
		t.Fatalf("resolveMACWithHandle failed: %v", err)
	}
	if got.String() != wantMAC.String() {
		t.Fatalf("got MAC %s, want %s", got, wantMAC)
	}
	if h.probesSent != 3 {
		t.Fatalf("sent %d probes, want 3", h.probesSent)
	}
}

func TestResolveMACWithHandleTimeout(t *testing.T) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	targetIP := net.IPv4(192, 168, 100, 240).To4()

	h := newFakeARPHandle(targetIP, nil, 0)
	_, err := resolveMACWithHandle(h, srcMAC, srcIP, targetIP, 80*time.Millisecond, 25*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if h.probesSent < 2 {
		t.Fatalf("expected multiple retry probes before timeout, got %d", h.probesSent)
	}
	if !errors.Is(err, ErrARPTimeout) {
		t.Fatalf("got err %v, want ErrARPTimeout", err)
	}
}

func TestTXOnlyBPFFilterCompiles(t *testing.T) {
	insns, err := pcap.CompileBPFFilter(layers.LinkTypeEthernet, txOnlySnapLen, txOnlyBPFFilter)
	if err != nil {
		t.Fatalf("CompileBPFFilter(%q) failed: %v", txOnlyBPFFilter, err)
	}
	if len(insns) == 0 {
		t.Fatal("expected non-empty BPF program")
	}
}

func TestBuildARPFrameMatchesGopacket(t *testing.T) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	dstMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	dstIP := net.IPv4(192, 168, 100, 1).To4()

	for _, tc := range []struct {
		name      string
		op        uint16
		ethDst    net.HardwareAddr
		targetMAC net.HardwareAddr
	}{
		{"request", layers.ARPRequest, broadcastEthMAC, zeroEthMAC},
		{"reply", layers.ARPReply, dstMAC, dstMAC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildARPFrame(tc.op, srcMAC, srcIP, tc.ethDst, tc.targetMAC, dstIP)
			if err != nil {
				t.Fatalf("buildARPFrame: %v", err)
			}
			eth := layers.Ethernet{SrcMAC: srcMAC, DstMAC: tc.ethDst, EthernetType: layers.EthernetTypeARP}
			arp := layers.ARP{
				AddrType:          layers.LinkTypeEthernet,
				Protocol:          layers.EthernetTypeIPv4,
				HwAddressSize:     6,
				ProtAddressSize:   4,
				Operation:         tc.op,
				SourceHwAddress:   []byte(srcMAC),
				SourceProtAddress: []byte(srcIP),
				DstHwAddress:      []byte(tc.targetMAC),
				DstProtAddress:    []byte(dstIP),
			}
			buf := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &arp); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:], buf.Bytes()) {
				t.Fatalf("frame mismatch:\ngot:  %x\nwant: %x", got[:], buf.Bytes())
			}
		})
	}
}

func TestBuildARPFrameFromSeparatesEthernetAndSHA(t *testing.T) {
	hostMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	targetMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}
	targetIP := net.IPv4(192, 168, 100, 240).To4()
	gatewayIP := net.IPv4(192, 168, 100, 1).To4()

	frame, err := buildARPFrameFrom(layers.ARPReply, hostMAC, targetMAC, targetIP, targetMAC, targetMAC, gatewayIP)
	if err != nil {
		t.Fatal(err)
	}
	packet := gopacket.NewPacket(frame[:], layers.LinkTypeEthernet, gopacket.Default)
	eth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	arp := packet.Layer(layers.LayerTypeARP).(*layers.ARP)
	if !bytes.Equal(eth.SrcMAC, hostMAC) {
		t.Fatalf("Ethernet source = %v, want host %v", eth.SrcMAC, hostMAC)
	}
	if !bytes.Equal(arp.SourceHwAddress, targetMAC) {
		t.Fatalf("ARP SHA = %v, want target %v", arp.SourceHwAddress, targetMAC)
	}
}

type staleReplyHandle struct {
	stale     []byte
	sentStale bool
	staleAt   time.Time
}

func (s *staleReplyHandle) LinkType() layers.LinkType      { return layers.LinkTypeEthernet }
func (s *staleReplyHandle) Close()                         {}
func (s *staleReplyHandle) WritePacketData(_ []byte) error { return nil }
func (s *staleReplyHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if !s.sentStale {
		s.sentStale = true
		return s.stale, gopacket.CaptureInfo{Timestamp: s.staleAt, CaptureLength: len(s.stale), Length: len(s.stale)}, nil
	}
	time.Sleep(10 * time.Millisecond)
	return nil, gopacket.CaptureInfo{}, pcap.NextErrorTimeoutExpired
}

func TestResolveMACIgnoresStaleReply(t *testing.T) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	targetMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	targetIP := net.IPv4(192, 168, 100, 240).To4()

	staleFrame, err := buildARPFrame(layers.ARPReply, targetMAC, targetIP, srcMAC, srcMAC, srcIP)
	if err != nil {
		t.Fatal(err)
	}
	h := &staleReplyHandle{
		stale:   staleFrame[:],
		staleAt: time.Now().Add(-5 * time.Second),
	}
	_, err = resolveMACWithHandle(h, srcMAC, srcIP, targetIP, 50*time.Millisecond, 25*time.Millisecond)
	if !errors.Is(err, ErrARPTimeout) {
		t.Fatalf("expected stale reply to be ignored and time out, got %v", err)
	}
}

func TestExtractARPReplyMACVLAN(t *testing.T) {
	targetMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	targetIP := net.IPv4(10, 0, 0, 5).To4()
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcIP := net.IPv4(10, 0, 0, 1).To4()

	base, err := buildARPFrame(layers.ARPReply, targetMAC, targetIP, srcMAC, srcMAC, srcIP)
	if err != nil {
		t.Fatal(err)
	}
	// Insert 4-byte 802.1Q VLAN tag (TPID 0x8100, VID 100) before EtherType 0x0806.
	vlanFrame := make([]byte, 0, len(base)+4)
	vlanFrame = append(vlanFrame, base[:12]...)
	vlanFrame = append(vlanFrame, 0x81, 0x00, 0x00, 0x64)
	vlanFrame = append(vlanFrame, base[12:]...)

	got := extractARPReplyMAC(vlanFrame, layers.LinkTypeEthernet, srcMAC, srcIP, targetIP)
	if got.String() != targetMAC.String() {
		t.Fatalf("VLAN ARP MAC = %v, want %v", got, targetMAC)
	}
}

func TestExtractARPReplyMACRejectsInvalidOrSpoofedFrames(t *testing.T) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	targetIP := net.IPv4(192, 168, 100, 1).To4()
	validMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	otherMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	otherIP := net.IPv4(192, 168, 100, 99).To4()

	makeReply := func(ethSrc, sha, tha net.HardwareAddr, spa, tpa net.IP) []byte {
		eth := layers.Ethernet{
			SrcMAC:       ethSrc,
			DstMAC:       tha,
			EthernetType: layers.EthernetTypeARP,
		}
		arp := layers.ARP{
			AddrType:          layers.LinkTypeEthernet,
			Protocol:          layers.EthernetTypeIPv4,
			HwAddressSize:     6,
			ProtAddressSize:   4,
			Operation:         layers.ARPReply,
			SourceHwAddress:   []byte(sha),
			SourceProtAddress: []byte(spa),
			DstHwAddress:      []byte(tha),
			DstProtAddress:    []byte(tpa),
		}
		buf := gopacket.NewSerializeBuffer()
		_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, &eth, &arp)
		return buf.Bytes()
	}

	cases := []struct {
		name  string
		frame []byte
	}{
		{"zero SHA", makeReply(zeroEthMAC, zeroEthMAC, srcMAC, targetIP, srcIP)},
		{"broadcast SHA", makeReply(broadcastEthMAC, broadcastEthMAC, srcMAC, targetIP, srcIP)},
		{"multicast SHA", makeReply(net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 1}, net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 1}, srcMAC, targetIP, srcIP)},
		{"self MAC reflection", makeReply(srcMAC, srcMAC, srcMAC, targetIP, srcIP)},
		{"ethernet src mismatch", makeReply(otherMAC, validMAC, srcMAC, targetIP, srcIP)},
		{"wrong TPA", makeReply(validMAC, validMAC, srcMAC, targetIP, otherIP)},
		{"wrong THA", makeReply(validMAC, validMAC, otherMAC, targetIP, srcIP)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractARPReplyMAC(tc.frame, layers.LinkTypeEthernet, srcMAC, srcIP, targetIP); got != nil {
				t.Fatalf("expected nil MAC for %s, got %v", tc.name, got)
			}
		})
	}
}

type conflictARPHandle struct {
	replies [][]byte
	idx     int
}

func (c *conflictARPHandle) LinkType() layers.LinkType      { return layers.LinkTypeEthernet }
func (c *conflictARPHandle) Close()                         {}
func (c *conflictARPHandle) WritePacketData(_ []byte) error { return nil }
func (c *conflictARPHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if c.idx < len(c.replies) {
		pkt := c.replies[c.idx]
		c.idx++
		return pkt, gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(pkt), Length: len(pkt)}, nil
	}
	time.Sleep(10 * time.Millisecond)
	return nil, gopacket.CaptureInfo{}, pcap.NextErrorTimeoutExpired
}

func TestResolveMACDetectsConflictingReplies(t *testing.T) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	targetIP := net.IPv4(192, 168, 100, 1).To4()
	realGW := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	attacker := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x99}

	f1, err := buildARPFrame(layers.ARPReply, attacker, targetIP, srcMAC, srcMAC, srcIP)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := buildARPFrame(layers.ARPReply, realGW, targetIP, srcMAC, srcMAC, srcIP)
	if err != nil {
		t.Fatal(err)
	}

	h := &conflictARPHandle{replies: [][]byte{f1[:], f2[:]}}
	_, err = resolveMACWithHandle(h, srcMAC, srcIP, targetIP, 300*time.Millisecond, 25*time.Millisecond)
	if !errors.Is(err, ErrARPConflict) {
		t.Fatalf("expected ErrARPConflict, got %v", err)
	}
}

func BenchmarkBuildARPFrame(b *testing.B) {
	srcMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	dstMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	srcIP := net.IPv4(192, 168, 100, 10).To4()
	dstIP := net.IPv4(192, 168, 100, 1).To4()
	b.ReportAllocs()
	var sink [60]byte
	for i := 0; i < b.N; i++ {
		f, err := buildARPFrame(2, srcMAC, srcIP, dstMAC, dstMAC, dstIP)
		if err != nil {
			b.Fatal(err)
		}
		sink = f
	}
	_ = sink
}
