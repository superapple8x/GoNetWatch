package spoofer

import (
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
}
