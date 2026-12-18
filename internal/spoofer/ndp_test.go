package spoofer

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func routeLine(dest, plen, nexthop, metric, flags, iface string) string {
	return fmt.Sprintf("%s %s 00000000000000000000000000000000 00 %s %s 00000011 00000000 %s %s",
		dest, plen, nexthop, metric, flags, iface)
}

func TestParseIPv6RouteTable(t *testing.T) {
	zero := strings.Repeat("0", 32)
	r := strings.NewReader(strings.Join([]string{
		routeLine("fd7a115ca1e000000000000000000053", "80", zero, "00000400", "00000001", "tailscale0"),
		routeLine(zero, "00", "fe800000000000000000000000000002", "00000100", "00000003", "wlp147s0"),
		routeLine(zero, "00", "fe800000000000000000000000000001", "00000258", "00000003", "wlp147s0"),
		routeLine(zero, "00", "fe800000000000000000000000000009", "00000000", "00000003", "lo"),
		"malformed",
	}, "\n"))

	gw, err := parseIPv6RouteTable(r, "wlp147s0")
	if err != nil {
		t.Fatal(err)
	}
	if !gw.Equal(net.ParseIP("fe80::2")) {
		t.Fatalf("gateway = %v, want fe80::2 (lowest metric)", gw)
	}
	if _, err := parseIPv6RouteTable(strings.NewReader(routeLine(zero, "00", "fe800000000000000000000000000001", "00000100", "00000003", "eth0")), "wlp147s0"); err == nil {
		t.Fatal("expected no-gateway error for a different interface")
	}
}

func TestBuildNAFrame(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	srcIP := net.ParseIP("fe80::1")
	dstIP := net.ParseIP("ff02::1")
	targetIP := net.ParseIP("fe80::1")
	const flags = naFlagRouter | naFlagOverride

	frame, err := buildNAFrame(srcMAC, dstMAC, srcMAC, srcIP, dstIP, targetIP, flags)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != naFrameLen {
		t.Fatalf("frame length = %d, want %d", len(frame), naFrameLen)
	}

	packet := gopacket.NewPacket(frame[:], layers.LinkTypeEthernet, gopacket.Default)
	eth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip6 := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	icmp := packet.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6)
	na := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement).(*layers.ICMPv6NeighborAdvertisement)
	if eth.EthernetType != layers.EthernetTypeIPv6 || !bytes.Equal(eth.SrcMAC, srcMAC) || !bytes.Equal(eth.DstMAC, dstMAC) {
		t.Fatalf("bad Ethernet header: %+v", eth)
	}
	if ip6.HopLimit != 255 || ip6.NextHeader != layers.IPProtocolICMPv6 || !ip6.SrcIP.Equal(srcIP) || !ip6.DstIP.Equal(dstIP) {
		t.Fatalf("bad IPv6 header: %+v", ip6)
	}
	if icmp.TypeCode != layers.CreateICMPv6TypeCode(icmpv6NeighborAdvertisement, 0) {
		t.Fatalf("bad ICMPv6 type: %v", icmp.TypeCode)
	}
	if na.Flags != flags || !na.Router() || na.Solicited() || !na.Override() || !na.TargetAddress.Equal(targetIP) {
		t.Fatalf("bad NA: flags=%#x target=%v", na.Flags, na.TargetAddress)
	}
	if len(na.Options) != 1 || na.Options[0].Type != layers.ICMPv6OptTargetAddress || !bytes.Equal(na.Options[0].Data, srcMAC) {
		t.Fatalf("bad TLLA option: %+v", na.Options)
	}

	// Independently generate the same frame with gopacket; the checksum and
	// all field encodings must match byte-for-byte.
	buf := gopacket.NewSerializeBuffer()
	ethWant := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6}
	ipWant := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: srcIP, DstIP: dstIP}
	icmpWant := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(icmpv6NeighborAdvertisement, 0)}
	icmpWant.SetNetworkLayerForChecksum(ipWant)
	naWant := &layers.ICMPv6NeighborAdvertisement{
		Flags:         flags,
		TargetAddress: targetIP,
		Options:       layers.ICMPv6Options{{Type: layers.ICMPv6OptTargetAddress, Data: []byte(srcMAC)}},
	}
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ethWant, ipWant, icmpWant, naWant); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame[:], buf.Bytes()) {
		t.Fatalf("frame mismatch\n got: %x\nwant: %x", frame[:], buf.Bytes())
	}
}

func TestNAFlagCombinations(t *testing.T) {
	srcMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	gateway := net.ParseIP("fe80::1")
	for _, tc := range []struct {
		name                    string
		flags                   byte
		dst                     net.IP
		router, solicited, over bool
	}{
		{"target-unsolicited", naFlagRouter | naFlagOverride, net.ParseIP("ff02::1"), true, false, true},
		{"target-unicast", naFlagRouter | naFlagSolicited | naFlagOverride, net.ParseIP("fe80::abcd"), true, true, true},
		{"gateway", naFlagSolicited | naFlagOverride, gateway, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame, err := buildNAFrame(srcMAC, dstMAC, srcMAC, gateway, tc.dst, gateway, tc.flags)
			if err != nil {
				t.Fatal(err)
			}
			packet := gopacket.NewPacket(frame[:], layers.LinkTypeEthernet, gopacket.Default)
			na := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement).(*layers.ICMPv6NeighborAdvertisement)
			if na.Flags != tc.flags || na.Router() != tc.router || na.Solicited() != tc.solicited || na.Override() != tc.over {
				t.Fatalf("flags=%#x (R=%v S=%v O=%v), want %#x (R=%v S=%v O=%v)",
					na.Flags, na.Router(), na.Solicited(), na.Override(), tc.flags, tc.router, tc.solicited, tc.over)
			}
		})
	}
}

func TestBuildNAFrameRejectsShortAddresses(t *testing.T) {
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	ip := net.ParseIP("fe80::1")
	if _, err := buildNAFrame(mac[:5], mac, mac, ip, ip, ip, naFlagOverride); err == nil {
		t.Fatal("accepted short MAC")
	}
	if _, err := buildNAFrame(mac, mac, mac, nil, ip, ip, naFlagOverride); err == nil {
		t.Fatal("accepted nil IP")
	}
	if _, err := buildNAFrame(mac, mac, nil, ip, ip, ip, naFlagOverride); err == nil {
		t.Fatal("accepted nil TLLA")
	}
	// Reject IPv4 and IPv4-mapped IPv6 (4-in-6) addresses.
	for _, bad := range []net.IP{
		net.ParseIP("192.168.1.1"),
		net.IPv4(192, 168, 1, 1),
		net.ParseIP("::ffff:192.168.1.1"),
		net.IPv6unspecified,
	} {
		if _, err := buildNAFrame(mac, mac, mac, bad, ip, ip, naFlagOverride); err == nil {
			t.Fatalf("accepted invalid srcIP %v", bad)
		}
		if _, err := buildNAFrame(mac, mac, mac, ip, bad, ip, naFlagOverride); err == nil {
			t.Fatalf("accepted invalid dstIP %v", bad)
		}
		if _, err := buildNAFrame(mac, mac, mac, ip, ip, bad, naFlagOverride); err == nil {
			t.Fatalf("accepted invalid targetIP %v", bad)
		}
	}
	// Reject multicast source or target, and non-unicast ethSrc/TLLA.
	mcast := net.ParseIP("ff02::1")
	if _, err := buildNAFrame(mac, mac, mac, mcast, ip, ip, naFlagOverride); err == nil {
		t.Fatal("accepted multicast srcIP")
	}
	if _, err := buildNAFrame(mac, mac, mac, ip, ip, mcast, naFlagOverride); err == nil {
		t.Fatal("accepted multicast targetIP")
	}
	mcastMAC := net.HardwareAddr{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
	if _, err := buildNAFrame(mac, mac, mcastMAC, ip, ip, ip, naFlagOverride); err == nil {
		t.Fatal("accepted multicast TLLA")
	}
}

func TestBuildNAFrameCorrectiveTLLA(t *testing.T) {
	hostMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	targetMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	gatewayMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	gateway := net.ParseIP("fe80::1")

	frame, err := buildNAFrame(hostMAC, targetMAC, gatewayMAC, gateway, net.ParseIP("fe80::abcd"), gateway,
		naFlagRouter|naFlagSolicited|naFlagOverride)
	if err != nil {
		t.Fatal(err)
	}
	packet := gopacket.NewPacket(frame[:], layers.LinkTypeEthernet, gopacket.Default)
	eth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	na := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement).(*layers.ICMPv6NeighborAdvertisement)
	if !bytes.Equal(eth.SrcMAC, hostMAC) {
		t.Fatalf("Ethernet source = %v, want host %v", eth.SrcMAC, hostMAC)
	}
	if len(na.Options) != 1 || !bytes.Equal(na.Options[0].Data, gatewayMAC) {
		t.Fatalf("TLLA = %+v, want %v", na.Options, gatewayMAC)
	}
}

func TestObserveTargetIPv6(t *testing.T) {
	hostMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	gatewayMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	targetMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	e := &Engine{
		HostMAC:      hostMAC,
		GatewayMAC:   gatewayMAC,
		GatewayIPv6:  net.ParseIP("fe80::1"),
		TargetMAC:    targetMAC,
		ipv6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")},
		hostIP6: map[netip.Addr]struct{}{
			netip.MustParseAddr("2001:db8::9999"): {},
			netip.MustParseAddr("fe80::9999"):     {},
		},
		stopChan: make(chan struct{}),
	}

	if e.ObserveTargetIPv6("192.168.1.5") {
		t.Fatal("IPv4 address accepted as target IPv6")
	}
	if e.ObserveTargetIPv6("2606:4700::1") {
		t.Fatal("off-link global IPv6 address accepted as target IPv6")
	}
	if e.ObserveTargetIPv6("2001:db8:1::abcd") {
		t.Fatal("adjacent-prefix off-link IPv6 address accepted as target IPv6")
	}
	if e.ObserveTargetIPv6("fe80::1") {
		t.Fatal("gateway IPv6 address accepted as target IPv6")
	}
	if e.ObserveTargetIPv6("2001:db8::9999") {
		t.Fatal("host's own global IPv6 address accepted as target IPv6")
	}
	if e.ObserveTargetIPv6("fe80::9999") {
		t.Fatal("host's own link-local IPv6 address accepted as target IPv6")
	}
	if !e.ObserveTargetIPv6("fe80::abcd") {
		t.Fatal("link-local not learned")
	}
	if e.ObserveTargetIPv6("fe80::abcd") {
		t.Fatal("link-local reported new twice")
	}
	if !e.ObserveTargetIPv6("2001:db8::abcd") {
		t.Fatal("on-link global address not learned")
	}
	if e.ObserveTargetIPv6("2001:db8::abcd") {
		t.Fatal("duplicate global address reported new")
	}
	if e.TargetIPv6Count() != 1 {
		t.Fatalf("count = %d, want 1", e.TargetIPv6Count())
	}

	// The bounded set must evict the oldest address, not grow forever.
	for i := 0; i < maxTargetIPv6+5; i++ {
		e.ObserveTargetIPv6(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if got := e.TargetIPv6Count(); got != maxTargetIPv6 {
		t.Fatalf("count = %d, want cap %d", got, maxTargetIPv6)
	}
	if len(e.targetIP6Order) != maxTargetIPv6 {
		t.Fatalf("order length = %d, want %d", len(e.targetIP6Order), maxTargetIPv6)
	}
}

func TestObserveTargetIPv6FailClosedAndRefresh(t *testing.T) {
	hostMAC, _ := net.ParseMAC("02:00:00:00:00:01")
	gatewayMAC, _ := net.ParseMAC("02:00:00:00:00:fe")
	targetMAC, _ := net.ParseMAC("02:00:00:00:00:02")

	// Empty on-link prefix set must fail closed for global addresses.
	e := &Engine{
		HostMAC:     hostMAC,
		GatewayMAC:  gatewayMAC,
		GatewayIPv6: net.ParseIP("fe80::1"),
		TargetMAC:   targetMAC,
		stopChan:    make(chan struct{}),
	}
	if e.ObserveTargetIPv6("2001:db8::1") {
		t.Fatal("global IPv6 accepted with no configured on-link prefixes")
	}
	if e.TargetIPv6Count() != 0 {
		t.Fatalf("count = %d, want 0", e.TargetIPv6Count())
	}

	// Rate-limited prefix refresh picks up a newly assigned prefix without
	// spamming interface lookups on repeated off-link attacks.
	origAddrs := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = origAddrs })

	lookups := 0
	interfaceAddrs = func(name string) ([]net.Addr, error) {
		lookups++
		_, ipnet, _ := net.ParseCIDR("fd00:1234::1/64")
		return []net.Addr{ipnet}, nil
	}

	e.InterfaceName = "eth0"
	e.lastPrefixRefresh = time.Now().Add(-prefixRefreshInterval - time.Second)

	if !e.ObserveTargetIPv6("fd00:1234::42") {
		t.Fatal("expected refreshed on-link ULA prefix to be accepted")
	}
	if lookups != 1 {
		t.Fatalf("interfaceAddrs lookups = %d, want 1", lookups)
	}
	// Immediate off-link probes must not trigger another refresh within the cooldown.
	if e.ObserveTargetIPv6("2606:4700::1") {
		t.Fatal("off-link IPv6 accepted after refresh")
	}
	if e.ObserveTargetIPv6("2001:4860:4860::8888") {
		t.Fatal("second off-link IPv6 accepted after refresh")
	}
	if lookups != 1 {
		t.Fatalf("off-link flood triggered extra lookups: got %d, want 1", lookups)
	}
}

func TestObserveTargetIPv6WithoutGateway(t *testing.T) {
	e := &Engine{stopChan: make(chan struct{})}
	if e.ObserveTargetIPv6("2001:db8::1") || e.IPv6Active() {
		t.Fatal("IPv6 should stay disabled without a default gateway")
	}
}
