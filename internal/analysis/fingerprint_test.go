package analysis

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"gonetwatch/internal/models"
)

func mustHexOpts(t *testing.T, s string) ([40]byte, uint8) {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	var out [40]byte
	copy(out[:], raw)
	return out, uint8(len(raw))
}

func newTestFPStats(subnets ...string) *TrafficStats {
	s := NewTrafficStats()
	prefixes := make([]netip.Prefix, 0, len(subnets))
	for _, sub := range subnets {
		prefixes = append(prefixes, netip.MustParsePrefix(sub))
	}
	s.EnableFingerprints(prefixes)
	return s
}

func TestFingerprintDisabledReturnsNilDevices(t *testing.T) {
	s := NewTrafficStats()
	defer s.Close()
	snap := s.FingerprintSnapshot(time.Now())
	if snap.Devices != nil || snap.Partial || snap.IPOnly {
		t.Fatalf("expected zero snapshot when disabled, got %+v", snap)
	}
}

func TestFingerprintDHCPDiscoverAndZeroIPExcluded(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()

	// Two Android phones send DHCP DISCOVER from 0.0.0.0 (via a relay MAC to also test chaddr keying).
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "0.0.0.0",
		DstIP:     "255.255.255.255",
		SrcMAC:    "00:11:22:33:44:55", // relay MAC
		Protocol:  "UDP",
		SrcPort:   68,
		DstPort:   67,
		Length:    320,
		TTL:       64,
		FP: &models.FingerprintData{
			DHCPMsgType:     1,
			DHCPClientMAC:   "aa:bb:cc:dd:ee:01",
			DHCPVendorClass: "android-dhcp-14",
			DHCPHostname:    "pixel-7",
		},
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "0.0.0.0",
		DstIP:     "255.255.255.255",
		SrcMAC:    "00:11:22:33:44:55",
		Protocol:  "UDP",
		SrcPort:   68,
		DstPort:   67,
		Length:    320,
		TTL:       64,
		FP: &models.FingerprintData{
			DHCPMsgType:     1,
			DHCPClientMAC:   "02:bb:cc:dd:ee:02", // locally administered (randomized) MAC
			DHCPVendorClass: "android-dhcp-14",
			DHCPHostname:    "galaxy-a54",
		},
	})
	// DHCP ACK (msgType=5) from server must be ignored for client profiling.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(3 * time.Second),
		SrcIP:     "10.0.0.1",
		DstIP:     "10.0.0.44",
		SrcMAC:    "00:11:22:33:44:55",
		Protocol:  "UDP",
		SrcPort:   67,
		DstPort:   68,
		Length:    300,
		TTL:       64,
		FP: &models.FingerprintData{
			DHCPMsgType:     5,
			DHCPClientMAC:   "02:bb:cc:dd:ee:02",
			DHCPVendorClass: "MSFT 5.0",
			DHCPHostname:    "wrong-server-echo",
		},
	})

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(5 * time.Second))
	if snap.Partial || snap.IPOnly || snap.Conflicts != 0 {
		t.Fatalf("unexpected snapshot flags: %+v", snap)
	}
	if len(snap.Devices) != 3 { // 2 phones + DHCP server (10.0.0.1)
		t.Fatalf("got %d devices, want 3: %+v", len(snap.Devices), snap.Devices)
	}
	if snap.Families["Android"] != 2 || snap.Randomized != 2 { // 0xaa (bit 1 set!) and 0x02 (bit 1 set!)
		t.Fatalf("unexpected summary counts: families=%v randomized=%d", snap.Families, snap.Randomized)
	}

	byMAC := map[string]Device{}
	for _, d := range snap.Devices {
		byMAC[d.MAC] = d
	}
	p1 := byMAC["aa:bb:cc:dd:ee:01"]
	if p1.Hostname != "pixel-7" || p1.OSFamily != "Android 14" || p1.BaseFamily != "Android" ||
		p1.Class != "phone" || p1.Confidence != 40 || p1.IP != "" || len(p1.IPs) != 0 ||
		!slices.Contains(p1.Evidence, "DHCP") {
		t.Fatalf("unexpected pixel-7 profile: %+v", p1)
	}
	p2 := byMAC["02:bb:cc:dd:ee:02"]
	if p2.Hostname != "galaxy-a54" || p2.OSFamily != "Android 14" || p2.Conflict || !p2.RandomizedMAC {
		t.Fatalf("server ACK corrupted galaxy-a54 profile: %+v", p2)
	}
	if _, ok := s.LatestMACForIP("0.0.0.0"); ok {
		t.Fatal("0.0.0.0 must never enter IP bindings")
	}
}

func TestFingerprintAgreementAndroidLinuxAndJA4Rotation(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	linuxOpts, linuxLen := mustHexOpts(t, "020405b40402080a010203040000000001030307")
	const mac = "00:aa:bb:cc:dd:01"

	// DHCP says Android 14 (+40)
	if ev, ok := classifyDHCPVendorClass("android-dhcp-14\x1b]52;c;SGVsbG8=\x07;evil"); !ok || ev.label != "Android 14" {
		t.Fatalf("DHCP version label leaked untrusted bytes: ok=%v ev=%+v", ok, ev)
	}
	if ev, ok := classifyDHCPVendorClass("android-dhcp-12345678901234567890"); !ok || len(ev.label) > len("Android ")+maxDHCPVersionLen {
		t.Fatalf("DHCP version label unbounded: ok=%v ev=%+v", ok, ev)
	}
	if ev, ok := classifyDHCPVendorClass("android-dhcp-\x1b[31m"); !ok || ev.label != "Android" {
		t.Fatalf("DHCP non-version escape sequence accepted: ok=%v ev=%+v", ok, ev)
	}
	s.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "10.0.0.44",
		DstIP:     "10.0.0.1",
		SrcMAC:    mac,
		Protocol:  "UDP",
		SrcPort:   68,
		DstPort:   67,
		Length:    300,
		TTL:       64,
		FP: &models.FingerprintData{
			DHCPMsgType:     3,
			DHCPClientMAC:   mac,
			DHCPVendorClass: "android-dhcp-14",
			DHCPHostname:    "galaxy-a54",
		},
	})
	// Linux kernel SYN (+30) — compatible with Android, NOT a conflict!
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.44",
		DstIP:     "10.0.0.1",
		SrcMAC:    mac,
		Protocol:  "TCP",
		SrcPort:   50000,
		DstPort:   443,
		Length:    74,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP: &models.FingerprintData{
			TCPOptions:    linuxOpts,
			TCPOptionsLen: linuxLen,
		},
	})
	// Chrome rotates JA3 across 12 handshakes with one stable JA4 (+15) — must NOT set Partial!
	for i := range 12 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start.Add(time.Duration(2+i) * time.Second),
			SrcIP:     "10.0.0.44",
			DstIP:     "10.0.0.1",
			SrcMAC:    mac,
			Protocol:  "TCP",
			SrcPort:   50001 + i,
			DstPort:   443,
			Length:    512,
			TTL:       64,
			DF:        true,
			TCPFlags:  0x0018,
			TCPWindow: 501,
			FP: &models.FingerprintData{
				JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
				JA3: fmt.Sprintf("%032x", i+1),
			},
		})
	}

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(20 * time.Second))
	if snap.Partial || snap.Skipped != 0 || snap.Conflicts != 0 || len(snap.Devices) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Android 14" || d.BaseFamily != "Android" || d.Confidence != 85 ||
		d.Client != "Chrome" || d.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" || d.Conflict {
		t.Fatalf("unexpected Android+Linux+JA4 profile: %+v", d)
	}
}

func TestFingerprintContradictionCapsConfidenceAt40(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	linuxOpts, linuxLen := mustHexOpts(t, "020405b40402080a010203040000000001030307")
	const mac = "00:aa:bb:cc:dd:09"

	// DHCP claims Windows, SYN stack claims Linux -> genuine conflict, capped at 40%.
	s.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "10.0.0.9",
		SrcMAC:    mac,
		Protocol:  "UDP",
		Length:    300,
		TTL:       64,
		FP: &models.FingerprintData{
			DHCPMsgType:     3,
			DHCPClientMAC:   mac,
			DHCPVendorClass: "MSFT 5.0",
		},
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.9",
		SrcMAC:    mac,
		Protocol:  "TCP",
		Length:    74,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 29200,
		FP: &models.FingerprintData{
			TCPOptions:    linuxOpts,
			TCPOptionsLen: linuxLen,
		},
	})

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if snap.Conflicts != 1 || len(snap.Devices) != 1 {
		t.Fatalf("expected 1 conflicted device, got %+v", snap)
	}
	d := snap.Devices[0]
	if !d.Conflict || d.Confidence > 40 {
		t.Fatalf("expected conflict with confidence <= 40, got %+v", d)
	}
	hasConflictNote := false
	for _, e := range d.Evidence {
		if strings.HasPrefix(e, "conflict:") {
			hasConflictNote = true
		}
	}
	if !hasConflictNote {
		t.Fatalf("expected explicit conflict note in evidence, got %v", d.Evidence)
	}
}

func TestFingerprintRouterIsolationAndNonSYNIgnored(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	winOpts, winLen := mustHexOpts(t, "020405b40103030701010402")
	linuxOpts, linuxLen := mustHexOpts(t, "020405b40402080a010203040000000001030307")
	const gwMAC = "00:11:22:33:44:01"

	// Gateway sends its own on-link ARP/IP packet first.
	s.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "10.0.0.1",
		DstIP:     "10.0.0.5",
		SrcMAC:    gwMAC,
		Protocol:  "OTHER",
		Length:    60,
	})
	// Routed internet replies arrive with SrcMAC=gwMAC and public SrcIPs from Windows & Linux servers.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "142.250.190.46",
		DstIP:     "10.0.0.5",
		SrcMAC:    gwMAC,
		Protocol:  "TCP",
		Length:    74,
		TTL:       57,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP:        &models.FingerprintData{TCPOptions: linuxOpts, TCPOptionsLen: linuxLen},
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "52.96.10.20",
		DstIP:     "10.0.0.5",
		SrcMAC:    gwMAC,
		Protocol:  "TCP",
		Length:    74,
		TTL:       118,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})

	// Regular host sends SYN (Windows) followed by ACK/data packets with weird TTL/window.
	const hostMAC = "00:11:22:33:44:55"
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(3 * time.Second),
		SrcIP:     "10.0.0.21",
		DstIP:     "10.0.0.1",
		SrcMAC:    hostMAC,
		Protocol:  "TCP",
		Length:    66,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(4 * time.Second),
		SrcIP:     "10.0.0.21",
		DstIP:     "10.0.0.1",
		SrcMAC:    hostMAC,
		Protocol:  "TCP",
		Length:    1500,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0010, // ACK (non-SYN) must NOT alter TCP stack signature
		TCPWindow: 501,
	})

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(5 * time.Second))
	if snap.Routers != 1 || snap.Conflicts != 0 || len(snap.Devices) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	for _, d := range snap.Devices {
		if d.MAC == gwMAC {
			if !d.IsRouter || d.OSFamily != "" || d.Conflict || len(d.IPs) != 1 || d.IPs[0] != "10.0.0.1" {
				t.Fatalf("gateway polluted by routed traffic: %+v", d)
			}
		}
		if d.MAC == hostMAC {
			if d.OSFamily != "Windows" || d.Confidence != 30 || d.Conflict {
				t.Fatalf("non-SYN corrupted host profile: %+v", d)
			}
		}
	}
}

func TestFingerprintMITMScopingAndSupervisorIPTracking(t *testing.T) {
	s := newTestFPStats("192.168.100.0/24")
	s.SetLocalIPs([]string{"192.168.100.240"})
	s.ScopeFingerprintsToTarget("aa:bb:cc:dd:ee:01")
	start := s.GetStartTime()
	winOpts, winLen := mustHexOpts(t, "020405b40103030701010402")

	// Target sends SYN (must be profiled).
	s.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "192.168.100.240",
		DstIP:     "142.250.190.46",
		SrcMAC:    "aa:bb:cc:dd:ee:01",
		Protocol:  "TCP",
		Length:    66,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})
	// Gateway downlink addressed TO target (must NOT appear as a device in MITM snapshot!).
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "142.250.190.46",
		DstIP:     "192.168.100.240",
		SrcMAC:    "11:22:33:44:55:66",
		Protocol:  "TCP",
		Length:    1400,
		TTL:       57,
		DF:        true,
		TCPFlags:  0x0010,
	})
	// Unrelated LAN host broadcasts (must NOT appear in MITM snapshot).
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "192.168.100.50",
		DstIP:     "255.255.255.255",
		SrcMAC:    "00:11:22:33:44:99",
		Protocol:  "UDP",
		Length:    100,
	})
	// Stranger hijacks target IP (must NOT pollute target device, MUST update LatestMACForIP for supervisor!).
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(3 * time.Second),
		SrcIP:     "192.168.100.240",
		DstIP:     "192.168.100.1",
		SrcMAC:    "00:de:ad:be:ef:02",
		Protocol:  "OTHER",
		Length:    60,
	})

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(4 * time.Second))
	if len(snap.Devices) != 1 || snap.Devices[0].MAC != "aa:bb:cc:dd:ee:01" || snap.Devices[0].OSFamily != "Windows" {
		t.Fatalf("MITM snapshot leaked non-target devices: %+v", snap.Devices)
	}
	prof, ok := s.TargetDeviceProfile()
	if !ok || prof.MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("TargetDeviceProfile failed: %+v ok=%v", prof, ok)
	}
	if mac, ok := s.LatestMACForIP("192.168.100.240"); !ok || mac != "00:de:ad:be:ef:02" {
		t.Fatalf("LatestMACForIP = (%q, %v), want stranger MAC for supervisor guard", mac, ok)
	}
}

func TestFingerprintARPProbeIPOnlyAndCapRefusal(t *testing.T) {
	// 1. RFC 5227 ARP probe (0.0.0.0) creates device with empty IP and no OS guess.
	s1 := newTestFPStats("10.0.0.0/24")
	start := s1.GetStartTime()
	s1.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "0.0.0.0",
		DstIP:     "10.0.0.9",
		SrcMAC:    "00:11:22:33:44:9c",
		Protocol:  "OTHER",
		Length:    42,
	})
	s1.Close()
	snap1 := s1.FingerprintSnapshot(start.Add(time.Second))
	if len(snap1.Devices) != 1 || snap1.Devices[0].IP != "" || snap1.Devices[0].OSFamily != "" || snap1.Devices[0].Confidence != 0 {
		t.Fatalf("ARP probe device unexpected: %+v", snap1.Devices)
	}

	// 2. IP-only capture (no link-layer MAC).
	s2 := newTestFPStats("10.0.0.0/24")
	s2.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "10.0.0.15",
		DstIP:     "10.0.0.1",
		Protocol:  "TCP",
		Length:    80,
		TTL:       64,
		DF:        true,
	})
	s2.Close()
	snap2 := s2.FingerprintSnapshot(start.Add(time.Second))
	if !snap2.IPOnly || len(snap2.Devices) != 1 || snap2.Devices[0].MAC != "" || snap2.Devices[0].IP != "10.0.0.15" {
		t.Fatalf("IP-only snapshot unexpected: %+v", snap2)
	}

	// 3. Refuse-at-cap (4,097th device sets Partial and increments Skipped, retains existing devices).
	s3 := newTestFPStats("10.0.0.0/16")
	for i := range maxFingerprintDevices + 1 {
		mac := fmt.Sprintf("00:10:%02x:%02x:%02x:%02x", (i>>24)&0xff, (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		ip := fmt.Sprintf("10.0.%d.%d", (i/250)+1, (i%250)+1)
		s3.fp.observe(models.PacketData{
			Timestamp: start.Add(time.Duration(i) * time.Millisecond),
			SrcIP:     ip,
			SrcMAC:    mac,
			Protocol:  "OTHER",
			Length:    60,
		}, false, s3)
	}
	s3.Close()
	snap3 := s3.FingerprintSnapshot(start.Add(10 * time.Second))
	if len(snap3.Devices) != maxFingerprintDevices || !snap3.Partial || snap3.Skipped != 1 {
		t.Fatalf("cap refusal unexpected: len=%d partial=%v skipped=%d", len(snap3.Devices), snap3.Partial, snap3.Skipped)
	}

	// 4. DrainDirtyDevices drains once and clears the dirty set.
	dirty, meta := s3.DrainDirtyDevices()
	if len(dirty) != maxFingerprintDevices || !meta.Partial || meta.Skipped != 1 {
		t.Fatalf("first drain: len=%d meta=%+v", len(dirty), meta)
	}
	dirty2, _ := s3.DrainDirtyDevices()
	if len(dirty2) != 0 {
		t.Fatalf("second drain should be empty, got %d", len(dirty2))
	}
}

func TestFingerprintOSEndpointRefinesAndroidAndMDNS(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	linuxOpts, linuxLen := mustHexOpts(t, "020405b40402080a010203040000000001030307")

	// Already-connected Android phone sends Linux SYN (30%) + Android SNI (+25%) -> Android 55% phone.
	const phoneMAC = "02:aa:bb:cc:dd:55"
	s.ProcessPacket(models.PacketData{
		Timestamp: start,
		SrcIP:     "10.0.0.55",
		DstIP:     "142.250.190.46",
		SrcMAC:    phoneMAC,
		Protocol:  "TCP",
		Length:    74,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 65535,
		FP:        &models.FingerprintData{TCPOptions: linuxOpts, TCPOptionsLen: linuxLen},
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.55",
		DstIP:     "142.250.190.46",
		SrcMAC:    phoneMAC,
		Protocol:  "TCP",
		Length:    512,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0018,
		SNI:       "mtalk.google.com",
	})

	// Printer announces itself over mDNS (_ipp._tcp.local).
	const printerMAC = "00:11:22:33:44:77"
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "10.0.0.77",
		DstIP:     "224.0.0.251",
		SrcMAC:    printerMAC,
		Protocol:  "UDP",
		SrcPort:   5353,
		DstPort:   5353,
		Length:    120,
		Hostname:  "_ipp._tcp.local",
	})

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(3 * time.Second))
	byMAC := map[string]Device{}
	for _, d := range snap.Devices {
		byMAC[d.MAC] = d
	}
	phone := byMAC[phoneMAC]
	if phone.OSFamily != "Android" || phone.BaseFamily != "Android" || phone.Class != "phone" ||
		phone.Confidence != 55 || phone.Conflict || !slices.Contains(phone.Evidence, "SNI/DNS") {
		t.Fatalf("expected Android phone refinement, got %+v", phone)
	}
	printer := byMAC[printerMAC]
	if printer.OSFamily != "Embedded" || printer.Class != "printer" || !slices.Contains(printer.Evidence, "mDNS") {
		t.Fatalf("expected mDNS printer classification, got %+v", printer)
	}
	sum := s.FingerprintSummary()
	if !sum.Enabled || sum.Count != 2 || sum.Families != 2 || sum.IPOnly {
		t.Fatalf("unexpected FingerprintSummary: %+v", sum)
	}
}

func TestDrainDirtyDevicesThrottlesCounterOnlyFlushes(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	s.EnableHistory()
	defer s.Close()
	start := s.GetStartTime()

	// Initial packet creates the device -> flushed immediately on first checkpoint.
	s.fp.observe(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.5",
		SrcMAC:    "00:11:22:33:44:05",
		Protocol:  "TCP",
		Length:    100,
		TTL:       64,
	}, false, s)
	b1 := s.Drain(start.Add(5*time.Second), false)
	if len(b1.Devices) != 1 || b1.Devices[0].Bytes != 100 {
		t.Fatalf("first checkpoint should flush new device, got %+v", b1.Devices)
	}

	// Counter-only packet within counterFlushInterval -> skipped on intermediate checkpoint.
	s.fp.observe(models.PacketData{
		Timestamp: start.Add(6 * time.Second),
		SrcIP:     "10.0.0.5",
		SrcMAC:    "00:11:22:33:44:05",
		Protocol:  "TCP",
		Length:    200,
		TTL:       64,
	}, false, s)
	b2 := s.Drain(start.Add(10*time.Second), false)
	if len(b2.Devices) != 0 {
		t.Fatalf("counter-only update should be throttled at t+10s, got %+v", b2.Devices)
	}

	// Once counterFlushInterval elapses -> counter update flushes.
	b3 := s.Drain(start.Add(35*time.Second), false)
	if len(b3.Devices) != 1 || b3.Devices[0].Bytes != 300 || b3.Devices[0].Packets != 2 {
		t.Fatalf("counter update should flush at t+35s, got %+v", b3.Devices)
	}

	// Another counter-only packet -> flushed immediately on final shutdown.
	s.fp.observe(models.PacketData{
		Timestamp: start.Add(36 * time.Second),
		SrcIP:     "10.0.0.5",
		SrcMAC:    "00:11:22:33:44:05",
		Protocol:  "TCP",
		Length:    400,
		TTL:       64,
	}, false, s)
	b4 := s.Drain(start.Add(37*time.Second), true)
	if len(b4.Devices) != 1 || b4.Devices[0].Bytes != 700 || b4.Devices[0].Packets != 3 {
		t.Fatalf("final drain must flush all dirty counters, got %+v", b4.Devices)
	}
}

func TestSSDPServerClassification(t *testing.T) {
	s := newTestFPStats("192.168.100.0/24")
	start := s.GetStartTime()

	// 1. UDP/1900 SSDP SERVER header classifies the LAN device.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "192.168.100.108",
		DstIP:     "239.255.255.250",
		SrcMAC:    "d4:43:0e:07:ba:54",
		SrcPort:   50360,
		DstPort:   1900,
		Protocol:  "UDP",
		Length:    320,
		TTL:       64,
		FP:        &models.FingerprintData{HTTPServer: "Linux/5.15.0 UPnP/1.0 MiniDLNA/1.3.3"},
	})

	// 2. TCP/80 HTTP Server header must NEVER be attributed to a LAN host.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "192.168.100.109",
		DstIP:     "192.168.100.1",
		SrcMAC:    "aa:bb:cc:dd:ee:09",
		SrcPort:   80,
		DstPort:   51234,
		Protocol:  "TCP",
		Length:    200,
		TTL:       64,
		FP:        &models.FingerprintData{HTTPServer: "Microsoft-IIS/10.0"},
	})

	s.Close()
	snap := s.FingerprintSnapshot(start.Add(3 * time.Second))
	byMAC := make(map[string]Device, len(snap.Devices))
	for _, d := range snap.Devices {
		byMAC[d.MAC] = d
	}
	if d := byMAC["d4:43:0e:07:ba:54"]; d.BaseFamily != "Linux" || d.OSFamily != "Linux" || d.Confidence < 20 || !slices.Contains(d.Evidence, "SSDP") {
		t.Fatalf("SSDP device not classified as Linux: %+v", d)
	}
	if d := byMAC["aa:bb:cc:dd:ee:09"]; d.BaseFamily != "" || d.OSFamily != "" {
		t.Fatalf("TCP/80 http.server leaked into OS classification: %+v", d)
	}
}

func BenchmarkFingerprintObserve(b *testing.B) {
	s := newTestFPStats("10.0.0.0/24")
	defer s.Close()
	start := s.GetStartTime()
	pkts := []models.PacketData{
		{Timestamp: start, SrcIP: "10.0.0.5", DstIP: "10.0.0.1", SrcMAC: "00:11:22:33:44:05", Protocol: "TCP", Length: 1400, TTL: 64, DF: true, TCPFlags: 0x0010, TCPWindow: 501},
		{Timestamp: start, SrcIP: "10.0.0.6", DstIP: "10.0.0.1", SrcMAC: "00:11:22:33:44:06", Protocol: "TCP", Length: 74, TTL: 128, DF: true, TCPFlags: 0x0010, TCPWindow: 64240},
		{Timestamp: start, SrcIP: "142.250.190.46", DstIP: "10.0.0.5", SrcMAC: "00:11:22:33:44:01", Protocol: "TCP", Length: 1400, TTL: 57, DF: true, TCPFlags: 0x0010, TCPWindow: 501},
	}
	for _, p := range pkts {
		s.fp.observe(p, false, s)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.fp.observe(pkts[i%len(pkts)], false, s)
	}
}
