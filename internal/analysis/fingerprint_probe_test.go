package analysis

import (
	"slices"
	"strings"
	"testing"
	"time"

	"gonetwatch/internal/models"
)

// Windows SYN option layout "MSS,NOP,WS,NOP,NOP,SACK" (MSS 1460, WS 8, SACK permitted).
const probeWinOptsHex = "020405b40103030801010402"

// Linux SYN option layout "MSS,SACK,TS,NOP,WS" (MSS 1460, TS, NOP, WS 7).
const probeLinuxOptsHex = "020405b40402080a010203040000000001030307"

// TestProbeSYNFlagHelpers verifies the models.PacketData SYN flag helpers.
func TestProbeSYNFlagHelpers(t *testing.T) {
	cases := []struct {
		name       string
		proto      string
		flags      uint16
		initialSYN bool
		isSYN      bool
		isSYNACK   bool
	}{
		{"initial SYN", "TCP", 0x0002, true, true, false},
		{"SYN-ACK", "TCP", 0x0012, false, true, true},
		{"plain ACK", "TCP", 0x0010, false, false, false},
		{"PSH+ACK", "TCP", 0x0018, false, false, false},
		{"SYN on UDP ignored", "UDP", 0x0002, false, false, false},
		{"SYN-ACK on UDP ignored", "UDP", 0x0012, false, false, false},
	}
	for _, c := range cases {
		p := models.PacketData{Protocol: c.proto, TCPFlags: c.flags}
		if p.IsInitialSYN() != c.initialSYN || p.IsSYN() != c.isSYN || p.IsSYNACK() != c.isSYNACK {
			t.Errorf("%s: IsInitialSYN=%v IsSYN=%v IsSYNACK=%v, want %v/%v/%v",
				c.name, p.IsInitialSYN(), p.IsSYN(), p.IsSYNACK(), c.initialSYN, c.isSYN, c.isSYNACK)
		}
	}
}

// TestProbeTTL128EmitsWindowsEvidence: an on-link non-SYN packet with TTL 128
// and no other evidence instantly yields Windows (weight 10, source "ttl").
func TestProbeTTL128EmitsWindowsEvidence(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.50",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:50",
		Protocol:  "UDP",
		SrcPort:   5353,
		DstPort:   443,
		Length:    120,
		TTL:       128,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Windows" || d.BaseFamily != "Windows" || d.Class != "workstation" ||
		d.Confidence != 10 || d.Conflict || !slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("unexpected TTL-128 profile: %+v", d)
	}
}

// TestProbeTTL64EmitsNothing: TTL 64 is family-ambiguous (Linux/Android/Apple)
// so it must not produce TTL evidence.
func TestProbeTTL64EmitsNothing(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.51",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:51",
		Protocol:  "UDP",
		DstPort:   443,
		Length:    120,
		TTL:       64,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "" || d.Confidence != 0 || d.Conflict ||
		slices.Contains(d.Evidence, "ttl") || !slices.Contains(d.Evidence, "ARP/IP only") {
		t.Fatalf("TTL 64 must emit no OS evidence: %+v", d)
	}
}

// TestProbeTTL127DecrementedEmitsNothing: a decremented (off-link style)
// observation is ambiguous and must not produce TTL evidence.
func TestProbeTTL127DecrementedEmitsNothing(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.52",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:52",
		Protocol:  "UDP",
		DstPort:   443,
		Length:    120,
		TTL:       127,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "" || d.Confidence != 0 || d.Conflict || slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("decremented TTL 127 must emit no OS evidence: %+v", d)
	}
}

// TestProbeTTL255EmitsNothing: TTL/hlim 255 is protocol-mandated on mDNS
// (RFC 6762) and IPv6 Neighbor Discovery (RFC 4861), not an OS default, so it
// must not produce TTL evidence. It previously yielded a bogus Embedded hint
// that conflicted with Android/Linux profiles (confidence capped at 40).
func TestProbeTTL255EmitsNothing(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	// mDNS-style discovery packet (UDP 5353) with the mandated TTL 255.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.53",
		DstIP:     "224.0.0.251",
		SrcMAC:    "00:aa:bb:cc:dd:53",
		Protocol:  "UDP",
		SrcPort:   5353,
		DstPort:   5353,
		Length:    120,
		TTL:       255,
	})
	// Generic non-SYN packet with TTL 255.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "10.0.0.53",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:53",
		Protocol:  "UDP",
		DstPort:   443,
		Length:    120,
		TTL:       255,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(3 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "" || d.BaseFamily != "" || d.Confidence != 0 || d.Conflict ||
		slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("TTL 255 must emit no evidence, got %+v", d)
	}
}

// TestProbeSYNACKStackEvidenceAlone: a Windows-layout SYN-ACK reply with no
// prior stack evidence classifies the responder as Windows (weight 30, source
// "stack"). SYN-flagged packets emit no TTL evidence of their own (stack
// classification already consumes TTL), and SYN-ACKs never set stackKey.
func TestProbeSYNACKStackEvidenceAlone(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	winOpts, winLen := mustHexOpts(t, probeWinOptsHex)
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.54",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:54",
		Protocol:  "TCP",
		SrcPort:   443,
		DstPort:   51234,
		Length:    74,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0012,
		TCPWindow: 65535,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Windows" || d.BaseFamily != "Windows" || d.Class != "workstation" ||
		d.Confidence != 30 || d.Conflict ||
		!slices.Contains(d.Evidence, "stack") || slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("unexpected SYN-ACK-only profile: %+v", d)
	}
	if d.StackHash != 0 {
		t.Fatalf("SYN-ACK must not update stackKey, got StackHash=%d", d.StackHash)
	}
}

// TestProbeSYNACKPlusTTLPacketCombined: the same SYN-ACK evidence (30) combined
// with a separate on-link TTL-128 packet (10) aggregates to confidence 40 with
// both "stack" and "ttl" in the evidence list.
func TestProbeSYNACKPlusTTLPacketCombined(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	winOpts, winLen := mustHexOpts(t, probeWinOptsHex)
	const mac = "00:aa:bb:cc:dd:55"
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.55",
		DstIP:     "10.0.0.1",
		SrcMAC:    mac,
		Protocol:  "TCP",
		SrcPort:   443,
		DstPort:   51234,
		Length:    74,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0012,
		TCPWindow: 65535,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})
	// Separate non-SYN packet from the same device carrying TTL 128.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "10.0.0.55",
		DstIP:     "10.0.0.1",
		SrcMAC:    mac,
		Protocol:  "TCP",
		SrcPort:   443,
		DstPort:   51234,
		Length:    1400,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0010,
		TCPWindow: 501,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(3 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Windows" || d.Confidence != 40 || d.Conflict ||
		!slices.Contains(d.Evidence, "stack") || !slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("unexpected combined SYN-ACK+TTL profile: %+v", d)
	}
}

// TestProbeSYNACKDoesNotOverrideExistingStack: an initial Linux SYN followed by
// a Windows-layout SYN-ACK must keep the Linux family, must not update
// stackKey, and must raise no DEVICE_STACK_CHANGED (and no identity-conflict)
// alert.
func TestProbeSYNACKDoesNotOverrideExistingStack(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	linuxOpts, linuxLen := mustHexOpts(t, probeLinuxOptsHex)
	winOpts, winLen := mustHexOpts(t, probeWinOptsHex)
	const mac = "00:aa:bb:cc:dd:56"

	// Initial SYN with Linux layout (TTL 64) establishes stack evidence.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.56",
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
		FP:        &models.FingerprintData{TCPOptions: linuxOpts, TCPOptionsLen: linuxLen},
	})
	// Windows-layout SYN-ACK reply must not override the existing stack evidence.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "10.0.0.56",
		DstIP:     "10.0.0.1",
		SrcMAC:    mac,
		Protocol:  "TCP",
		SrcPort:   443,
		DstPort:   50000,
		Length:    74,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0012,
		TCPWindow: 65535,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})
	s.Close()

	snap := s.FingerprintSnapshot(start.Add(3 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Linux" || d.BaseFamily != "Linux" || d.Confidence != 30 || d.Conflict ||
		!slices.Contains(d.Evidence, "stack") || slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("SYN-ACK overrode existing stack evidence: %+v", d)
	}
	if d.StackHash == 0 {
		t.Fatal("initial SYN must set stackKey")
	}
	for _, a := range s.GetAllAlerts() {
		if a.Type == AnomalyDeviceStackChanged || a.Type == AnomalyDeviceIdentityConflict {
			t.Fatalf("unexpected alert from SYN-ACK: %+v", a)
		}
	}
}

// TestProbeInitialSYNBehaviorUnchanged: initial-SYN classification is exactly
// as before the TTL feature — a TTL-128 Windows SYN yields stack evidence only
// (confidence 30, no "ttl" source), because stack classification already
// consumes TTL for SYN-flagged packets.
func TestProbeInitialSYNBehaviorUnchanged(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	winOpts, winLen := mustHexOpts(t, probeWinOptsHex)
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.57",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:57",
		Protocol:  "TCP",
		SrcPort:   50000,
		DstPort:   443,
		Length:    74,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Windows" || d.Confidence != 30 || d.Conflict ||
		len(d.Evidence) != 1 || d.Evidence[0] != "stack" {
		t.Fatalf("initial-SYN behavior changed: %+v", d)
	}
	if d.StackHash == 0 {
		t.Fatal("initial SYN must set stackKey")
	}
}

// TestProbeMDNS255KeepsAndroidConflictFree: regression test for the false
// "ttl=Embedded" conflict seen on an Android target. mDNS/IPv6-ND packets
// carry protocol-mandated TTL/hlim 255; they must not add Embedded evidence
// that conflicts with the stack=Linux + SNI/DNS=Android profile.
func TestProbeMDNS255KeepsAndroidConflictFree(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	linuxOpts, linuxLen := mustHexOpts(t, probeLinuxOptsHex)
	const mac = "00:aa:bb:cc:dd:71"
	// Initial SYN with a Linux/Android kernel layout -> stack=Linux (30).
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.71",
		DstIP:     "142.250.72.14",
		SrcMAC:    mac,
		Protocol:  "TCP",
		SrcPort:   51234,
		DstPort:   443,
		Length:    74,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 65535,
		FP:        &models.FingerprintData{TCPOptions: linuxOpts, TCPOptionsLen: linuxLen},
	})
	// Android-exclusive endpoint -> SNI/DNS=Android (25), refining Linux.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(2 * time.Second),
		SrcIP:     "10.0.0.71",
		DstIP:     "142.250.72.14",
		SrcMAC:    mac,
		Protocol:  "TCP",
		SrcPort:   51234,
		DstPort:   443,
		Length:    517,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0018,
		SNI:       "mtalk.google.com",
	})
	// mDNS discovery packet with protocol-mandated TTL 255: must not emit
	// ttl=Embedded evidence (the bug behind the conflict note).
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(3 * time.Second),
		SrcIP:     "10.0.0.71",
		DstIP:     "224.0.0.251",
		SrcMAC:    mac,
		Protocol:  "UDP",
		SrcPort:   5353,
		DstPort:   5353,
		Length:    120,
		TTL:       255,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(4 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.BaseFamily != "Android" || d.OSFamily != "Android" || d.Conflict || d.Confidence != 55 ||
		!slices.Contains(d.Evidence, "stack") || !slices.Contains(d.Evidence, "SNI/DNS") ||
		slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("Android profile must stay conflict-free at 55, got %+v", d)
	}
}

// TestProbeDeviceNameValidation: tshark renders non-printable bytes inside
// field values as literal "<XX>" text, and an NBSTAT reply echoes the probe's
// wildcard query name — neither may ever become a device hostname. Real names
// (NBSTAT RDATA table, DHCP hostname, plain NBNS names) must still be learned.
func TestProbeDeviceNameValidation(t *testing.T) {
	const mac = "00:aa:bb:cc:dd:72"
	newPkt := func(s *TrafficStats, start time.Time, ts time.Duration, fp *models.FingerprintData) models.PacketData {
		return models.PacketData{
			Timestamp: start.Add(ts),
			SrcIP:     "10.0.0.72",
			DstIP:     "10.0.0.1",
			SrcMAC:    mac,
			Protocol:  "UDP",
			SrcPort:   137,
			DstPort:   137,
			Length:    100,
			TTL:       64,
			FP:        fp,
		}
	}
	onlyDevice := func(s *TrafficStats, start time.Time) Device {
		t.Helper()
		s.Close()
		snap := s.FingerprintSnapshot(start.Add(10 * time.Second))
		if len(snap.Devices) != 1 {
			t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
		}
		return snap.Devices[0]
	}

	// Garbage artifacts must be rejected.
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	// Literal "<XX>" escape text (what tshark emits for the echoed wildcard).
	s.ProcessPacket(newPkt(s, start, time.Second, &models.FingerprintData{NBNSName: "*<00><00><00><00>"}))
	// Raw NUL-padded wildcard: SanitizeText maps NULs to spaces, TrimSpace
	// leaves "*", which the NetBIOS rules reject.
	s.ProcessPacket(newPkt(s, start, 2*time.Second, &models.FingerprintData{NBNSName: "*" + strings.Repeat("\x00", 15)}))
	// DHCP hostname carrying the same escape artifact.
	s.ProcessPacket(newPkt(s, start, 3*time.Second, &models.FingerprintData{
		DHCPMsgType: 1, DHCPClientMAC: mac, DHCPHostname: "bad<00>name",
	}))
	if d := onlyDevice(s, start); d.Hostname != "" {
		t.Fatalf("garbage names must not become hostname, got %q", d.Hostname)
	}

	// The NBSTAT RDATA names table is preferred over the echoed query name,
	// and comma-joined multiple names are split and learned individually.
	s2 := newTestFPStats("10.0.0.0/24")
	start2 := s2.GetStartTime()
	s2.ProcessPacket(newPkt(s2, start2, time.Second, &models.FingerprintData{
		NBNSName:        "*<00><00><00>",
		NBNSNetbiosName: "DERRY-PC,WORKGROUP",
	}))
	if d := onlyDevice(s2, start2); d.Hostname != "DERRY-PC" {
		t.Fatalf("netbios table name must win, got hostname %q", d.Hostname)
	}

	// Fallback: a plain NBNS name (e.g. from the target's own registration
	// broadcast) is still learned when no RDATA table is present.
	s3 := newTestFPStats("10.0.0.0/24")
	start3 := s3.GetStartTime()
	s3.ProcessPacket(newPkt(s3, start3, time.Second, &models.FingerprintData{NBNSName: "DERRY-PC"}))
	if d := onlyDevice(s3, start3); d.Hostname != "DERRY-PC" {
		t.Fatalf("plain NBNS name must be learned, got hostname %q", d.Hostname)
	}

	// A valid DHCP hostname is still learned.
	s4 := newTestFPStats("10.0.0.0/24")
	start4 := s4.GetStartTime()
	s4.ProcessPacket(newPkt(s4, start4, time.Second, &models.FingerprintData{
		DHCPMsgType: 1, DHCPClientMAC: mac, DHCPHostname: "pixel-7",
	}))
	if d := onlyDevice(s4, start4); d.Hostname != "pixel-7" {
		t.Fatalf("valid DHCP hostname must be learned, got %q", d.Hostname)
	}
}
