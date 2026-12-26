package analysis

import (
	"slices"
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

// TestProbeTTL255EmitsEmbeddedEvidence: an on-link non-SYN packet with TTL 255
// instantly yields Embedded (weight 8, source "ttl").
func TestProbeTTL255EmitsEmbeddedEvidence(t *testing.T) {
	s := newTestFPStats("10.0.0.0/24")
	start := s.GetStartTime()
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.53",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:aa:bb:cc:dd:53",
		Protocol:  "UDP",
		DstPort:   443,
		Length:    120,
		TTL:       255,
	})
	s.Close()
	snap := s.FingerprintSnapshot(start.Add(2 * time.Second))
	if len(snap.Devices) != 1 {
		t.Fatalf("got %d devices, want 1: %+v", len(snap.Devices), snap.Devices)
	}
	d := snap.Devices[0]
	if d.OSFamily != "Embedded" || d.BaseFamily != "Embedded" || d.Class != "embedded" ||
		d.Confidence != 8 || d.Conflict || !slices.Contains(d.Evidence, "ttl") {
		t.Fatalf("unexpected TTL-255 profile: %+v", d)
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
