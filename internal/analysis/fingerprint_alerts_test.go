package analysis

import (
	"net/netip"
	"testing"
	"time"

	"gonetwatch/internal/models"
)

func TestDeviceAlertsWarmupConflictAndStackDrift(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Devices.WarmupSeconds = 60
	cfg.Devices.NewCooldownSeconds = 3600
	cfg.Devices.ConflictCooldownSecs = 600
	cfg.Devices.StackCooldownSeconds = 600

	s := NewWithConfig(cfg)
	s.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
	start := s.GetStartTime()

	winOpts, winLen := mustHexOpts(t, "020405b40103030701010402")
	linuxOpts, linuxLen := mustHexOpts(t, "020405b40402080a010203040000000001030307")

	// 1. Device seen during warm-up (t+10s) must NOT fire DEVICE_NEW.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(10 * time.Second),
		SrcIP:     "10.0.0.10",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:11:22:33:44:10",
		Protocol:  "TCP",
		Length:    66,
		TTL:       128,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 64240,
		FP:        &models.FingerprintData{TCPOptions: winOpts, TCPOptionsLen: winLen},
	})

	// 2. Same MAC renews with a new IP after warm-up -> must NOT fire DEVICE_NEW.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(70 * time.Second),
		SrcIP:     "10.0.0.11",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:11:22:33:44:10",
		Protocol:  "OTHER",
		Length:    60,
	})

	// 3. Brand new MAC after warm-up (t+75s) -> MUST fire DEVICE_NEW once.
	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(75 * time.Second),
		SrcIP:     "10.0.0.20",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:11:22:33:44:20",
		Protocol:  "TCP",
		Length:    74,
		TTL:       64,
		DF:        true,
		TCPFlags:  0x0002,
		TCPWindow: 29200,
		FP:        &models.FingerprintData{TCPOptions: linuxOpts, TCPOptionsLen: linuxLen},
	})

	// 4. IP 10.0.0.20 moves from MAC :20 to MAC :21 -> MUST fire DEVICE_IDENTITY_CONFLICT once per cooldown.
	for i := range 3 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start.Add(time.Duration(80+i) * time.Second),
			SrcIP:     "10.0.0.20",
			DstIP:     "10.0.0.1",
			SrcMAC:    "00:11:22:33:44:21",
			Protocol:  "OTHER",
			Length:    60,
		})
	}

	// 5. Known MAC :10 changes initial-SYN stack from Windows to Linux -> fires DEVICE_STACK_CHANGED once per cooldown.
	for i := range 2 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start.Add(time.Duration(90+i) * time.Second),
			SrcIP:     "10.0.0.11",
			DstIP:     "10.0.0.1",
			SrcMAC:    "00:11:22:33:44:10",
			Protocol:  "TCP",
			Length:    74,
			TTL:       64,
			DF:        true,
			TCPFlags:  0x0002,
			TCPWindow: 29200,
			FP:        &models.FingerprintData{TCPOptions: linuxOpts, TCPOptionsLen: linuxLen},
		})
	}

	s.Close()
	alerts := s.GetAllAlerts()
	counts := map[AnomalyType]int{}
	wantSeverity := map[AnomalyType]string{
		AnomalyDeviceNew:              "Info",
		AnomalyDeviceIdentityConflict: "Warning",
		AnomalyDeviceStackChanged:     "Warning",
	}
	for _, a := range alerts {
		counts[a.Type]++
		if want, ok := wantSeverity[a.Type]; ok && a.Severity != want {
			t.Fatalf("%s severity = %q, want %q (alert=%+v)", a.Type, a.Severity, want, a)
		}
	}
	if counts[AnomalyDeviceNew] != 2 { // :20 and :21 after warm-up; :10 was during warm-up
		t.Fatalf("DEVICE_NEW count = %d, want 2; alerts=%+v", counts[AnomalyDeviceNew], alerts)
	}
	if counts[AnomalyDeviceIdentityConflict] != 1 {
		t.Fatalf("DEVICE_IDENTITY_CONFLICT count = %d, want 1; alerts=%+v", counts[AnomalyDeviceIdentityConflict], alerts)
	}
	if counts[AnomalyDeviceStackChanged] != 1 {
		t.Fatalf("DEVICE_STACK_CHANGED count = %d, want 1; alerts=%+v", counts[AnomalyDeviceStackChanged], alerts)
	}
}

func TestTargetIdentityConflictSeverityIsCritical(t *testing.T) {
	s := NewTrafficStats()
	defer s.Close()
	s.ReportTargetIdentityConflict("10.0.0.50", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
	alerts := s.GetAllAlerts()
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].Type != AnomalyDeviceIdentityConflict || alerts[0].Severity != "Critical" {
		t.Fatalf("got %+v, want DEVICE_IDENTITY_CONFLICT with Critical severity", alerts[0])
	}
}

func TestDeviceAlertsSuppressedInIPOnlyMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Devices.WarmupSeconds = 0
	s := NewWithConfig(cfg)
	s.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
	start := s.GetStartTime()

	s.ProcessPacket(models.PacketData{
		Timestamp: start.Add(time.Second),
		SrcIP:     "10.0.0.50",
		DstIP:     "10.0.0.1",
		Protocol:  "TCP",
		Length:    60,
		TTL:       64,
	})
	s.Close()

	for _, a := range s.GetAllAlerts() {
		if a.Type == AnomalyDeviceNew || a.Type == AnomalyDeviceIdentityConflict || a.Type == AnomalyDeviceStackChanged {
			t.Fatalf("expected device alerts suppressed in IP-only mode, got %+v", a)
		}
	}
}
