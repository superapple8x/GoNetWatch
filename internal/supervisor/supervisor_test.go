package supervisor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/models"
	"gonetwatch/internal/spoofer"
)

func packetFor(ip string) models.PacketData {
	return models.PacketData{SrcIP: ip, Length: 60, Protocol: "TCP"}
}

func testEngine() *spoofer.Engine {
	return &spoofer.Engine{}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

func TestPauseAfterConsecutiveProbeFailures(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()

	cfg := DefaultConfig()
	cfg.TargetTimeout = 40 * time.Millisecond
	cfg.ProbeInterval = 200 * time.Millisecond
	cfg.ProbeTimeout = 5 * time.Millisecond
	cfg.TickInterval = 20 * time.Millisecond
	cfg.MinProbeFailures = 2
	var calls atomic.Int32
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		calls.Add(1)
		return nil, errors.New("timeout waiting for ARP reply")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", "10.0.0.5", engine, stats, cfg)

	// Needs two consecutive failures: single interval must not pause.
	// Exactly one failed probe must not pause yet.
	waitFor(t, 5*time.Second, func() bool { return calls.Load() >= 1 }, "probe never ran")
	time.Sleep(50 * time.Millisecond)
	if engine.IsPaused() {
		t.Fatal("paused after a single probe failure, want 2 consecutive")
	}
	waitFor(t, 5*time.Second, engine.IsPaused, "engine never paused after consecutive probe failures")

	alerts := stats.GetAllAlerts()
	found := false
	for _, a := range alerts {
		if string(a.Type) == "TARGET_OFFLINE" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected TARGET_OFFLINE alert")
	}
}

func TestSingleFailureDoesNotPause(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()

	var calls atomic.Int32
	cfg := DefaultConfig()
	cfg.TargetTimeout = 30 * time.Millisecond
	cfg.ProbeInterval = 20 * time.Millisecond
	cfg.ProbeTimeout = 5 * time.Millisecond
	cfg.TickInterval = 20 * time.Millisecond
	cfg.MinProbeFailures = 5 // unreachable: probe succeeds on 2nd call
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("timeout waiting for ARP reply")
		}
		mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
		return mac, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	Run(ctx, "eth0", "10.0.0.5", engine, stats, cfg)

	if n := calls.Load(); n < 2 {
		t.Fatalf("only %d probes ran, test is vacuous", n)
	}
	if engine.IsPaused() {
		t.Fatal("engine paused despite probe recovery")
	}
}

func TestPassiveResumeRefreshesMAC(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()
	engine.Pause()

	wantMAC, _ := net.ParseMAC("12:22:33:44:55:66")
	cfg := DefaultConfig()
	cfg.TargetTimeout = time.Hour // passive path only: idle stays below timeout
	cfg.ProbeInterval = 10 * time.Millisecond
	cfg.ProbeTimeout = 5 * time.Millisecond
	cfg.TickInterval = 20 * time.Millisecond
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		return wantMAC, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", "10.0.0.5", engine, stats, cfg)

	// Traffic reappears -> resume with refreshed MAC.
	stats.ProcessPacket(packetFor("10.0.0.5"))
	waitFor(t, 5*time.Second, func() bool { return !engine.IsPaused() }, "engine never resumed on traffic return")
	if got := engine.GetTargetMAC(); got.String() != wantMAC.String() {
		t.Fatalf("expected refreshed MAC %v, got %v", wantMAC, got)
	}
}

// Reported scenario: the target disconnects but an intermittent downlink
// trickle (DstIP==target, e.g. gateway retransmits for the dead host)
// keeps arriving. It must not prevent the offline verdict.
func TestDownlinkTrickleStillPauses(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()

	cfg := DefaultConfig()
	cfg.TargetTimeout = 40 * time.Millisecond
	cfg.ProbeInterval = 10 * time.Millisecond
	cfg.ProbeTimeout = 5 * time.Millisecond
	cfg.TickInterval = 20 * time.Millisecond
	cfg.MinProbeFailures = 2
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		return nil, errors.New("timeout waiting for ARP reply")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", "10.0.0.5", engine, stats, cfg)

	// Intermittent downlink-only trickle must not reset liveness.
	trickleDone := make(chan struct{})
	defer close(trickleDone)
	go func() {
		tick := time.NewTicker(15 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-trickleDone:
				return
			case <-tick.C:
				stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.1", DstIP: "10.0.0.5", Length: 60, Protocol: "TCP"})
			}
		}
	}()

	waitFor(t, 5*time.Second, engine.IsPaused, "engine never paused despite target sourcing nothing")
}

func TestPassiveIdentityMismatchPausesActiveTarget(t *testing.T) {
	stats := analysis.NewTrafficStats()
	defer stats.Close()
	stats.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
	stats.SetLocalIPs([]string{"10.0.0.5"})
	stats.ScopeFingerprintsToTarget("aa:bb:cc:dd:ee:01")

	origMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	engine := testEngine()
	engine.UpdateTargetMAC(origMAC)

	var mismatchSeen atomic.Bool
	cfg := DefaultConfig()
	cfg.TargetTimeout = time.Hour // active target: ARP probes will NEVER run
	cfg.TickInterval = 15 * time.Millisecond
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		return origMAC, nil
	}
	cfg.OnMismatch = func(expected, observed string) {
		if expected == "aa:bb:cc:dd:ee:01" && observed == "00:de:ad:be:ef:02" {
			mismatchSeen.Store(true)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", "10.0.0.5", engine, stats, cfg)

	// Stranger claims target IP while target IP is active (no silence timeout).
	stats.ProcessPacket(models.PacketData{
		Timestamp: time.Now(),
		SrcIP:     "10.0.0.5",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:de:ad:be:ef:02",
		Protocol:  "TCP",
		Length:    60,
	})

	waitFor(t, 5*time.Second, func() bool { return engine.IsPaused() && mismatchSeen.Load() }, "supervisor did not pause on passive MAC mismatch")

	// Continued traffic from the stranger must NOT resume spoofing or overwrite TargetMAC.
	stats.ProcessPacket(models.PacketData{
		Timestamp: time.Now(),
		SrcIP:     "10.0.0.5",
		DstIP:     "10.0.0.1",
		SrcMAC:    "00:de:ad:be:ef:02",
		Protocol:  "TCP",
		Length:    60,
	})
	time.Sleep(80 * time.Millisecond)
	if !engine.IsPaused() {
		t.Fatal("supervisor resumed after sticky identity mismatch")
	}
	if got := engine.GetTargetMAC().String(); got != origMAC.String() {
		t.Fatalf("TargetMAC mutated to %s, want %s", got, origMAC)
	}
	found := false
	for _, a := range stats.GetAllAlerts() {
		if a.Type == analysis.AnomalyDeviceIdentityConflict {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected DEVICE_IDENTITY_CONFLICT alert, got %+v", stats.GetAllAlerts())
	}
}

func TestActiveProbeMismatchRefusesToAdoptNewMAC(t *testing.T) {
	stats := analysis.NewTrafficStats()
	defer stats.Close()

	origMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:01")
	newMAC, _ := net.ParseMAC("00:de:ad:be:ef:99")
	engine := testEngine()
	engine.UpdateTargetMAC(origMAC)
	engine.Pause()

	var mismatchSeen atomic.Bool
	cfg := DefaultConfig()
	cfg.TargetTimeout = 20 * time.Millisecond
	cfg.ProbeInterval = 15 * time.Millisecond
	cfg.ProbeTimeout = 5 * time.Millisecond
	cfg.TickInterval = 15 * time.Millisecond
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		return newMAC, nil
	}
	cfg.OnMismatch = func(expected, observed string) {
		if expected == "aa:bb:cc:dd:ee:01" && observed == "00:de:ad:be:ef:99" {
			mismatchSeen.Store(true)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", "10.0.0.5", engine, stats, cfg)

	waitFor(t, 5*time.Second, mismatchSeen.Load, "active probe mismatch was not triggered")
	time.Sleep(60 * time.Millisecond)
	if !engine.IsPaused() {
		t.Fatal("engine resumed onto a different MAC")
	}
	if got := engine.GetTargetMAC().String(); got != origMAC.String() {
		t.Fatalf("engine adopted stranger MAC %s, want %s", got, origMAC)
	}
}
