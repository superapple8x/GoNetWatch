package supervisor

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/models"
)

const asymTarget = "10.0.0.5"

// startFeeder processes pkt every 5ms (~6KB per 50ms window at 600 bytes)
// until the returned stop func is called. Safe to call stop multiple times.
func startFeeder(stats *analysis.TrafficStats, pkt models.PacketData) (stop func()) {
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				stats.ProcessPacket(pkt)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

func countAsymmetric(stats *analysis.TrafficStats) int {
	n := 0
	for _, a := range stats.GetAllAlerts() {
		if a.Type == analysis.AnomalyAsymmetricPath && a.Source == asymTarget {
			n++
		}
	}
	return n
}

func asymmetricRecovered(stats *analysis.TrafficStats) bool {
	for _, a := range stats.GetAllAlerts() {
		if a.Type == analysis.AnomalyAsymmetricPath && a.Source == asymTarget && a.Recovered != nil {
			return true
		}
	}
	return false
}

// asymmetricTestConfig returns a millisecond-scale config where liveness
// probing never runs (TargetTimeout huge) so only the asymmetric check acts.
func asymmetricTestConfig() Config {
	cfg := DefaultConfig()
	cfg.TargetTimeout = time.Hour
	cfg.TickInterval = 10 * time.Millisecond
	cfg.AsymmetricWindow = 50 * time.Millisecond
	cfg.MinDownloadBytes = 1000
	cfg.MaxUploadTrickle = 100
	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		return mac, nil
	}
	return cfg
}

// One-way poison: download to the target flows while its upload stays a
// trickle. Exactly one warning must fire per episode, resolve when upload
// recovers, and re-arm for a later episode.
func TestAsymmetricPathAlertFiresOnceAndRearms(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()
	cfg := asymmetricTestConfig()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", asymTarget, engine, stats, cfg)

	// Download-only: router -> target. The target never uploads.
	stopDownload := startFeeder(stats, models.PacketData{SrcIP: "10.0.0.1", DstIP: asymTarget, Length: 600, Protocol: "TCP"})
	defer stopDownload()

	waitFor(t, 5*time.Second, func() bool { return countAsymmetric(stats) == 1 }, "no MITM_ASYMMETRIC_PATH alert for download-only traffic")

	// Continued download must not re-fire: the detector dedupes per episode.
	time.Sleep(150 * time.Millisecond)
	if n := countAsymmetric(stats); n != 1 {
		t.Fatalf("alert fired %d times in one episode, want exactly 1", n)
	}
	if engine.IsPaused() {
		t.Fatal("asymmetric check must never pause the engine")
	}

	// Upload recovers above the trickle threshold -> episode resolves.
	stopUpload := startFeeder(stats, models.PacketData{SrcIP: asymTarget, DstIP: "10.0.0.1", Length: 600, Protocol: "TCP"})
	waitFor(t, 5*time.Second, func() bool { return asymmetricRecovered(stats) }, "asymmetric episode never resolved after upload recovered")
	stopUpload()

	// Download-only again -> a fresh episode alerts a second time (re-arm).
	waitFor(t, 5*time.Second, func() bool { return countAsymmetric(stats) == 2 }, "asymmetric alert did not re-arm after resolution")
	time.Sleep(120 * time.Millisecond)
	if n := countAsymmetric(stats); n != 2 {
		t.Fatalf("alert count = %d after re-arm episode, want exactly 2", n)
	}
	if engine.IsPaused() {
		t.Fatal("engine paused during asymmetric detection")
	}
}

// Bidirectional traffic (both directions grow) must never alert.
func TestNoAsymmetricAlertWhenBidirectional(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()
	cfg := asymmetricTestConfig()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", asymTarget, engine, stats, cfg)

	stopDownload := startFeeder(stats, models.PacketData{SrcIP: "10.0.0.1", DstIP: asymTarget, Length: 600, Protocol: "TCP"})
	defer stopDownload()
	stopUpload := startFeeder(stats, models.PacketData{SrcIP: asymTarget, DstIP: "10.0.0.1", Length: 600, Protocol: "TCP"})
	defer stopUpload()

	// Several tumbling windows of healthy two-way traffic.
	time.Sleep(300 * time.Millisecond)
	if n := countAsymmetric(stats); n != 0 {
		t.Fatalf("got %d MITM_ASYMMETRIC_PATH alerts for bidirectional traffic, want 0", n)
	}
	if engine.IsPaused() {
		t.Fatal("engine paused during bidirectional traffic")
	}
}

// A paused engine (no active MITM) must not evaluate the asymmetric check.
func TestNoAsymmetricAlertWhilePaused(t *testing.T) {
	stats := analysis.NewTrafficStats()
	engine := testEngine()
	engine.Pause()

	cfg := DefaultConfig()
	// Tiny TargetTimeout so the paused path takes the throttled active-resume
	// branch from the first tick; the failing probe keeps the engine paused.
	// (The passive resume branch resumes even when the probe fails.)
	cfg.TargetTimeout = time.Millisecond
	cfg.ProbeInterval = 5 * time.Millisecond
	cfg.ProbeTimeout = time.Millisecond
	cfg.TickInterval = 10 * time.Millisecond
	cfg.AsymmetricWindow = 40 * time.Millisecond
	cfg.MinDownloadBytes = 1000
	cfg.MaxUploadTrickle = 100
	cfg.Probe = func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error) {
		return nil, errors.New("timeout waiting for ARP reply")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, "eth0", asymTarget, engine, stats, cfg)

	// Heavy download-only traffic while paused must not alert.
	stopDownload := startFeeder(stats, models.PacketData{SrcIP: "10.0.0.1", DstIP: asymTarget, Length: 600, Protocol: "TCP"})
	defer stopDownload()

	time.Sleep(300 * time.Millisecond)
	if n := countAsymmetric(stats); n != 0 {
		t.Fatalf("got %d MITM_ASYMMETRIC_PATH alerts while paused, want 0", n)
	}
	if !engine.IsPaused() {
		t.Fatal("engine unexpectedly resumed; test is vacuous")
	}
}
