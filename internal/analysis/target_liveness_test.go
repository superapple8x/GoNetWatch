package analysis

import (
	"fmt"
	"gonetwatch/internal/models"
	"testing"
	"time"
)

func TestTargetIdleDuration(t *testing.T) {
	stats := NewTrafficStats()

	// Never-seen IP reports idle since engine start (near-zero, growing).
	if idle := stats.GetIdleDuration("10.0.0.99"); idle < 0 || idle > 5*time.Second {
		t.Fatalf("expected near-zero idle for fresh engine, got %v", idle)
	}
	if _, ok := stats.GetLastSeen("10.0.0.99"); ok {
		t.Fatal("expected unseen IP to report ok=false")
	}

	// Downlink-only traffic (DstIP) must NOT count as liveness: with MITM
	// active the poisoned gateway keeps delivering packets for a dead
	// target, and "who-has-X?" ARPs arrive as DstIP==X.
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.1", DstIP: "10.0.0.99", Length: 60, Protocol: "TCP"})
	if _, ok := stats.GetLastSeen("10.0.0.99"); ok {
		t.Fatal("DstIP-only traffic must not mark liveness")
	}

	// Sourced traffic resets idle.
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.99", DstIP: "10.0.0.1", Length: 60, Protocol: "TCP"})
	if _, ok := stats.GetLastSeen("10.0.0.99"); !ok {
		t.Fatal("expected SrcIP to be tracked as seen")
	}
	if idle := stats.GetIdleDuration("10.0.0.99"); idle > 5*time.Second {
		t.Fatalf("expected fresh idle, got %v", idle)
	}
}

// Learned target IPv6 addresses must classify traffic and refresh the same
// liveness timestamp the supervisor polls for the target's IPv4 address.
func TestLocalIPv6RefreshesTargetLiveness(t *testing.T) {
	stats := NewTrafficStats()
	stats.SetLocalIPs([]string{"192.168.100.240"})
	stats.EnableHistory()
	if !stats.AddLocalIP("2001:db8::abcd") {
		t.Fatal("expected newly learned IPv6 address")
	}
	if stats.AddLocalIP("2001:db8::abcd") {
		t.Fatal("duplicate local IP reported as new")
	}

	// Downlink from the Internet to the learned IPv6 address must count as
	// download but must not refresh liveness (dead targets keep attracting
	// downlink trickle).
	stats.ProcessPacket(models.PacketData{SrcIP: "2606:4700::1", DstIP: "2001:db8::abcd", Length: 1200, Protocol: "UDP"})
	if _, ok := stats.GetLastSeen("192.168.100.240"); ok {
		t.Fatal("IPv6 downlink marked target alive")
	}
	// Uplink from the learned address refreshes both its own and the target's
	// canonical liveness entry.
	stats.ProcessPacket(models.PacketData{SrcIP: "2001:db8::abcd", DstIP: "2606:4700::1", Length: 900, Protocol: "UDP"})

	if idle := stats.GetIdleDuration("192.168.100.240"); idle > 5*time.Second {
		t.Fatalf("IPv6 target traffic did not refresh liveness, idle=%v", idle)
	}
	down, up := stats.DirectionTotals()
	if down != 1200 || up != 900 {
		t.Fatalf("DirectionTotals = (%d, %d), want (1200, 900)", down, up)
	}
}

func TestAddLocalIPBounded(t *testing.T) {
	stats := NewTrafficStats()
	stats.SetLocalIPs([]string{"192.168.100.240"})
	for i := 0; i < maxLocalIPs+10; i++ {
		stats.AddLocalIP(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if len(stats.localIPs) != maxLocalIPs {
		t.Fatalf("localIPs = %d, want cap %d", len(stats.localIPs), maxLocalIPs)
	}
	if !stats.localIPs["192.168.100.240"] {
		t.Fatal("canonical liveness target was evicted")
	}
}

// Intermittent downlink trickle (the disconnected-target scenario) must
// not keep resetting idle: only sourced packets do.
func TestTargetIdleIgnoresDownlinkTrickle(t *testing.T) {
	stats := NewTrafficStats()

	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.7", Length: 60, Protocol: "TCP"})
	time.Sleep(50 * time.Millisecond)
	// Trickle of packets addressed TO the target (gateway downlink for a
	// dead host, "who-has?" ARPs via the arp.dst fallback).
	for i := 0; i < 5; i++ {
		stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.1", DstIP: "10.0.0.7", Length: 60, Protocol: "TCP"})
		time.Sleep(10 * time.Millisecond)
	}
	if idle := stats.GetIdleDuration("10.0.0.7"); idle < 50*time.Millisecond {
		t.Fatalf("downlink trickle reset liveness, idle=%v", idle)
	}
}

func TestTargetOfflineAlertDedup(t *testing.T) {
	stats := NewTrafficStats()

	stats.ReportTargetOffline("10.0.0.5", 20*time.Second)
	stats.ReportTargetOffline("10.0.0.5", 25*time.Second) // no-op: same episode

	alerts := stats.GetAllAlerts()
	offline := 0
	for _, a := range alerts {
		if a.Type == AnomalyTargetOffline {
			offline++
		}
	}
	if offline != 1 {
		t.Fatalf("expected 1 offline alert, got %d", offline)
	}

	stats.ReportTargetBack("10.0.0.5")
	stats.ReportTargetBack("10.0.0.5") // no-op: already back

	// New episode alerts again.
	stats.ReportTargetOffline("10.0.0.5", 30*time.Second)
	offline = 0
	reconnected := 0
	for _, a := range stats.GetAllAlerts() {
		switch a.Type {
		case AnomalyTargetOffline:
			offline++
		case AnomalyTargetBack:
			reconnected++
		}
	}
	if offline != 2 || reconnected != 1 {
		t.Fatalf("expected 2 offline + 1 reconnected, got %d + %d", offline, reconnected)
	}
}

func TestSecurityAlertsExcludeLiveness(t *testing.T) {
	stats := NewTrafficStats()

	stats.ReportTargetOffline("10.0.0.5", 20*time.Second)
	if got := stats.GetAlerts(); len(got) != 0 {
		t.Fatalf("expected liveness excluded from security panel, got %v", got)
	}
	if got := stats.GetAllAlerts(); len(got) != 1 {
		t.Fatalf("expected liveness kept in full history, got %d", len(got))
	}
}
