package analysis

import (
	"strings"
	"testing"

	"gonetwatch/internal/models"
)

// DirectionBytes must reflect per-IP source bytes (upload) and destination
// bytes (download) tracked by ProcessPacket.
func TestDirectionBytes(t *testing.T) {
	stats := NewTrafficStats()
	defer stats.Close()

	// Download: sourced by the router, addressed to the target.
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.1", DstIP: "10.0.0.5", Length: 1200, Protocol: "TCP"})
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.1", DstIP: "10.0.0.5", Length: 800, Protocol: "TCP"})
	// Upload: sourced by the target.
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.5", DstIP: "10.0.0.1", Length: 300, Protocol: "TCP"})

	src, dst := stats.DirectionBytes("10.0.0.5")
	if src != 300 || dst != 2000 {
		t.Fatalf("DirectionBytes(target) = (%d, %d), want (300, 2000)", src, dst)
	}
	src, dst = stats.DirectionBytes("10.0.0.1")
	if src != 2000 || dst != 300 {
		t.Fatalf("DirectionBytes(router) = (%d, %d), want (2000, 300)", src, dst)
	}

	// Unknown and empty IPs report zero.
	if src, dst := stats.DirectionBytes("10.0.0.99"); src != 0 || dst != 0 {
		t.Fatalf("DirectionBytes(unknown) = (%d, %d), want (0, 0)", src, dst)
	}
	if src, dst := stats.DirectionBytes(""); src != 0 || dst != 0 {
		t.Fatalf("DirectionBytes(\"\") = (%d, %d), want (0, 0)", src, dst)
	}

	// DstIP==SrcIP must not count toward the destination counter, and an
	// empty DstIP must not create a destination entry either.
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.9", DstIP: "10.0.0.9", Length: 100, Protocol: "TCP"})
	stats.ProcessPacket(models.PacketData{SrcIP: "10.0.0.7", Length: 50, Protocol: "TCP"})
	if src, dst := stats.DirectionBytes("10.0.0.9"); src != 100 || dst != 0 {
		t.Fatalf("DirectionBytes(same src/dst) = (%d, %d), want (100, 0)", src, dst)
	}
	if src, dst := stats.DirectionBytes("10.0.0.7"); src != 50 || dst != 0 {
		t.Fatalf("DirectionBytes(empty dst) = (%d, %d), want (50, 0)", src, dst)
	}
}

func countAsymmetricAlerts(alerts []Alert, ip string) int {
	n := 0
	for _, a := range alerts {
		if a.Type == AnomalyAsymmetricPath && (ip == "" || a.Source == ip) {
			n++
		}
	}
	return n
}

// ReportAsymmetricPath fires once per episode, ReportAsymmetricResolved
// re-arms it, and the alert lands in GetAllAlerts as MITM_ASYMMETRIC_PATH.
func TestReportAsymmetricPathDedupeAndRearm(t *testing.T) {
	stats := NewTrafficStats()
	defer stats.Close()

	stats.ReportAsymmetricPath("10.0.0.5", 42, 100000)
	// Same episode: a second call must be a no-op.
	stats.ReportAsymmetricPath("10.0.0.5", 84, 200000)

	alerts := stats.GetAllAlerts()
	if n := countAsymmetricAlerts(alerts, "10.0.0.5"); n != 1 {
		t.Fatalf("asymmetric alerts for target = %d, want 1 (dedupe): %+v", n, alerts)
	}

	var first Alert
	for _, a := range alerts {
		if a.Type == AnomalyAsymmetricPath {
			first = a
		}
	}
	if first.Source != "10.0.0.5" {
		t.Fatalf("alert source = %q, want 10.0.0.5", first.Source)
	}
	if first.Severity != "Warning" {
		t.Fatalf("alert severity = %q, want Warning", first.Severity)
	}
	if string(first.Type) != "MITM_ASYMMETRIC_PATH" {
		t.Fatalf("alert type = %q, want MITM_ASYMMETRIC_PATH", first.Type)
	}
	// Message reports download (dst) bytes in and upload (src) bytes out.
	if !strings.Contains(first.Message, "100000 bytes in") || !strings.Contains(first.Message, "42 bytes out") {
		t.Fatalf("alert message missing byte counts: %q", first.Message)
	}
	if !strings.Contains(first.Message, "one-way") {
		t.Fatalf("alert message missing one-way hint: %q", first.Message)
	}

	// A different IP is a separate episode.
	stats.ReportAsymmetricPath("10.0.0.6", 0, 5000)
	if n := countAsymmetricAlerts(stats.GetAllAlerts(), "10.0.0.6"); n != 1 {
		t.Fatalf("asymmetric alerts for 10.0.0.6 = %d, want 1", n)
	}

	// Resolve marks the open warning recovered and re-arms the episode.
	stats.ReportAsymmetricResolved("10.0.0.5")
	alerts = stats.GetAllAlerts()
	recovered := false
	for _, a := range alerts {
		if a.Type == AnomalyAsymmetricPath && a.Source == "10.0.0.5" && a.Recovered != nil {
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("resolved alert not marked recovered: %+v", alerts)
	}

	// A new episode after resolution alerts again.
	stats.ReportAsymmetricPath("10.0.0.5", 10, 300000)
	if n := countAsymmetricAlerts(stats.GetAllAlerts(), "10.0.0.5"); n != 2 {
		t.Fatalf("asymmetric alerts after re-arm = %d, want 2", n)
	}

	// Resolving an IP with no open episode is a silent no-op.
	before := len(stats.GetAllAlerts())
	stats.ReportAsymmetricResolved("10.0.0.99")
	if after := len(stats.GetAllAlerts()); after != before {
		t.Fatalf("ReportAsymmetricResolved on clean IP added an alert: %d -> %d", before, after)
	}
}
