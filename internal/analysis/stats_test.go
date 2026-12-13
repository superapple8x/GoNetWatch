package analysis

import (
	"gonetwatch/internal/models"
	"testing"
	"time"
)

func TestGetTopPorts(t *testing.T) {
	stats := NewTrafficStats()

	// Simulating packets
	// Port 80: 1000 bytes
	stats.ProcessPacket(models.PacketData{
		SrcPort:  80,
		DstPort:  12345,
		Length:   500,
		Protocol: "TCP",
	})
	stats.ProcessPacket(models.PacketData{
		SrcPort:  12345,
		DstPort:  80,
		Length:   500,
		Protocol: "TCP",
	})

	// Port 443: 2000 bytes
	stats.ProcessPacket(models.PacketData{
		SrcPort:  443,
		DstPort:  12345,
		Length:   1000,
		Protocol: "TCP",
	})
	stats.ProcessPacket(models.PacketData{
		SrcPort:  12345,
		DstPort:  443,
		Length:   1000,
		Protocol: "TCP",
	})

	// Port 53: 100 bytes
	stats.ProcessPacket(models.PacketData{
		SrcPort:  53,
		DstPort:  12345,
		Length:   50,
		Protocol: "UDP",
	})
	stats.ProcessPacket(models.PacketData{
		SrcPort:  12345,
		DstPort:  53,
		Length:   50,
		Protocol: "UDP",
	})

	topPorts := stats.GetTopPorts(3)

	if len(topPorts) != 3 {
		t.Fatalf("Expected 3 top ports, got %d", len(topPorts))
	}

	// 12345 should be first (3100 bytes)
	if topPorts[0].Port != 12345 || topPorts[0].Bytes != 3100 {
		t.Errorf("Expected port 12345 with 3100 bytes, got %d with %d bytes", topPorts[0].Port, topPorts[0].Bytes)
	}

	// 443 should be second (2000 bytes)
	if topPorts[1].Port != 443 || topPorts[1].Bytes != 2000 {
		t.Errorf("Expected port 443 with 2000 bytes, got %d with %d bytes", topPorts[1].Port, topPorts[1].Bytes)
	}

	// 80 should be third (1000 bytes)
	if topPorts[2].Port != 80 || topPorts[2].Bytes != 1000 {
		t.Errorf("Expected port 80 with 1000 bytes, got %d with %d bytes", topPorts[2].Port, topPorts[2].Bytes)
	}
}

func TestGlobalBandwidthSmoothing(t *testing.T) {
	stats := NewTrafficStats()
	defer stats.Close()
	start := stats.GetStartTime()
	for _, offset := range []time.Duration{0, 500 * time.Millisecond, time.Second} {
		stats.ProcessPacket(models.PacketData{Length: 500, Timestamp: start.Add(offset)})
	}
	for _, tc := range []struct {
		ms       int
		bps, pps float64
	}{
		{249, 0, 0}, {250, 16000, 4}, {1000, 8000, 2}, {1000, 8000, 2},
		{1250, 8000, 2}, {1750, 4000, 1}, {2250, 0, 0},
	} {
		m := stats.metricsAt(start.Add(time.Duration(tc.ms) * time.Millisecond))
		if m.GlobalBps != tc.bps || m.GlobalPps != tc.pps {
			t.Errorf("at %dms: %+v", tc.ms, m)
		}
	}
}

func TestIPBandwidthSmoothingDecaysWhenInactive(t *testing.T) {
	stats := NewTrafficStats()
	defer stats.Close()
	start := stats.GetStartTime()

	// Window 1: traffic for IP
	stats.ProcessPacket(models.PacketData{
		Timestamp: start,
		DstIP:     "1.1.1.1",
		Length:    1000,
	})
	first := stats.metricsAt(start.Add(250 * time.Millisecond))

	// Window 2: no traffic; value should be lower but still present
	second := stats.metricsAt(start.Add(500 * time.Millisecond))

	// Window 3: still no traffic; value should decay further
	third := stats.metricsAt(start.Add(750 * time.Millisecond))

	if first.IPBps["1.1.1.1"] <= 0 {
		t.Fatalf("expected initial IP bandwidth > 0, got %.2f", first.IPBps["1.1.1.1"])
	}

	if second.IPBps["1.1.1.1"] >= first.IPBps["1.1.1.1"] {
		t.Fatalf("expected bandwidth to decrease after an empty window, got first=%.2f second=%.2f", first.IPBps["1.1.1.1"], second.IPBps["1.1.1.1"])
	}

	if thirdVal, ok := third.IPBps["1.1.1.1"]; !ok || thirdVal >= second.IPBps["1.1.1.1"] {
		t.Fatalf("expected bandwidth to keep decaying; second=%.2f third=%.2f", second.IPBps["1.1.1.1"], thirdVal)
	}
}

func TestLatePacketsAndAnalysisTime(t *testing.T) {
	s := NewTrafficStats()
	start := s.GetStartTime()
	s.ProcessPacket(models.PacketData{Timestamp: start.Add(1250 * time.Millisecond), Length: 100, SrcIP: "a", DstIP: "b"})
	s.ProcessPacket(models.PacketData{Timestamp: start, Length: 200, Hostname: "example.org", DstPort: 80})
	s.Close()
	m := s.metricsAt(start.Add(1500 * time.Millisecond))
	if m.GlobalBps != 800 || m.IPBps["a"] != 800 || m.IPBps["b"] != 800 || s.GetTotalDataTransferred() != 300 {
		t.Fatalf("late packet displaced current data: %+v", m)
	}
	if domains := s.GetDomainLog(); len(domains) != 1 || !domains[0].Timestamp.Equal(start) {
		t.Fatalf("domain timestamp: %+v", domains)
	}
	if alerts := s.GetAlerts(); len(alerts) != 1 || !alerts[0].Timestamp.Equal(start) {
		t.Fatalf("alert timestamp: %+v", alerts)
	}
}

func TestAnalysisOverflowPreservesTotals(t *testing.T) {
	s := NewTrafficStats()
	// Block the consumer after it dequeues at most one frame.
	s.domainMu.Lock()
	n := cap(s.analysisChan) + 2
	for range n {
		s.ProcessPacket(models.PacketData{Length: 64, Hostname: "example.org"})
	}
	s.domainMu.Unlock()
	s.Close()
	_, dropped := s.LossCounts()
	if dropped < 1 || dropped > 2 || s.GetTotalPackets() != int64(n) || s.GetTotalDataTransferred() != int64(n*64) {
		t.Fatalf("drops=%d packets=%d bytes=%d", dropped, s.GetTotalPackets(), s.GetTotalDataTransferred())
	}
}
