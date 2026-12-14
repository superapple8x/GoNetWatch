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

func TestTopKOrderAndTieBreaking(t *testing.T) {
	s := NewTrafficStats()
	defer s.Close()
	// Equal byte counts must tie-break lexicographically by IP / numerically by Port.
	for _, tc := range []struct {
		ip   string
		port int
		n    int
	}{
		{"10.0.0.5", 500, 100},
		{"10.0.0.2", 200, 100},
		{"10.0.0.9", 900, 300},
		{"10.0.0.1", 100, 100},
		{"10.0.0.4", 400, 200},
		{"10.0.0.3", 300, 300},
	} {
		s.ProcessPacket(models.PacketData{SrcIP: tc.ip, DstPort: tc.port, Length: tc.n, Protocol: "TCP"})
	}
	gotIPs := s.GetTopTalkers(4)
	wantIPs := []IPStat{
		{IP: "10.0.0.3", Bytes: 300},
		{IP: "10.0.0.9", Bytes: 300},
		{IP: "10.0.0.4", Bytes: 200},
		{IP: "10.0.0.1", Bytes: 100},
	}
	if len(gotIPs) != len(wantIPs) {
		t.Fatalf("talkers len: got %d want %d", len(gotIPs), len(wantIPs))
	}
	for i := range wantIPs {
		if gotIPs[i] != wantIPs[i] {
			t.Fatalf("talker[%d]: got %+v want %+v", i, gotIPs[i], wantIPs[i])
		}
	}
	gotPorts := s.GetTopPorts(4)
	wantPorts := []PortStat{
		{Port: 300, Bytes: 300},
		{Port: 900, Bytes: 300},
		{Port: 400, Bytes: 200},
		{Port: 100, Bytes: 100},
	}
	if len(gotPorts) != len(wantPorts) {
		t.Fatalf("ports len: got %d want %d", len(gotPorts), len(wantPorts))
	}
	for i := range wantPorts {
		if gotPorts[i] != wantPorts[i] {
			t.Fatalf("port[%d]: got %+v want %+v", i, gotPorts[i], wantPorts[i])
		}
	}
}

func TestRingBuffersWrapAndRecover(t *testing.T) {
	// Domain ring buffer preserves last maxDomainLog entries in chronological order.
	s := NewTrafficStats()
	start := s.GetStartTime()
	for i := range 75 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start.Add(time.Duration(i) * time.Millisecond),
			Length:    64,
			DstPort:   443,
			Protocol:  "TCP",
			Hostname:  (time.Duration(i) * time.Millisecond).String() + ".example.test",
		})
	}
	s.Close()
	log := s.GetDomainLog()
	if len(log) != s.maxDomainLog {
		t.Fatalf("domainLog len=%d want %d", len(log), s.maxDomainLog)
	}
	if log[0].Hostname != (25*time.Millisecond).String()+".example.test" || log[len(log)-1].Hostname != (74*time.Millisecond).String()+".example.test" {
		t.Fatalf("domainLog wrap order wrong: first=%q last=%q", log[0].Hostname, log[len(log)-1].Hostname)
	}

	// Alert ring buffer wraparound + recovery update on wrapped open alert.
	cfg := DefaultConfig()
	cfg.DoSThreshold = 1
	ad := NewAnomalyDetector(cfg)
	t0 := time.Unix(1700000000, 0)
	// Open a DoS alert for 10.0.0.1 at t0.
	ad.ProcessPacket(models.PacketData{Timestamp: t0, SrcIP: "10.0.0.1"})
	ad.ProcessPacket(models.PacketData{Timestamp: t0, SrcIP: "10.0.0.1"})
	// Push 25 unsecure alerts to wrap the 20-element UI ring buffer while leaving the DoS alert in allAlerts.
	for i := range 25 {
		ad.ProcessPacket(models.PacketData{
			Timestamp: t0.Add(time.Duration(i) * time.Millisecond),
			SrcIP:     "10.0.1." + time.Duration(i).String(),
			DstPort:   80,
		})
	}
	// Recover the DoS episode after 2 quiet seconds.
	ad.expire(t0.Add(3 * time.Second))
	all := ad.GetAllAlerts()
	if len(all) != 26 || all[0].Type != AnomalyDoS || all[0].Recovered == nil {
		t.Fatalf("allAlerts recovery after UI ring wrap failed: len=%d first=%+v", len(all), all[0])
	}
	recent := ad.GetRecentSecurityAlerts(20)
	if len(recent) != 20 || recent[0].ID != 7 || recent[19].ID != 26 {
		t.Fatalf("recent ring wrap order wrong: len=%d firstID=%d lastID=%d", len(recent), recent[0].ID, recent[len(recent)-1].ID)
	}
}

func TestProcessIfLocalAndAsymmetricMITM(t *testing.T) {
	s := NewTrafficStats()
	s.SetLocalIPs([]string{"10.9.58.57"})
	s.EnableHistory()
	start := s.GetStartTime()

	if s.ProcessIfLocal(models.PacketData{Timestamp: start, Length: 500, SrcIP: "10.9.57.122", DstIP: "224.0.0.251", Protocol: "UDP", DstPort: 5353, Hostname: "noise.local"}) {
		t.Fatal("unrelated multicast frame should be ignored")
	}
	if !s.ProcessIfLocal(models.PacketData{Timestamp: start, Length: 9000, SrcIP: "10.9.58.57", DstIP: "142.250.1.1", Protocol: "UDP", DstPort: 443, Hostname: "www.youtube.com"}) {
		t.Fatal("target upload frame should be accepted")
	}
	if !s.ProcessIfLocal(models.PacketData{Timestamp: start, Length: 120, SrcIP: "10.9.58.57", DstIP: "239.255.255.250", Protocol: "UDP", DstPort: 1900, Hostname: "239.255.255.250:1900"}) {
		t.Fatal("target SSDP frame should be accepted")
	}
	s.Close()

	if s.GetTotalPackets() != 2 || s.GetTotalDataTransferred() != 9120 {
		t.Fatalf("totals = (%d pkts, %d B), want (2, 9120)", s.GetTotalPackets(), s.GetTotalDataTransferred())
	}
	down, up := s.DirectionTotals()
	if !IsAsymmetricMITM(up, down) {
		t.Fatalf("expected asymmetric MITM for up=%d down=%d", up, down)
	}
	if IsAsymmetricMITM(AsymmetricMinUploadBytes-1, 0) || IsAsymmetricMITM(up, 1) {
		t.Fatal("IsAsymmetricMITM threshold check failed")
	}
	domains := s.GetAllDomains()
	if len(domains) != 2 {
		t.Fatalf("domains = %+v, want 2 entries", domains)
	}
	for _, d := range domains {
		if d.Hostname == "239.255.255.250:1900" && d.Source != "HTTP" {
			t.Fatalf("SSDP source = %q, want HTTP", d.Source)
		}
		if d.Hostname == "noise.local" {
			t.Fatal("unrelated peer domain leaked into target domain log")
		}
	}
}
