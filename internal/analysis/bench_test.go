package analysis

import (
	"fmt"
	"gonetwatch/internal/models"
	"net/netip"
	"testing"
	"time"
)

func BenchmarkProcessPacket(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	s.SetLocalIPs([]string{"192.168.1.10"})
	s.EnableHistory()
	start := s.GetStartTime()

	pkts := make([]models.PacketData, 64)
	for i := range pkts {
		pkts[i] = models.PacketData{
			Timestamp: start.Add(time.Duration(i%100) * 10 * time.Millisecond),
			SrcIP:     fmt.Sprintf("192.168.1.%d", 10+i%16),
			DstIP:     fmt.Sprintf("10.0.0.%d", 1+i%32),
			SrcPort:   40000 + i%500,
			DstPort:   []int{443, 80, 53, 22}[i%4],
			Protocol:  []string{"TCP", "TCP", "UDP", "TCP"}[i%4],
			Length:    64 + (i%10)*140,
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt := pkts[i&63]
		// Advance timestamp slowly across 250ms buckets without exceeding 120s buffer.
		pkt.Timestamp = start.Add(time.Duration((i/4096)%100) * 250 * time.Millisecond)
		s.ProcessPacket(pkt)
	}
}

func BenchmarkGetTopTalkers(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	start := s.GetStartTime()
	for i := range 10000 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start,
			SrcIP:     fmt.Sprintf("10.0.%d.%d", i/256, i%256),
			Length:    100 + (i*37)%10000,
			Protocol:  "TCP",
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := s.GetTopTalkers(100)
		if len(res) != 100 {
			b.Fatalf("got %d", len(res))
		}
	}
}

func BenchmarkGetTopPorts(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	start := s.GetStartTime()
	for i := 1; i <= 20000; i++ {
		s.ProcessPacket(models.PacketData{
			Timestamp: start,
			SrcPort:   i,
			DstPort:   443,
			Length:    64 + (i*17)%1500,
			Protocol:  "TCP",
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := s.GetTopPorts(50)
		if len(res) != 50 {
			b.Fatalf("got %d", len(res))
		}
	}
}

func BenchmarkGetMetricsHighCardinality(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	s.SetLocalIPs([]string{"192.168.1.10"})
	start := s.GetStartTime()
	for i := range 5000 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start.Add(time.Duration(i%4) * 250 * time.Millisecond),
			SrcIP:     fmt.Sprintf("10.1.%d.%d", i/256, i%256),
			DstIP:     "192.168.1.10",
			Length:    512,
			Protocol:  "TCP",
		})
	}
	now := start.Add(time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.metricsAt(now)
	}
}

func BenchmarkAnomalyDetectorProcessPacket(b *testing.B) {
	ad := NewAnomalyDetector(DefaultConfig())
	start := time.Unix(1700000000, 0)
	pkts := []models.PacketData{
		{Timestamp: start, SrcIP: "192.168.1.10", DstPort: 443, Protocol: "TCP", Length: 1400},
		{Timestamp: start, SrcIP: "192.168.1.11", DstPort: 80, Protocol: "TCP", Length: 500},
		{Timestamp: start, SrcIP: "192.168.1.12", DstPort: 53, Protocol: "UDP", Length: 80},
		{Timestamp: start, SrcIP: "192.168.1.13", DstPort: 22, Protocol: "TCP", Length: 200, IsBroadcast: true},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt := pkts[i&3]
		pkt.Timestamp = start.Add(time.Duration(i/1000) * time.Millisecond)
		ad.ProcessPacket(pkt)
	}
}

func BenchmarkGetRecentSecurityAlerts(b *testing.B) {
	ad := NewAnomalyDetector(DefaultConfig())
	now := time.Unix(1700000000, 0)
	for i := range 20 {
		ad.ProcessPacket(models.PacketData{
			Timestamp: now.Add(time.Duration(i) * time.Second),
			SrcIP:     fmt.Sprintf("10.0.0.%d", i+1),
			DstPort:   80,
			Protocol:  "TCP",
		})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ad.GetRecentSecurityAlerts(20)
	}
}

func BenchmarkProcessPacketFullPipeline(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	s.SetLocalIPs([]string{"192.168.1.10"})
	s.EnableDNS()
	s.EnableDNSHistory()
	s.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	s.EnableHistory()
	start := s.GetStartTime()

	pkts := make([]models.PacketData, 64)
	for i := range pkts {
		p := models.PacketData{
			Timestamp: start.Add(time.Duration(i%100) * 10 * time.Millisecond),
			SrcIP:     fmt.Sprintf("192.168.1.%d", 10+i%16),
			DstIP:     fmt.Sprintf("10.0.0.%d", 1+i%32),
			SrcMAC:    fmt.Sprintf("00:11:22:33:44:%02x", 10+i%16),
			SrcPort:   40000 + i%500,
			DstPort:   []int{443, 80, 53, 22}[i%4],
			Protocol:  []string{"TCP", "TCP", "UDP", "TCP"}[i%4],
			Length:    64 + (i%10)*140,
			TTL:       64,
			DF:        true,
			TCPFlags:  0x0010,
			TCPWindow: 501,
		}
		if i%8 == 0 {
			p.SNI = fmt.Sprintf("svc%d.example.com", i%16)
			p.Hostname = p.SNI
		}
		pkts[i] = p
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt := pkts[i&63]
		pkt.Timestamp = start.Add(time.Duration((i/4096)%100) * 250 * time.Millisecond)
		s.ProcessPacket(pkt)
	}
}

func BenchmarkFingerprintSnapshot500(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	s.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")})
	start := s.GetStartTime()
	for i := range 500 {
		s.fp.observe(models.PacketData{
			Timestamp: start.Add(time.Duration(i) * time.Millisecond),
			SrcIP:     fmt.Sprintf("10.0.%d.%d", i/250, (i%250)+1),
			SrcMAC:    fmt.Sprintf("00:11:22:33:%02x:%02x", i/256, i%256),
			Protocol:  "TCP",
			Length:    120,
			TTL:       64,
			DF:        true,
			TCPFlags:  0x0010,
		}, false, s)
	}
	now := start.Add(5 * time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := s.FingerprintSnapshot(now)
		if len(snap.Devices) != 500 {
			b.Fatalf("got %d", len(snap.Devices))
		}
	}
}

func BenchmarkDNSWindow300s(b *testing.B) {
	s := NewTrafficStats()
	defer s.Close()
	s.EnableDNS()
	start := s.GetStartTime()
	for sec := range 300 {
		ts := start.Add(time.Duration(sec) * time.Second)
		for j := range 5 {
			name := fmt.Sprintf("host%d.example.org", (sec*5+j)%500)
			s.dns.observe(models.PacketData{
				Timestamp: ts,
				SrcIP:     "192.168.1.10",
				DstIP:     "1.1.1.1",
				SrcPort:   50000 + j,
				DstPort:   53,
				Protocol:  "UDP",
				Length:    72,
				Hostname:  name,
				DNS:       &models.DNSMessage{Name: name, ID: uint16(sec*10 + j), Type: 1, Class: 1},
			}, s)
		}
	}
	now := start.Add(299 * time.Second)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := s.DNSWindow(now, 300)
		if len(snap.Rows) == 0 {
			b.Fatal("empty snapshot")
		}
	}
}
