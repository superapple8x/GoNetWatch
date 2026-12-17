package tui

import (
	"fmt"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/models"
	"net/netip"
	"testing"
	"time"
)

func BenchmarkChartRenderFullscreen(b *testing.B) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.width, m.height = 180, 40
	m.fullscreen = true
	m.span = 2 // 300s = 1200 samples
	m.metrics.History = make([]analysis.Sample, analysis.HistorySize)
	for i := range m.metrics.History {
		m.metrics.History[i] = analysis.Sample{
			Download: float64(100+i%50) * 1e5,
			Upload:   float64(80+(i*7)%40) * 1e5,
			Total:    float64(200+i%60) * 1e5,
			PPS:      float64(50 + i%30),
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	var totalBytes int
	for i := 0; i < b.N; i++ {
		lines := m.chart(m.contentWidth(), m.height-4)
		for _, l := range lines {
			totalBytes += len(l)
		}
	}
	b.ReportMetric(float64(totalBytes)/float64(b.N), "out-bytes/op")
}

func makeBusyStats() *analysis.TrafficStats {
	s := analysis.NewTrafficStats()
	s.SetLocalIPs([]string{"192.168.1.10"})
	start := s.GetStartTime()
	for i := range 2000 {
		s.ProcessPacket(models.PacketData{
			Timestamp: start.Add(time.Duration(i%4) * 250 * time.Millisecond),
			SrcIP:     fmt.Sprintf("10.0.%d.%d", i/256, i%256),
			DstIP:     "192.168.1.10",
			SrcPort:   10000 + i,
			DstPort:   []int{443, 80, 53, 22}[i%4],
			Protocol:  []string{"TCP", "TCP", "UDP", "TCP"}[i%4],
			Length:    64 + (i%10)*140,
			Hostname:  fmt.Sprintf("host%d.example.org", i%50),
		})
	}
	return s
}

func BenchmarkRefreshOverview(b *testing.B) {
	s := makeBusyStats()
	defer s.Close()
	m := NewAnalysisModel(s, "eth0", "", 0)
	m.tab = 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.refresh()
	}
}

func BenchmarkRefreshDomainsTab(b *testing.B) {
	s := makeBusyStats()
	defer s.Close()
	m := NewAnalysisModel(s, "eth0", "", 0)
	m.tab = 3
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.refresh()
	}
}

func BenchmarkTrafficTabTickAndView(b *testing.B) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.tab = 1
	m.width, m.height = 120, 32
	m.sortName = true
	m.offset = 10
	m.totalBytes = 10_000_000
	m.metrics.IPBps = make(map[string]float64, 100)
	m.topTalkers = make([]analysis.IPStat, 100)
	for i := range 100 {
		ip := fmt.Sprintf("192.168.%d.%d", i/20, (i*13)%254+1)
		m.topTalkers[i] = analysis.IPStat{IP: ip, Bytes: 100000 - i*500}
		m.metrics.IPBps[ip] = float64(50000 - i*200)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.clampSelection()
		_ = m.View()
	}
}

func BenchmarkCleanASCII(b *testing.B) {
	sample := "Plaintext HTTP traffic on port 80 from 192.168.1.10"
	b.ReportAllocs()
	var sink string
	for i := 0; i < b.N; i++ {
		sink = clean(sample)
	}
	_ = sink
}

func makeBusyFullStats() *analysis.TrafficStats {
	s := analysis.NewTrafficStats()
	s.SetLocalIPs([]string{"10.0.0.10"})
	s.EnableDNS()
	s.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")})
	start := s.GetStartTime()
	for i := range 2000 {
		name := fmt.Sprintf("svc%d.example.org", i%400)
		p := models.PacketData{
			Timestamp: start.Add(time.Duration(i%4) * 250 * time.Millisecond),
			SrcIP:     fmt.Sprintf("10.0.%d.%d", (i%500)/250, ((i%500)%250)+1),
			DstIP:     "10.0.0.10",
			SrcMAC:    fmt.Sprintf("00:11:22:33:%02x:%02x", (i%500)/256, (i%500)%256),
			SrcPort:   10000 + i,
			DstPort:   []int{443, 80, 53, 22}[i%4],
			Protocol:  []string{"TCP", "TCP", "UDP", "TCP"}[i%4],
			Length:    64 + (i%10)*140,
			TTL:       64,
			DF:        true,
			Hostname:  name,
		}
		if i%4 == 0 {
			p.SNI = name
		}
		s.ProcessPacket(p)
	}
	return s
}

func BenchmarkRefreshProtocolsWithDevices(b *testing.B) {
	s := makeBusyFullStats()
	defer s.Close()
	// Wait for worker to drain initial packets.
	for i := range 100 {
		if len(s.FingerprintSnapshot(time.Now()).Devices) >= 500 {
			break
		}
		time.Sleep(time.Millisecond)
		_ = i
	}
	m := NewAnalysisModel(s, "eth0", "", 0)
	m.tab = 2 // Protocols
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.refresh()
	}
}

func BenchmarkRefreshDomainsWithDNSAndDevices(b *testing.B) {
	s := makeBusyFullStats()
	defer s.Close()
	for i := range 100 {
		if len(s.FingerprintSnapshot(time.Now()).Devices) >= 500 {
			break
		}
		time.Sleep(time.Millisecond)
		_ = i
	}
	m := NewAnalysisModel(s, "eth0", "", 0)
	m.tab = 3 // Domains
	m.dnsSpan = 2
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.refresh()
	}
}
