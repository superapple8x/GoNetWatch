package analysis

import (
	"fmt"
	"testing"
	"time"

	"gonetwatch/internal/models"
)

func dnsPacket(t time.Time, reply bool) models.PacketData {
	p := models.PacketData{Timestamp: t, Length: 64, Protocol: "UDP", SrcIP: "192.0.2.1", DstIP: "192.0.2.2", SrcPort: 40000, DstPort: 53, DNS: &models.DNSMessage{Name: "App.Example.", Type: 1, Class: 1, Response: reply}}
	if reply {
		p.SrcIP, p.DstIP = p.DstIP, p.SrcIP
		p.SrcPort, p.DstPort = p.DstPort, p.SrcPort
	}
	return p
}

func TestDNSWorker(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := NewTrafficStats()
	s.EnableDNS()
	s.ProcessPacket(dnsPacket(now, false))
	s.ProcessPacket(dnsPacket(now.Add(12*time.Millisecond), true))
	s.ProcessPacket(models.PacketData{Timestamp: now, SNI: "app.example", HTTPHost: "cached.example"})
	s.ProcessPacket(models.PacketData{Timestamp: now, DNSInvalid: true})
	s.Close()
	x := s.DNSWindow(now.Add(time.Second), 60)
	r := x.Rows["app.example"]
	if !x.Partial || x.Skipped != 1 || len(x.Rows) != 2 || r.Seen() != 2 || r.Queries != 1 || r.Responses != 1 || r.Samples != 1 || r.RTT != 12*time.Millisecond || x.Codes[0] != 1 || x.Types[1] != 1 || x.Errors != 0 || x.Rows["cached.example"].HTTP != 1 || len(s.GetDomainLog()) != 3 {
		t.Fatal(x)
	}
	if len(x.Trend) != 60 || x.Trend[58].Names != 2 || x.Trend[58].Queries != 1 || x.Trend[58].RTT != 12*time.Millisecond || x.Trend[59].Names != 0 {
		t.Fatal("incorrect per-second DNS trend")
	}
	delete(x.Rows, "app.example")
	if len(s.DNSWindow(now.Add(time.Second), 60).Rows) != 2 {
		t.Fatal("snapshot aliases worker state")
	}
}

func TestDNSTransactions(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name                string
		delay               time.Duration
		retry               bool
		samples, unanswered int64
	}{
		{"boundary", 5 * time.Second, false, 1, 0},
		{"late", 6 * time.Second, false, 0, 1},
		{"retry", 2 * time.Second, true, 0, 0},
		{"negative", -time.Millisecond, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewTrafficStats()
			s.EnableDNS()
			defer s.Close()
			q := dnsPacket(now, false)
			s.analyzeNames(q)
			if tc.retry {
				q.Timestamp = now.Add(time.Second)
				s.analyzeNames(q)
			}
			r := dnsPacket(now.Add(tc.delay), true)
			r.DNS.Code = 3
			r.DNS.Truncated = true
			s.analyzeNames(r)
			s.analyzeNames(r)
			x := s.DNSWindow(now.Add(max(0, tc.delay)), 60)
			if x.Samples != tc.samples || x.Unanswered != tc.unanswered || x.Errors != 2 || x.Truncated != 2 || x.Codes[3] != 2 || tc.retry && x.Queries != 2 {
				t.Fatal(x)
			}
		})
	}
}

func TestDNSIndependentClients(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewTrafficStats()
	s.EnableDNS()
	defer s.Close()
	q := dnsPacket(now, false)
	q.DNS.Type = 65000
	s.analyzeNames(q)
	q.SrcIP = "192.0.2.3"
	s.analyzeNames(q)
	r := dnsPacket(now.Add(time.Millisecond), true)
	r.DNS.Type = 65000
	s.analyzeNames(r)
	r.DstIP = q.SrcIP
	r.Timestamp = now.Add(4 * time.Millisecond)
	s.analyzeNames(r)
	x := s.DNSWindow(r.Timestamp, 10)
	if x.Samples != 2 || x.RTT != 5*time.Millisecond || x.Types[0] != 2 {
		t.Fatal(x)
	}
}

func TestDNSWindows(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := NewTrafficStats()
	s.EnableDNS()
	for i := range 51 {
		p := dnsPacket(now, false)
		p.DNS.Name = fmt.Sprintf("%d.example", i)
		s.ProcessPacket(p)
	}
	s.Close()
	if len(s.GetDomainLog()) != 50 || len(s.DNSWindow(now, 10).Rows) != 51 {
		t.Fatal("raw log affected window")
	}
	later := now.Add(10 * time.Second)
	if len(s.DNSWindow(later, 10).Rows) != 0 || s.DNSWindow(later, 60).Queries != 51 || s.DNSWindow(later, 60).Unanswered != 0 {
		t.Fatal("window expiry or shutdown")
	}
	s.DNSWindow(now.Add(300*time.Second), 300)
	if s.dns.records != 0 || len(s.dns.refs) != 0 {
		t.Fatal("stale records")
	}
}

func TestDNSBoundsAndIdle(t *testing.T) {
	s := NewTrafficStats()
	s.EnableDNS()
	defer s.Close()
	now := time.Unix(1000, 0)
	for i := range maxKeys + 1 {
		p := dnsPacket(now, false)
		p.DNS.Name = fmt.Sprintf("%d.example", i)
		s.analyzeNames(p)
	}
	x := s.DNSWindow(now, 10)
	if !x.Partial || len(x.Rows) != maxKeys || x.Queries != maxKeys+1 || len(s.dns.pending) != maxKeys {
		t.Fatal("limit")
	}
	if s.DNSWindow(now.Add(6*time.Second), 10).Unanswered != maxKeys {
		t.Fatal("expiry")
	}
}

func TestDNSConcurrentRefresh(t *testing.T) {
	s := NewTrafficStats()
	s.EnableDNS()
	now := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 5000 {
			s.ProcessPacket(dnsPacket(now, false))
		}
		s.Close()
	}()
	for {
		select {
		case <-done:
			x := s.DNSWindow(now, 60)
			_, drops := s.LossCounts()
			if x.Queries+int64(drops) != 5000 || drops > 0 && !x.Partial {
				t.Fatal(x, drops)
			}
			return
		default:
			s.DNSWindow(now, 10)
		}
	}
}

func BenchmarkDNSAnalysis(b *testing.B) {
	s := NewTrafficStats()
	s.EnableDNS()
	defer s.Close()
	now := time.Now()
	q, r := dnsPacket(now, false), dnsPacket(now.Add(time.Millisecond), true)
	for b.Loop() {
		s.analyzeNames(q)
		s.analyzeNames(r)
	}
}

func TestDNSReportLatencyBins(t *testing.T) {
	start := time.Unix(123456, 0)
	h := dnsRecorder{start: start}
	for _, ms := range []time.Duration{0, 10, 11, 50, 51, 100, 101, 250, 251, 5000} {
		h.recordMessage(start, DNSCounts{Responses: 1, Samples: 1, RTT: ms * time.Millisecond}, 1, 0)
	}
	d := h.slots[0].Distribution
	if d == nil || d.Latency != [5]int64{2, 2, 2, 2, 2} || d.Codes[0] != 10 {
		t.Fatal(d)
	}
	var sum DNSHistory
	sum.Add(h.slots[0])
	sum.Add(h.slots[0])
	if sum.Distribution.Codes[0] != 20 || d.Codes[0] != 10 {
		t.Fatal("aggregate aliases source")
	}
}

func TestScopeDNSToLocalIPs(t *testing.T) {
	s := NewTrafficStats()
	s.EnableDNS()
	s.SetLocalIPs([]string{"192.168.100.241"})
	s.ScopeDNSToLocalIPs()
	now := time.Unix(1700000100, 0)

	// Host-owned one-sided DNS reply (query was filtered by "not ether src HostMAC"),
	// host-owned SNI, and invalid DNS packet must not enter target DNS analytics.
	s.ProcessPacket(models.PacketData{
		Timestamp: now, Protocol: "UDP", SrcIP: "192.168.100.1", DstIP: "192.168.100.209",
		SrcPort: 53, DstPort: 50000, Length: 96, Hostname: "host-only.example",
		DNS: &models.DNSMessage{Name: "host-only.example", ID: 9, Type: 1, Class: 1, Response: true, Code: 3},
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: now, Protocol: "TCP", SrcIP: "192.168.100.209", DstIP: "93.184.216.34",
		SrcPort: 50001, DstPort: 443, Length: 120, SNI: "host-sni.example", Hostname: "host-sni.example",
	})
	s.ProcessPacket(models.PacketData{
		Timestamp: now, Protocol: "UDP", SrcIP: "192.168.100.1", DstIP: "192.168.100.209",
		SrcPort: 53, DstPort: 50002, Length: 40, DNSInvalid: true,
	})

	// Target IPv4 query + reply.
	q4 := models.PacketData{
		Timestamp: now, Protocol: "UDP", SrcIP: "192.168.100.241", DstIP: "1.1.1.1",
		SrcPort: 40000, DstPort: 53, Length: 80, Hostname: "target4.example",
		DNS: &models.DNSMessage{Name: "target4.example", ID: 1, Type: 1, Class: 1},
	}
	r4 := q4
	r4.Timestamp = now.Add(10 * time.Millisecond)
	r4.SrcIP, r4.DstIP = r4.DstIP, r4.SrcIP
	r4.SrcPort, r4.DstPort = r4.DstPort, r4.SrcPort
	r4.DNS = &models.DNSMessage{Name: "target4.example", ID: 1, Type: 1, Class: 1, Response: true}
	s.ProcessPacket(q4)
	s.ProcessPacket(r4)

	// Dynamically learned target IPv6 query + reply.
	s.AddLocalIP("2001:db8::241")
	q6 := models.PacketData{
		Timestamp: now.Add(20 * time.Millisecond), Protocol: "UDP", SrcIP: "2001:db8::241", DstIP: "2606:4700::1",
		SrcPort: 40001, DstPort: 53, Length: 88, Hostname: "target6.example",
		DNS: &models.DNSMessage{Name: "target6.example", ID: 2, Type: 28, Class: 1},
	}
	r6 := q6
	r6.Timestamp = now.Add(40 * time.Millisecond)
	r6.SrcIP, r6.DstIP = r6.DstIP, r6.SrcIP
	r6.SrcPort, r6.DstPort = r6.DstPort, r6.SrcPort
	r6.DNS = &models.DNSMessage{Name: "target6.example", ID: 2, Type: 28, Class: 1, Response: true}
	s.ProcessPacket(q6)
	s.ProcessPacket(r6)

	s.Close()
	if s.GetTotalPackets() != 7 {
		t.Fatalf("expected all 7 packets counted in traffic totals, got %d", s.GetTotalPackets())
	}
	x := s.DNSWindow(now, 60)
	if x.Queries != 2 || x.Responses != 2 || x.Errors != 0 || x.Samples != 2 || x.RTT != 30*time.Millisecond || x.Skipped != 0 || x.Partial {
		t.Fatalf("host DNS leaked into target-scoped snapshot: %+v", x)
	}
	if len(x.Rows) != 2 || x.Rows["target4.example"].Queries != 1 || x.Rows["target6.example"].Queries != 1 {
		t.Fatalf("unexpected target-scoped rows: %+v", x.Rows)
	}
}
