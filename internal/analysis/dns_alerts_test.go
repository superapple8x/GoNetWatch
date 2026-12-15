package analysis

import (
	"testing"
	"time"
)

func TestDNSAlertThresholdsAndCooldown(t *testing.T) {
	cfg := DefaultConfig()
	ad := NewAnomalyDetector(cfg)
	at := time.Unix(10000, 0)
	c := DNSCounts{Queries: 999, Responses: 20, Errors: 3, Unanswered: 4, Samples: 10, RTT: 2499 * time.Millisecond}
	c.Codes[2] = 2
	ad.evaluateDNS(at, c)
	if len(ad.GetAllAlerts()) != 0 {
		t.Fatal("warning below threshold")
	}
	c.Queries++
	c.Errors++
	c.Unanswered++
	c.Codes[2]++
	c.RTT += time.Millisecond
	at = at.Add(time.Second)
	ad.evaluateDNS(at, c)
	ad.evaluateDNS(at.Add(time.Second), c)
	want := map[AnomalyType]int{AnomalyDNSLatency: 250, AnomalyDNSFailure: 20, AnomalyDNSTimeout: 5, AnomalyDNSServfail: 3, AnomalyDNSVolume: 1000}
	for _, a := range ad.GetAllAlerts() {
		if want[a.Type] != a.Observed || a.Threshold != a.Observed || a.Severity != "Warning" || a.Source != "DNS" || !a.Timestamp.Equal(at) {
			t.Fatal(a)
		}
		delete(want, a.Type)
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
	healthy := DNSCounts{Responses: 10, Samples: 10, RTT: 10 * time.Millisecond}
	recovered := at.Add(2 * time.Second)
	ad.evaluateDNS(recovered, healthy)
	ad.evaluateDNS(at.Add(59*time.Second), c)
	if len(ad.GetAllAlerts()) != 5 {
		t.Fatal("cooldown ignored")
	}
	for _, a := range ad.GetRecentAlerts(20) {
		if a.Recovered == nil || !a.Recovered.Equal(recovered) {
			t.Fatal(a)
		}
	}
	ad.evaluateDNS(at.Add(time.Minute), c)
	ad.evaluateDNS(at.Add(5*time.Minute), c)
	if len(ad.GetAllAlerts()) != 10 {
		t.Fatal("sustained episode or cooldown boundary")
	}
}

func TestDNSSampleFloorAndSilence(t *testing.T) {
	ad := NewAnomalyDetector(DefaultConfig())
	at := time.Unix(10000, 0)
	c := DNSCounts{Samples: 9, Responses: 9, Errors: 9, RTT: 9 * time.Second}
	ad.evaluateDNS(at, c)
	if len(ad.GetAllAlerts()) != 0 {
		t.Fatal("small sample")
	}
	c.Samples++
	c.Responses++
	c.Unanswered = 5
	c.Codes[2] = 3
	ad.evaluateDNS(at.Add(time.Second), c)
	ad.evaluateDNS(at.Add(time.Minute), DNSCounts{})
	alerts := ad.GetAllAlerts()
	if len(alerts) != 4 {
		t.Fatal(alerts)
	}
	for _, a := range alerts {
		if a.Recovered != nil {
			t.Fatal("missing data treated as recovery", a)
		}
	}
}

func TestDNSAlertWindows(t *testing.T) {
	for _, mode := range []string{"passive", "disabled", "legacy", "partial", "loss"} {
		t.Run(mode, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DNS.Queries = 1
			cfg.DNS.Timeouts = 1
			cfg.DNS.Enabled = mode != "disabled"
			s := NewWithConfig(cfg)
			if mode != "legacy" {
				s.EnableDNS()
			}
			begin := s.GetStartTime().Truncate(time.Second).Add(time.Second)
			q := dnsPacket(begin, false)
			s.analyzeNames(q)
			if mode == "partial" {
				q.DNS = nil
				q.DNSInvalid = true
				s.analyzeNames(q)
			}
			if mode == "loss" {
				s.dns.loss.Store(begin.Unix())
			}
			s.CheckDNSAlerts(begin.Add(time.Second))
			if len(s.GetAlerts()) != 0 {
				t.Fatal("late packet grace skipped")
			}
			s.CheckDNSAlerts(begin.Add(2 * time.Second))
			s.CheckDNSAlerts(begin.Add(7 * time.Second))
			s.CloseAt(begin.Add(8 * time.Second))
			alerts := s.GetAllAlerts()
			if mode != "passive" {
				if len(alerts) > 0 {
					t.Fatal(alerts)
				}
				return
			}
			if len(alerts) != 2 || alerts[0].Type != AnomalyDNSVolume || alerts[1].Type != AnomalyDNSTimeout || alerts[0].Recovered != nil || alerts[1].Recovered != nil {
				t.Fatal(alerts)
			}
		})
	}
}

func TestDNSAlertFinalDrain(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNS.Queries = 1
	s := NewWithConfig(cfg)
	s.EnableDNS()
	now := s.GetStartTime()
	s.ProcessPacket(dnsPacket(now, false))
	s.CloseAt(now.Add(2 * time.Second))
	if a := s.GetAlerts(); len(a) != 1 || a[0].Type != AnomalyDNSVolume {
		t.Fatal(a)
	}
}
