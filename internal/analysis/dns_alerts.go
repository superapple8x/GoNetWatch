package analysis

import (
	"fmt"
	"time"
)

const (
	AnomalyDNSLatency  AnomalyType = "DNS_HIGH_LATENCY"
	AnomalyDNSFailure  AnomalyType = "DNS_FAILURE_SPIKE"
	AnomalyDNSTimeout  AnomalyType = "DNS_TIMEOUT_SPIKE"
	AnomalyDNSServfail AnomalyType = "DNS_SERVFAIL_SPIKE"
	AnomalyDNSVolume   AnomalyType = "DNS_VOLUME_SPIKE"
	dnsAlertSeconds                = 10
)

// DNSAlertConfig applies to the captured traffic on the session interface, never individual names.
type DNSAlertConfig struct {
	Enabled        bool `json:"enabled"`
	LatencyMS      int  `json:"latency_ms"`
	FailurePercent int  `json:"failure_percent"`
	Timeouts       int  `json:"timeouts"`
	Servfail       int  `json:"servfail"`
	Queries        int  `json:"queries"`
	MinSamples     int  `json:"min_samples"`
	Cooldown       int  `json:"cooldown_seconds"`
}

func DefaultDNSAlerts() DNSAlertConfig {
	return DNSAlertConfig{Enabled: true, LatencyMS: 250, FailurePercent: 20, Timeouts: 5, Servfail: 3, Queries: 1000, MinSamples: 10, Cooldown: 60}
}

// CheckDNSAlerts reads only completed buckets, leaving a second for late
// packets. It runs without a UI or database and never copies domain rows.
func (s *TrafficStats) CheckDNSAlerts(now time.Time) {
	if len(s.analysisChan) > 0 {
		return
	}
	s.checkDNSUntil(now.Truncate(time.Second).Add(-time.Second))
}

func (s *TrafficStats) checkDNSUntil(end time.Time) {
	d, ad := s.dns, s.anomalyDetector
	if d == nil || !ad.config.DNS.Enabled {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !end.After(d.checked) || d.closed {
		return
	}
	// Catch up after short scheduling delays. Older buckets may have expired.
	first := max(s.startTime.Unix()+1, d.checked.Unix()+1, end.Unix()-dnsRetention+dnsAlertSeconds+1)
	for sec := first; sec <= end.Unix(); sec++ {
		at := time.Unix(sec, 0)
		d.advance(at)
		start := sec - dnsAlertSeconds
		if loss := d.loss.Load(); start <= d.latest-dnsRetention || (loss != 0 && loss >= start) {
			continue
		}
		var counts DNSCounts
		partial := false
		for i := max(int64(0), start); i < sec; i++ {
			b := &d.slots[i%dnsRetention]
			if b.sec == i {
				counts.add(b.DNSCounts)
				partial = partial || b.partial
			}
		}
		if !partial {
			ad.evaluateDNS(at, counts)
		}
	}
	d.checked = end
}

func (ad *AnomalyDetector) evaluateDNS(at time.Time, c DNSCounts) {
	ad.mu.Lock()
	defer ad.mu.Unlock()
	cfg := ad.config.DNS
	if !cfg.Enabled {
		return
	}
	// Low sample counts do not prove recovery. Pure volume can recover on
	// silence, while timeout recovery needs fresh matched traffic.
	check := func(kind AnomalyType, label, unit string, value, limit int, eligible bool) {
		if !eligible || limit <= 0 {
			return
		}
		key := string(kind)
		if value < limit {
			ad.recover(key, at)
			return
		}
		if _, active := ad.open[key]; active || at.Before(ad.dnsCooldown[kind]) {
			return
		}
		ad.addAlert(Alert{Type: kind, Source: "DNS", Timestamp: at, Observed: value, Threshold: limit,
			Message: fmt.Sprintf("DNS %s: %d%s (limit %d%s, %ds window)", label, value, unit, limit, unit, dnsAlertSeconds)})
		if ad.dnsCooldown == nil {
			ad.dnsCooldown = make(map[AnomalyType]time.Time)
		}
		ad.dnsCooldown[kind] = at.Add(time.Duration(cfg.Cooldown) * time.Second)
	}
	minSamples := int64(max(1, cfg.MinSamples))
	if c.Samples >= minSamples {
		check(AnomalyDNSLatency, "mean RTT", "ms", int(c.RTT.Milliseconds()/c.Samples), cfg.LatencyMS, true)
	}
	if c.Responses >= minSamples {
		check(AnomalyDNSFailure, "error rate", "%", int(c.Errors*100/c.Responses), cfg.FailurePercent, true)
	}
	check(AnomalyDNSTimeout, "unanswered", "", int(c.Unanswered), cfg.Timeouts, c.Unanswered >= int64(cfg.Timeouts) || c.Samples > 0)
	check(AnomalyDNSServfail, "SERVFAIL replies", "", int(c.Codes[2]), cfg.Servfail, c.Codes[2] >= int64(cfg.Servfail) || c.Responses > 0)
	check(AnomalyDNSVolume, "queries", "", int(c.Queries), cfg.Queries, true)
}
