package analysis

import "time"

// DNSHistory contains only additive measurements. It deliberately has no
// names, addresses, or transaction identifiers.
type DNSHistory struct {
	Queries, Responses, Errors, Unanswered, Samples, Skipped int64
	RTT                                                      time.Duration
	Partial                                                  bool
}

func (h *DNSHistory) Add(v DNSHistory) {
	h.Queries += v.Queries
	h.Responses += v.Responses
	h.Errors += v.Errors
	h.Unanswered += v.Unanswered
	h.Samples += v.Samples
	h.Skipped += v.Skipped
	h.RTT += v.RTT
	h.Partial = h.Partial || v.Partial
}

// The live ring uses wall-clock seconds. History uses seconds relative to
// session start and must preserve the final fractional interval.
type dnsRecorder struct {
	start      time.Time
	next       int64
	slots      [bufferSeconds]DNSHistory
	incomplete bool
}

// EnableDNSHistory is called before capture when SQLite recording is enabled.
func (s *TrafficStats) EnableDNSHistory() {
	if s.dns != nil {
		s.dns.history = &dnsRecorder{start: s.startTime}
	}
}

// The analysis worker and checkpoint reader serialize through dnsAnalyzer.mu.
func (h *dnsRecorder) record(t time.Time, v DNSHistory) {
	if h == nil {
		return
	}
	i := int64(t.Sub(h.start) / time.Second)
	if t.Before(h.start) || i < h.next || i >= h.next+bufferSeconds {
		h.incomplete = true
		return
	}
	h.slots[i%bufferSeconds].Add(v)
}

func (d *dnsAnalyzer) drainHistory(rows []Interval, next int64, end time.Time, final bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.history
	if !final {
		end = h.start.Add(time.Duration(next) * time.Second)
	}
	// Expire idle requests at the checkpoint, even without a dashboard.
	if end.After(h.start) {
		d.advance(end)
	}
	if final {
		clear(d.pending)
		d.deadlines = nil
	}
	for i := range rows {
		v := &rows[i]
		slot := &h.slots[(h.next+int64(i))%bufferSeconds]
		sample := *slot
		*slot = DNSHistory{}
		sample.Partial = sample.Partial || v.AnalysisDrops > 0 || v.ParseErrors > 0
		v.DNS = &sample
	}
	h.next = next
	return h.incomplete
}
