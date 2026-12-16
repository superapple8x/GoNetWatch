package analysis

import "time"

// DNSHistory contains only additive measurements. It deliberately has no
// names, addresses, or transaction identifiers.
type DNSHistory struct {
	Distribution                                             *DNSDistribution `json:",omitempty"`
	Queries, Responses, Errors, Unanswered, Samples, Skipped int64
	RTT                                                      time.Duration
	Partial                                                  bool
}

// DNSDistribution is allocated only for seconds with standard DNS messages.
// The question type indexes match typeBin. Codes use the four-bit DNS RCODE.
type DNSDistribution struct {
	Types   [6]int64
	Codes   [16]int64
	Latency [5]int64 // <=10ms, <=50ms, <=100ms, <=250ms, >250ms
}

func (h *DNSHistory) Add(v DNSHistory) {
	if v.Distribution != nil {
		if h.Distribution == nil {
			h.Distribution = new(DNSDistribution)
		}
		for i, n := range v.Distribution.Types {
			h.Distribution.Types[i] += n
		}
		for i, n := range v.Distribution.Codes {
			h.Distribution.Codes[i] += n
		}
		for i, n := range v.Distribution.Latency {
			h.Distribution.Latency[i] += n
		}
	}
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

// EnableDNSHistory collects aggregate intervals for SQLite or in-memory export.
func (s *TrafficStats) EnableDNSHistory() {
	if s.dns != nil {
		s.dns.history = &dnsRecorder{start: s.startTime}
	}
}

// The analysis worker and checkpoint reader serialize through dnsAnalyzer.mu.
func (h *dnsRecorder) record(t time.Time, v DNSHistory) *DNSHistory {
	if h == nil {
		return nil
	}
	i := int64(t.Sub(h.start) / time.Second)
	if t.Before(h.start) || i < h.next || i >= h.next+bufferSeconds {
		h.incomplete = true
		return nil
	}
	slot := &h.slots[i%bufferSeconds]
	slot.Add(v)
	return slot
}

func (h *dnsRecorder) recordMessage(t time.Time, c DNSCounts, typ uint16, code uint8) {
	if h == nil {
		return
	}
	slot := h.record(t, DNSHistory{Queries: c.Queries, Responses: c.Responses, Errors: c.Errors, Samples: c.Samples, RTT: c.RTT})
	if slot == nil {
		return
	}
	if slot.Distribution == nil {
		slot.Distribution = new(DNSDistribution)
	}
	d := slot.Distribution
	if c.Queries > 0 {
		d.Types[typeBin(typ)]++
	} else {
		d.Codes[code&15]++
	}
	if c.Samples > 0 {
		i := 0
		for _, ms := range [...]time.Duration{10, 50, 100, 250} {
			if c.RTT <= ms*time.Millisecond {
				break
			}
			i++
		}
		d.Latency[i]++
	}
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
