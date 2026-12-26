package analysis

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gonetwatch/internal/models"
)

const (
	dnsRetention  = 300
	dnsTimeout    = 5 * time.Second
	maxDNSRecords = 65536
)

// DNSCounts holds additive counters. Type bin zero includes uncommon types.
// Use Responses and Samples as denominators for error rate and mean RTT.
type DNSCounts struct {
	Queries, Responses, Errors, Truncated, Unanswered, Samples int64
	RTT                                                        time.Duration
	Types                                                      [6]int64 // Other, A, AAAA, HTTPS, MX, TXT
	Codes                                                      [16]int64
}

type DomainStats struct {
	DNSCounts
	SNI, HTTP, Discovery int64
	// OrphanReplies counts DNS replies whose matching query was never captured
	// (asymmetric MITM capture). It keeps reply-only domains visible without
	// inflating Queries, so the 0-queries/N-replies split stays diagnostic.
	OrphanReplies int64
	LastSeen      time.Time
}

func (r DomainStats) Seen() int64 {
	return r.Queries + r.SNI + r.HTTP + r.Discovery + r.OrphanReplies
}

// DNSSecond is one point in a window's chronological activity trend.
type DNSSecond struct {
	Queries, Responses, Errors, Samples int64
	RTT                                 time.Duration
	Names                               int
}

type DNSSnapshot struct {
	Trend []DNSSecond
	DNSCounts
	Rows       map[string]DomainStats
	Start, End time.Time // half-open window
	Partial    bool
	Skipped    int64
}

type dnsBucket struct {
	sec int64
	DNSCounts
	rows    map[string]*DomainStats
	partial bool
	skipped int64
}

type dnsAnalyzer struct {
	checked   time.Time
	closed    bool
	history   *dnsRecorder
	mu        sync.Mutex
	loss      atomic.Int64
	seq       atomic.Uint64
	latest    int64
	slots     [dnsRetention]dnsBucket
	refs      map[string]int
	records   int
	pending   map[question]*request
	deadlines requestHeap
}

// EnableDNS must be called before the first packet of a capture session.
func (s *TrafficStats) EnableDNS() {
	s.dns = &dnsAnalyzer{refs: make(map[string]int), pending: make(map[question]*request)}
}

func (d *dnsAnalyzer) recordLoss(sec int64) {
	d.loss.Store(sec)
	d.seq.Add(1)
}

// DNSVersion returns a monotonically increasing revision counter that changes
// whenever DNS/domain observations, losses, or timeout expirations mutate the window.
func (s *TrafficStats) DNSVersion() uint64 {
	if s.dns == nil {
		return 0
	}
	return s.dns.seq.Load()
}

// ScopeDNSToLocalIPs restricts DNS and domain observation to packets whose
// source or destination belongs to localIPs. MITM sessions use this so
// one-sided inbound replies addressed to the MITM host (whose outbound queries
// are excluded by "not ether src <HostMAC>") do not skew target DNS metrics.
func (s *TrafficStats) ScopeDNSToLocalIPs() {
	s.mu.Lock()
	s.dnsTargetOnly = true
	s.mu.Unlock()
}

func hasNameMetadata(p models.PacketData) bool {
	return p.DNS != nil || p.DNSInvalid || p.Hostname != "" || p.SNI != "" || p.HTTPHost != ""
}

func (s *TrafficStats) analyzeNames(p models.PacketData) {
	if s.dns == nil {
		if p.Hostname != "" {
			s.recordDomain(p)
		}
		return
	}
	if !hasNameMetadata(p) {
		return
	}
	s.dns.observe(p, s)
}

func (s *TrafficStats) analyzeNamesBatch(pkts []models.PacketData) {
	if s.dns == nil {
		for _, p := range pkts {
			if p.Hostname != "" {
				s.recordDomain(p)
			}
		}
		return
	}
	anyNames := false
	for i := range pkts {
		if hasNameMetadata(pkts[i]) {
			anyNames = true
			break
		}
	}
	if !anyNames {
		return
	}
	var domainsBuf [64]DomainEntry
	domains := domainsBuf[:0]
	s.dns.mu.Lock()
	for i := range pkts {
		if hasNameMetadata(pkts[i]) {
			domains = s.dns.observeLocked(pkts[i], domains)
		}
	}
	s.dns.mu.Unlock()
	s.appendDomains(domains)
}

func (d *dnsAnalyzer) bucket(sec int64) *dnsBucket {
	b := &d.slots[sec%dnsRetention]
	if b.sec != sec {
		for name := range b.rows {
			d.refs[name]--
			if d.refs[name] == 0 {
				delete(d.refs, name)
			}
		}
		d.records -= len(b.rows)
		*b = dnsBucket{sec: sec}
	}
	return b
}

func (d *dnsAnalyzer) row(b *dnsBucket, name string) *DomainStats {
	if r := b.rows[name]; r != nil {
		return r
	}
	if d.records >= maxDNSRecords || (len(d.refs) >= maxKeys && d.refs[name] == 0) {
		b.partial = true
		return nil
	}
	if b.rows == nil {
		b.rows = make(map[string]*DomainStats)
	}
	r := new(DomainStats)
	b.rows[name] = r
	d.refs[name]++
	d.records++
	return r
}

// Advance bounded storage even when no new requests arrive.
func (d *dnsAnalyzer) advance(now time.Time) {
	sec := now.Unix()
	if sec > d.latest {
		for i := max(d.latest+1, sec-dnsRetention+1); i <= sec; i++ {
			d.bucket(i)
		}
		d.latest = sec
	}
	for len(d.deadlines) > 0 && now.After(d.deadlines[0].deadline) {
		req := d.remove(d.deadlines[0])
		t := req.deadline.Unix()
		if t <= d.latest-dnsRetention {
			continue
		}
		b := d.bucket(t)
		b.Unanswered++
		d.seq.Add(1)
		d.history.record(req.deadline, DNSHistory{Unanswered: 1})
		if r := d.row(b, req.key.name); r != nil {
			r.Unanswered++
		}
	}
}

func normalizeDomainName(name string) string {
	if len(name) == 0 {
		return ""
	}
	if name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	for i := 0; i < len(name); i++ {
		if (name[i] >= 'A' && name[i] <= 'Z') || name[i] >= 0x80 {
			return strings.ToLower(name)
		}
	}
	return name
}

func (d *dnsAnalyzer) observe(p models.PacketData, s *TrafficStats) {
	var domainsBuf [4]DomainEntry
	d.mu.Lock()
	domains := d.observeLocked(p, domainsBuf[:0])
	d.mu.Unlock()
	s.appendDomains(domains)
}

func (d *dnsAnalyzer) observeLocked(p models.PacketData, domains []DomainEntry) []DomainEntry {
	d.advance(p.Timestamp)
	sec := p.Timestamp.Unix()
	if sec <= d.latest-dnsRetention || sec < 0 {
		return domains
	}
	b := d.bucket(sec)
	d.seq.Add(1)
	if p.DNSInvalid {
		b.skipped++
		d.history.record(p.Timestamp, DNSHistory{Skipped: 1, Partial: true})
		b.partial = true
	}
	log := func(name, source string) *DomainStats {
		if name == "" {
			return nil
		}
		domains = append(domains, DomainEntry{Hostname: name, Timestamp: p.Timestamp, Source: source})
		r := d.row(b, name)
		if r != nil && r.LastSeen.Before(p.Timestamp) {
			r.LastSeen = p.Timestamp
		}
		return r
	}
	if p.SNI != "" {
		if r := log(normalizeDomainName(p.SNI), "SNI"); r != nil {
			r.SNI++
		}
	}
	if p.HTTPHost != "" {
		if r := log(normalizeDomainName(p.HTTPHost), "HTTP"); r != nil {
			r.HTTP++
		}
	}
	m := p.DNS
	if m == nil {
		if !p.DNSInvalid && p.SNI == "" && p.HTTPHost == "" && p.Hostname != "" {
			if r := log(normalizeDomainName(p.Hostname), "DNS"); r != nil {
				r.Discovery++
			}
		}
		return domains
	}
	name := normalizeDomainName(m.Name)
	key := question{name, p.Protocol, p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, m.ID, m.Type, m.Class}
	var r *DomainStats
	var delta DNSCounts
	if !m.Response {
		r = log(name, "DNS")
		delta.Queries = 1
		delta.Types[typeBin(m.Type)] = 1
		d.start(key, p.Timestamp, b)
	} else {
		r = d.row(b, name)
		delta.Responses = 1
		delta.Codes[m.Code&15] = 1
		if m.Code != 0 {
			delta.Errors = 1
		}
		if m.Truncated {
			delta.Truncated = 1
		}
		key.client, key.server = key.server, key.client
		key.clientPort, key.serverPort = key.serverPort, key.clientPort
		req := d.pending[key]
		if req == nil {
			// Orphan reply: no matching query was captured (asymmetric capture,
			// e.g. one-way ARP poison where the target's upload bypasses the
			// MITM host). Record the domain so reply-only hostnames reach the
			// report; Queries is deliberately not incremented. Matched replies
			// never log again — the query already recorded the domain.
			if or := log(name, "DNS"); or != nil {
				or.OrphanReplies++
			}
		} else if !p.Timestamp.Before(req.sent) {
			d.remove(req)
			if !req.retry {
				delta.RTT = p.Timestamp.Sub(req.sent)
				delta.Samples = 1
			}
		}
	}
	d.history.recordMessage(p.Timestamp, delta, m.Type, m.Code)
	b.add(delta)
	if r != nil {
		r.add(delta)
	}
	return domains
}

func typeBin(t uint16) int {
	switch t {
	case 1:
		return 1
	case 28:
		return 2
	case 65:
		return 3
	case 15:
		return 4
	case 16:
		return 5
	}
	return 0
}

func (c *DNSCounts) add(x DNSCounts) {
	c.Queries += x.Queries
	c.Responses += x.Responses
	c.Errors += x.Errors
	c.Truncated += x.Truncated
	c.Unanswered += x.Unanswered
	c.Samples += x.Samples
	c.RTT += x.RTT
	for i, v := range x.Types {
		c.Types[i] += v
	}
	for i, v := range x.Codes {
		c.Codes[i] += v
	}
}

// DNSWindow returns an independent copy. Callers sort and filter after unlock.
func (s *TrafficStats) DNSWindow(now time.Time, seconds int) DNSSnapshot {
	d := s.dns
	if d == nil || seconds < 1 || seconds > dnsRetention {
		return DNSSnapshot{}
	}
	end := now.Truncate(time.Second).Add(time.Second)
	out := DNSSnapshot{Trend: make([]DNSSecond, seconds), Start: end.Add(-time.Duration(seconds) * time.Second), End: end}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.advance(now)
	out.Rows = make(map[string]DomainStats, len(d.refs))
	loss := d.loss.Load()
	out.Partial = loss != 0 && loss >= out.Start.Unix() && loss < end.Unix()
	for i := range d.slots {
		b := &d.slots[i]
		if b.sec < out.Start.Unix() || b.sec >= end.Unix() {
			continue
		}
		point := &out.Trend[b.sec-out.Start.Unix()]
		*point = DNSSecond{Queries: b.Queries, Responses: b.Responses, Errors: b.Errors, Samples: b.Samples, RTT: b.RTT}
		out.add(b.DNSCounts)
		out.Partial = out.Partial || b.partial
		out.Skipped += b.skipped
		for name, r := range b.rows {
			if r.Seen() > 0 {
				point.Names++
			}
			v := out.Rows[name]
			v.add(r.DNSCounts)
			v.HTTP += r.HTTP
			v.SNI += r.SNI
			v.Discovery += r.Discovery
			v.OrphanReplies += r.OrphanReplies
			if r.LastSeen.After(v.LastSeen) {
				v.LastSeen = r.LastSeen
			}
			out.Rows[name] = v
		}
	}
	for name, r := range out.Rows {
		if r.Seen() == 0 {
			delete(out.Rows, name)
		}
	}
	return out
}
