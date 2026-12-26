package analysis

import (
	"testing"
	"time"
)

// TestDNSOrphanReplyRecorded verifies that a DNS reply whose matching query
// was never captured (asymmetric MITM capture) still records the domain:
// it appears in GetAllDomains and keeps a DNSWindow row with Queries==0.
func TestDNSOrphanReplyRecorded(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := NewTrafficStats()
	s.EnableDNS()
	s.ProcessPacket(dnsPacket(now, true)) // reply only, no prior query
	s.Close()

	found := false
	for _, e := range s.GetAllDomains() {
		if e.Hostname == "app.example" {
			found = true
			if e.Source != "DNS" {
				t.Fatalf("orphan domain source = %q, want DNS", e.Source)
			}
		}
	}
	if !found {
		t.Fatal("orphan reply hostname missing from GetAllDomains")
	}

	x := s.DNSWindow(now.Add(time.Second), 60)
	r, ok := x.Rows["app.example"]
	if !ok {
		t.Fatalf("orphan reply row missing from DNSWindow: %+v", x.Rows)
	}
	if r.Seen() == 0 || r.OrphanReplies != 1 || r.Queries != 0 || r.Responses != 1 {
		t.Fatalf("unexpected orphan row: %+v", r)
	}
	if r.Samples != 0 || r.RTT != 0 || r.Errors != 0 {
		t.Fatalf("orphan reply must not record RTT samples or errors: %+v", r)
	}
	// The row must also count in the per-second trend Names.
	idx := int(now.Unix() - x.Start.Unix())
	if idx < 0 || idx >= len(x.Trend) || x.Trend[idx].Names != 1 || x.Trend[idx].Responses != 1 || x.Trend[idx].Queries != 0 {
		t.Fatalf("orphan reply missing from trend: idx=%d trend=%+v", idx, x.Trend)
	}
}

// TestDNSMatchedReplyNoDuplicate verifies that a query followed by its
// matching reply produces exactly one DomainEntry, no OrphanReplies, and
// preserves the existing RTT-sample behavior.
func TestDNSMatchedReplyNoDuplicate(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := NewTrafficStats()
	s.EnableDNS()
	s.ProcessPacket(dnsPacket(now, false))
	s.ProcessPacket(dnsPacket(now.Add(12*time.Millisecond), true))
	s.Close()

	logCount := 0
	for _, e := range s.GetDomainLog() {
		if e.Hostname == "app.example" && e.Source == "DNS" {
			logCount++
		}
	}
	if logCount != 1 {
		t.Fatalf("domain log DNS entries for app.example = %d, want exactly 1 (no double-log)", logCount)
	}
	allCount := 0
	for _, e := range s.GetAllDomains() {
		if e.Hostname == "app.example" {
			allCount++
		}
	}
	if allCount != 1 {
		t.Fatalf("GetAllDomains entries for app.example = %d, want exactly 1", allCount)
	}

	x := s.DNSWindow(now.Add(time.Second), 60)
	r := x.Rows["app.example"]
	if r.OrphanReplies != 0 || r.Queries != 1 || r.Responses != 1 || r.Samples != 1 || r.RTT != 12*time.Millisecond {
		t.Fatalf("matched reply behavior changed: %+v", r)
	}
}

// TestDNSOrphanVsMatched replies for a question with no matching pending
// query logs the domain as an orphan, while a matched reply does not
// double-log, within the same session.
func TestDNSOrphanVsMatched(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	s := NewTrafficStats()
	s.EnableDNS()

	// Symmetric pair: query + matching reply for matched.example.
	q := dnsPacket(now, false)
	q.DNS.Name = "Matched.Example."
	q.DNS.ID = 1
	s.ProcessPacket(q)
	r := dnsPacket(now.Add(5*time.Millisecond), true)
	r.DNS.Name = "Matched.Example."
	r.DNS.ID = 1
	s.ProcessPacket(r)

	// Orphan: reply for orphan.example with no prior query at all.
	o := dnsPacket(now.Add(10*time.Millisecond), true)
	o.DNS.Name = "Orphan.Example."
	o.DNS.ID = 2
	s.ProcessPacket(o)

	// Orphan with same hostname as a captured query but a non-matching
	// question (different ID): still no pending request for this key.
	u := dnsPacket(now.Add(15*time.Millisecond), true)
	u.DNS.Name = "Matched.Example."
	u.DNS.ID = 99
	s.ProcessPacket(u)

	s.Close()

	x := s.DNSWindow(now.Add(time.Second), 60)
	m := x.Rows["matched.example"]
	if m.Queries != 1 || m.Responses != 2 || m.OrphanReplies != 1 || m.Samples != 1 || m.RTT != 5*time.Millisecond {
		t.Fatalf("matched row: %+v", m)
	}
	or := x.Rows["orphan.example"]
	if or.Queries != 0 || or.Responses != 1 || or.OrphanReplies != 1 || or.Seen() == 0 {
		t.Fatalf("orphan row: %+v", or)
	}

	// matched.example: logged once by the query; the matched reply must not
	// double-log, but the non-matching (ID 99) reply is an orphan and logs once.
	// orphan.example: logged once by its orphan reply.
	counts := map[string]int{}
	for _, e := range s.GetDomainLog() {
		if e.Source == "DNS" {
			counts[e.Hostname]++
		}
	}
	if counts["matched.example"] != 2 || counts["orphan.example"] != 1 {
		t.Fatalf("domain log DNS counts: %v", counts)
	}

	all := map[string]int{}
	for _, e := range s.GetAllDomains() {
		all[e.Hostname]++
	}
	if all["matched.example"] != 1 || all["orphan.example"] != 1 {
		t.Fatalf("GetAllDomains: %v", all)
	}
}
