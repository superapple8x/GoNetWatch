package reporting

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/storage"
)

func dnsFixture() storage.Snapshot {
	start := time.Unix(1700000000, 0).UTC()
	next := start.Add(time.Second)
	a := &analysis.DNSHistory{Queries: 1, Responses: 1, Errors: 1, Samples: 1, RTT: 100 * time.Millisecond, Distribution: &analysis.DNSDistribution{}}
	a.Distribution.Types[1] = 1
	a.Distribution.Codes[3] = 1
	a.Distribution.Latency[2] = 1
	b := &analysis.DNSHistory{Queries: 2, Responses: 3, Samples: 3, RTT: 30 * time.Millisecond, Distribution: &analysis.DNSDistribution{}}
	b.Distribution.Types[2] = 2
	b.Distribution.Codes[0] = 3
	b.Distribution.Latency[0] = 3
	return storage.Snapshot{Summary: storage.Summary{ID: 2, Start: start, End: next.Add(500 * time.Millisecond), Status: "complete"},
		Intervals: []analysis.Interval{{Start: start, DurationNS: 1e9, DNS: a}, {Start: next, DurationNS: 5e8, DNS: b}},
		Alerts:    []analysis.Alert{{Type: analysis.AnomalyDNSFailure, Timestamp: start, Recovered: &next, Message: "DNS error rate"}}}
}

func exportDNS(t *testing.T, s storage.Snapshot, format string) string {
	t.Helper()
	path, err := Save(s, format, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDNSReports(t *testing.T) {
	s := dnsFixture()
	html := exportDNS(t, s, "html")
	for _, want := range []string{"DNS health", "Passive · 2 intervals", "32.50 ms", "25.00%", "2.00/s", "Peak 4.00/s", "Query types", "AAAA", "NXDOMAIN", "Matched RTT", "DNS_FAILURE_SPIKE", "Recovered", "aria-label=\"Mean RTT\""} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	mitm := s
	mitm.Target = "192.168.1.50"
	mitmHTML := exportDNS(t, mitm, "html")
	if !strings.Contains(mitmHTML, "MITM · 2 intervals") {
		t.Errorf("expected MITM badge in DNS health section")
	}
	if strings.Contains(html, "ZgotmplZ") || strings.Contains(html, "Partial DNS data") {
		t.Fatal("invalid HTML template or coverage")
	}
	var result struct {
		DNS       *dnsSummary
		Intervals []analysis.Interval
	}
	if err := json.Unmarshal([]byte(exportDNS(t, s, "json")), &result); err != nil {
		t.Fatal(err)
	}
	d := result.DNS
	if d == nil || d.Incidents != 1 || d.Intervals != 2 || d.DurationNS != 15e8 || *d.MeanRTTMS != 32.5 || *d.ErrorPercent != 25 || *d.QueriesPerSecond != 2 || d.Distribution.Types[2] != 2 || d.Distribution.Codes[3] != 1 || d.Distribution.Latency[0] != 3 || result.Intervals[1].DNS.Samples != 3 {
		t.Fatal(d)
	}
	rows, err := csv.NewReader(strings.NewReader(exportDNS(t, s, "csv"))).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatal(err, rows)
	}
	fields := map[string]int{}
	for i, label := range rows[0] {
		fields[label] = i
	}
	for key, want := range map[string]string{"dns_queries_per_second": "4.000000", "dns_rtt_sum_ns": "30000000", "dns_type_aaaa": "2", "dns_rcode_noerror": "3", "dns_rtt_le10ms": "3", "dns_alerts_recovered": "DNS_FAILURE_SPIKE"} {
		if i, ok := fields[key]; !ok || rows[2][i] != want {
			t.Errorf("%s: got %s", key, rows[2][i])
		}
	}
	if rows[1][fields["dns_alerts_opened"]] != "DNS_FAILURE_SPIKE" || s.Intervals[0].DNS.Distribution.Types[2] != 0 {
		t.Fatal("missing incident or mutated input")
	}
}

func TestDNSReportCoverage(t *testing.T) {
	s := dnsFixture()
	s.Intervals[0].DNS = nil
	s.Intervals[1].DNS = &analysis.DNSHistory{}
	d := summarizeDNS(s)
	if !d.Partial || d.ErrorPercent != nil || d.MeanRTTMS != nil || *d.QueriesPerSecond != 0 {
		t.Fatal(d)
	}
	html := exportDNS(t, s, "html")
	if !strings.Contains(html, "Partial DNS data") || !strings.Contains(html, "No standard DNS") || strings.Contains(html, "NaN") {
		t.Fatal("idle window")
	}
	rows, err := csv.NewReader(strings.NewReader(exportDNS(t, s, "csv"))).ReadAll()
	if err != nil || rows[1][11] != "" || rows[2][11] != "0" || rows[2][20] != "" {
		t.Fatal(rows, err)
	}
	s.Intervals[1].DNS = &analysis.DNSHistory{Queries: 4}
	if !strings.Contains(exportDNS(t, s, "html"), "Distribution details unavailable") {
		t.Fatal("historical distributions invented")
	}
	s.Intervals[1].DNS = nil
	if strings.Contains(exportDNS(t, s, "html"), "<h2>DNS health") || strings.Contains(exportDNS(t, s, "json"), "\"DNS\":") || strings.Contains(exportDNS(t, s, "csv"), "dns_queries") {
		t.Fatal("legacy layout changed")
	}
}
