package reporting

import (
	"fmt"
	"html/template"
	"strconv"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/storage"
)

type dnsSummary struct {
	analysis.DNSHistory
	Intervals, Incidents                      int
	DurationNS                                int64
	QueriesPerSecond, MeanRTTMS, ErrorPercent *float64
}

func ratio(n, d int64, scale float64) *float64 {
	if d <= 0 {
		return nil
	}
	v := float64(n) * scale / float64(d)
	return &v
}

func dnsRates(d *analysis.DNSHistory, ns int64) [3]*float64 {
	return [3]*float64{ratio(d.Queries, ns, 1e9), ratio(int64(d.RTT), d.Samples, 1e-6), ratio(d.Errors, d.Responses, 100)}
}

// Only count the interval durations represented by the export. In particular,
// no-history exports can contain just the most recent 300 intervals.
func summarizeDNS(s storage.Snapshot) *dnsSummary {
	if s.Target != "" {
		return nil
	}
	var out dnsSummary
	completeDistributions := true
	for _, r := range s.Intervals {
		d := r.DNS
		if d == nil || r.DurationNS <= 0 {
			continue
		}
		out.Add(*d)
		out.Intervals++
		out.DurationNS += r.DurationNS
		if d.Distribution == nil && (d.Queries > 0 || d.Responses > 0) {
			completeDistributions = false
		}
	}
	if out.Intervals == 0 {
		return nil
	}
	if !completeDistributions {
		out.Distribution = nil
	}
	out.Partial = out.Partial || s.Incomplete || s.MissingIntervals > 0 || out.Intervals != len(s.Intervals)
	for _, a := range s.Alerts {
		if strings.HasPrefix(string(a.Type), "DNS_") {
			out.Incidents++
		}
	}
	rates := dnsRates(&out.DNSHistory, out.DurationNS)
	out.QueriesPerSecond, out.MeanRTTMS, out.ErrorPercent = rates[0], rates[1], rates[2]
	return &out
}

var typeLabels = []string{"Other", "A", "AAAA", "HTTPS", "MX", "TXT"}
var codeLabels = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI", "12", "13", "14", "15"}
var latencyLabels = []string{"≤10 ms", ">10–50 ms", ">50–100 ms", ">100–250 ms", ">250 ms"}

type dnsGroup struct {
	Title string
	Rows  []dnsShare
}
type dnsShare struct {
	Label   string
	Count   int64
	Percent float64
}

func (d dnsSummary) Groups() []dnsGroup {
	if d.Distribution == nil {
		return nil
	}
	var groups []dnsGroup
	add := func(title string, labels []string, counts []int64, total int64) {
		if total == 0 {
			return
		}
		group := dnsGroup{Title: title}
		for i, n := range counts {
			if n > 0 {
				group.Rows = append(group.Rows, dnsShare{labels[i], n, 100 * float64(n) / float64(total)})
			}
		}
		groups = append(groups, group)
	}
	b := d.Distribution
	add("Query types", typeLabels, b.Types[:], d.Queries)
	add("Response codes", codeLabels, b.Codes[:], d.Responses)
	add("Matched RTT", latencyLabels, b.Latency[:], d.Samples)
	return groups
}

func dnsValue(n *float64, unit string) string {
	if n == nil {
		return "—"
	}
	return fmt.Sprintf("%.2f%s", *n, unit)
}
func (d dnsSummary) Mean() string      { return dnsValue(d.MeanRTTMS, " ms") }
func (d dnsSummary) ErrorRate() string { return dnsValue(d.ErrorPercent, "%") }
func (d dnsSummary) Rate() string      { return dnsValue(d.QueriesPerSecond, "/s") }

// Draw only observed values. A one-pixel mark means zero, a gap means
// the interval or denominator was unavailable. No input strings enter SVG.
func dnsTrends(s storage.Snapshot, d *dnsSummary) []trend {
	const width = 720
	duration := s.End.Sub(s.Start)
	if duration <= 0 {
		return nil
	}
	var bins [3][width]float64
	var available [3][width]bool
	var peak [3]float64
	for _, r := range s.Intervals {
		if r.DNS == nil || r.DurationNS <= 0 {
			continue
		}
		offset := r.Start.Sub(s.Start)
		first := max(0, int(offset.Seconds()/duration.Seconds()*width))
		last := min(width, max(first+1, int((offset+time.Duration(r.DurationNS)).Seconds()/duration.Seconds()*width)))
		for i, n := range dnsRates(r.DNS, r.DurationNS) {
			if n == nil {
				continue
			}
			peak[i] = max(peak[i], *n)
			for j := first; j < last; j++ {
				available[i][j] = true
				bins[i][j] = max(bins[i][j], *n)
			}
		}
	}
	var out []trend
	for i, avg := range []*float64{d.QueriesPerSecond, d.MeanRTTMS, d.ErrorPercent} {
		if avg == nil {
			continue
		}
		name := []string{"Queries per second", "Mean RTT", "Error rate"}[i]
		unit := []string{"/s", " ms", "%"}[i]
		color := []string{"#7aa2f7", "#73daca", "#ffbf69"}[i]
		var svg strings.Builder
		fmt.Fprintf(&svg, `<svg viewBox="0 0 720 48" width="100%%" role="img" aria-label="%s"><path stroke="%s" d="`, name, color)
		for j, v := range bins[i] {
			if !available[i][j] {
				continue
			}
			height := 1.0
			if peak[i] > 0 {
				height += 46 * v / peak[i]
			}
			fmt.Fprintf(&svg, "M%d 48v-%.2f", j, height)
		}
		svg.WriteString(`"/></svg>`)
		out = append(out, trend{name, dnsValue(&peak[i], unit), dnsValue(avg, unit), template.HTML(svg.String())})
	}
	return out
}

// Bucket alert transitions by session-relative second, matching traffic rows.
// Export only the known rule identifiers, never arbitrary alert text.
type dnsEvents struct{ opened, recovered []string }

func dnsTransitions(s storage.Snapshot) map[int64]dnsEvents {
	events := make(map[int64]dnsEvents)
	for _, a := range s.Alerts {
		switch a.Type {
		case analysis.AnomalyDNSLatency, analysis.AnomalyDNSVolume, analysis.AnomalyDNSTimeout, analysis.AnomalyDNSServfail, analysis.AnomalyDNSFailure:
		default:
			continue
		}
		i := int64(a.Timestamp.Sub(s.Start) / time.Second)
		e := events[i]
		e.opened = append(e.opened, string(a.Type))
		events[i] = e
		if a.Recovered != nil {
			i = int64(a.Recovered.Sub(s.Start) / time.Second)
			e = events[i]
			e.recovered = append(e.recovered, string(a.Type))
			events[i] = e
		}
	}
	return events
}

var dnsColumns = []string{"dns_queries", "dns_responses", "dns_errors", "dns_unanswered", "dns_skipped", "dns_rtt_samples", "dns_rtt_sum_ns", "dns_partial", "dns_queries_per_second", "dns_mean_rtt_ms", "dns_error_percent"}
var latencyColumns = []string{"dns_rtt_le10ms", "dns_rtt_gt10_le50ms", "dns_rtt_gt50_le100ms", "dns_rtt_gt100_le250ms", "dns_rtt_gt250ms"}

func dnsHeaders() []string {
	headers := append([]string{}, dnsColumns...)
	for _, label := range typeLabels {
		headers = append(headers, "dns_type_"+strings.ToLower(label))
	}
	for _, label := range codeLabels {
		headers = append(headers, "dns_rcode_"+strings.ToLower(label))
	}
	return append(headers, latencyColumns...)
}

func dnsCells(row analysis.Interval, width int) []string {
	cells := make([]string, width)
	d := row.DNS
	if d == nil {
		return cells
	}
	for i, n := range []int64{d.Queries, d.Responses, d.Errors, d.Unanswered, d.Skipped, d.Samples, int64(d.RTT)} {
		cells[i] = strconv.FormatInt(n, 10)
	}
	cells[7] = strconv.FormatBool(d.Partial)
	for i, n := range dnsRates(d, row.DurationNS) {
		if n != nil {
			cells[8+i] = strconv.FormatFloat(*n, 'f', 6, 64)
		}
	}
	if b := d.Distribution; b != nil {
		i := len(dnsColumns)
		for _, counts := range [][]int64{b.Types[:], b.Codes[:], b.Latency[:]} {
			for _, n := range counts {
				cells[i] = strconv.FormatInt(n, 10)
				i++
			}
		}
	}
	return cells
}
