package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gonetwatch/internal/analysis"
)

func (m AnalysisModel) showDNS() bool { return m.currentTab().kind == tabDomains && m.dns.Rows != nil && !m.raw }

func (m AnalysisModel) selectedDNS() string {
	if m.offset < len(m.dnsNames) {
		return m.dnsNames[m.offset]
	}
	return ""
}

func (m *AnalysisModel) refreshDomains() {
	now := time.Now()
	if m.frozen {
		m.domainLog = m.stats.GetDomainLog()
		// Capture all three windows once so switching spans never reads live data while paused.
		for i, seconds := range spans {
			m.frozenDNS[i] = m.stats.DNSWindow(now, seconds)
		}
		m.dns = m.frozenDNS[m.dnsSpan]
		m.dnsCacheSec = 0
		if m.showDNS() {
			m.orderDNS(m.selectedDNS())
		}
		return
	}
	nowSec := now.Truncate(time.Second).Unix()
	seq := m.stats.DNSVersion()
	if m.dns.Rows != nil && m.dnsCacheSec == nowSec && m.dnsCacheSeq == seq && m.dnsCacheSpan == m.dnsSpan {
		if m.showDNS() && m.dnsNames == nil {
			m.orderDNS(m.selectedDNS())
		}
		return
	}
	m.domainLog = m.stats.GetDomainLog()
	m.dns = m.stats.DNSWindow(now, spans[m.dnsSpan])
	m.dnsCacheSec = nowSec
	m.dnsCacheSeq = seq
	m.dnsCacheSpan = m.dnsSpan
	if m.showDNS() {
		m.orderDNS(m.selectedDNS())
	}
}

func dnsMean(c analysis.DNSCounts) time.Duration {
	if c.Samples == 0 {
		return -1
	}
	return c.RTT / time.Duration(c.Samples)
}

func dnsRTT(c analysis.DNSCounts) string {
	v := dnsMean(c)
	if v < 0 {
		return "—"
	}
	return v.Round(time.Microsecond).String()
}

func dnsRate(c analysis.DNSCounts) string {
	if c.Responses == 0 {
		return "—"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(c.Errors)/float64(c.Responses))
}

// Keep only ordered keys. Format rows lazily for the visible viewport.
func (m *AnalysisModel) orderDNS(selected string) {
	names := make([]string, 0, len(m.dns.Rows))
	query := strings.ToLower(m.filter)
	for name := range m.dns.Rows {
		if !strings.Contains(name, query) {
			continue
		}
		cat := domainCategory(name)
		if cat == "reverse" && !m.reverse || cat == "local" && !m.local {
			continue
		}
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		x, y := m.dns.Rows[a], m.dns.Rows[b]
		var n int
		switch m.dnsSort {
		case 0:
			n = y.LastSeen.Compare(x.LastSeen)
		case 1:
			n = cmp.Compare(y.Seen(), x.Seen())
		case 2:
			n = cmp.Compare(y.Queries, x.Queries)
		case 3:
			n = cmp.Compare(dnsMean(y.DNSCounts), dnsMean(x.DNSCounts))
		}
		return cmp.Or(n, strings.Compare(a, b))
	})
	m.dnsNames = names
	if selected != "" {
		if i := slices.Index(names, selected); i >= 0 {
			m.offset = i
		}
	}
}

func dnsSources(r analysis.DomainStats, short bool) string {
	var labels []string
	if r.Queries+r.Discovery > 0 {
		labels = append(labels, accent.Render("DNS"))
	}
	if r.SNI > 0 {
		labels = append(labels, down.Render("SNI"))
	}
	if r.HTTP > 0 {
		labels = append(labels, warning.Render("HTTP"))
	}
	if short {
		var s string
		if r.Queries+r.Discovery > 0 {
			s += "D"
		}
		if r.SNI > 0 {
			s += "S"
		}
		if r.HTTP > 0 {
			s += "H"
		}
		return s
	}
	return strings.Join(labels, " ")
}

func (m AnalysisModel) dnsLine(w int, name string) string {
	source, seen, q, rtt, last := "Sources", "Seen", "DNS Q", "Avg RTT", "Last"
	if name == "" {
		name = "Domain"
		if w < 70 {
			source = "Src"
		}
	} else {
		r := m.dns.Rows[name]
		source = dnsSources(r, w < 70)
		seen = fmt.Sprint(r.Seen())
		q = "—"
		if r.Queries > 0 {
			q = fmt.Sprint(r.Queries)
		}
		rtt = dnsRTT(r.DNSCounts)
		last = r.LastSeen.Format("15:04:05")
	}
	name = clean(name)
	if w < 70 {
		return pad(name, w-15) + "  " + pad(source, 3) + "  " + last
	}
	tail := fmt.Sprintf(" %7s %7s %10s  %8s", seen, q, rtt, last)
	return pad(name, w-14-utf8.RuneCountInString(tail)) + "  " + pad(source, 12) + tail
}

var dnsSortLabels = []string{"Last", "Seen", "DNS Q", "RTT"}

func (m AnalysisModel) dnsView(w, h int) []string {
	lines := m.dnsHealth(w)
	total := len(m.dnsNames)
	title := "Domains"
	if total > 0 {
		title += fmt.Sprintf("  %d/%d", m.offset+1, total)
	}
	summary := fmt.Sprintf("%ds  %s ↓", spans[m.dnsSpan], dnsSortLabels[m.dnsSort])
	if m.filter != "" {
		summary = "/ " + clean(m.filter) + "  " + summary
	}
	if m.dns.Partial {
		title += warning.Render("  Partial")
	}
	lines = append(lines, split(title, dim.Render(clip(summary, w-24)), w), dim.Render("  "+m.dnsLine(w-2, "")), rule(w))
	if total == 0 {
		msg := "No names observed"
		if m.filter != "" {
			msg = "No matching domains"
		} else if len(m.dns.Rows) > 0 {
			msg = "Hidden names · d reverse · l local"
		}
		return append(lines, dim.Render("  "+msg))
	}
	n := max(1, h-len(lines))
	start := min(max(0, total-n), max(0, m.offset-n/2))
	for i := start; i < min(total, start+n); i++ {
		line := m.dnsLine(w-2, m.dnsNames[i])
		if i == m.offset {
			line = accent.Bold(true).Render("▸ " + line)
		} else {
			line = "  " + line
		}
		lines = append(lines, line)
	}
	return lines
}

func (m AnalysisModel) dnsDetails(name string) string {
	r := m.dns.Rows[name]
	lines := []string{clean(name), fmt.Sprintf("%ds window   Last seen %s", spans[m.dnsSpan], r.LastSeen.Format("15:04:05")),
		fmt.Sprintf("Seen %d   DNS %d   SNI %d   HTTP %d", r.Seen(), r.Queries+r.Discovery, r.SNI, r.HTTP)}
	if r.Queries+r.Responses == 0 {
		return strings.Join(append(lines, "No standard DNS observed"), "\n")
	}
	lines = append(lines, fmt.Sprintf("Queries %d   Replies %d", r.Queries, r.Responses),
		fmt.Sprintf("Avg RTT %s   Samples %d", dnsRTT(r.DNSCounts), r.Samples),
		fmt.Sprintf("Errors %s   Unanswered %d", dnsRate(r.DNSCounts), r.Unanswered),
		fmt.Sprintf("Truncated replies %d", r.Truncated))
	types, codes := dnsBins(r.DNSCounts)
	return strings.Join(append(lines, "Types   "+binText(types), "Codes   "+binText(codes)), "\n")
}
