package tui

import (
	"fmt"
	"strings"

	"gonetwatch/internal/analysis"
)

type dnsBin struct {
	label string
	count int64
}

func dnsBins(c analysis.DNSCounts) ([]dnsBin, []dnsBin) {
	types := []dnsBin{{"A", c.Types[1]}, {"AAAA", c.Types[2]}, {"HTTPS", c.Types[3]}, {"MX", c.Types[4]}, {"TXT", c.Types[5]}, {"Other", c.Types[0]}}
	codes := []dnsBin{{"NOERROR", c.Codes[0]}, {"NXDOMAIN", c.Codes[3]}, {"SERVFAIL", c.Codes[2]}, {"REFUSED", c.Codes[5]}, {"Other", c.Responses - c.Codes[0] - c.Codes[3] - c.Codes[2] - c.Codes[5]}}
	return types, codes
}

func binText(bins []dnsBin) string {
	var parts []string
	for _, b := range bins {
		if b.count > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", b.label, b.count))
		}
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "  ")
}

func dnsBars(bins []dnsBin, total int64, w int) []string {
	var lines []string
	for _, b := range bins {
		if b.count == 0 {
			continue
		}
		share := float64(b.count) / float64(total)
		lines = append(lines, fmt.Sprintf("%-9s ", b.label)+pad(bar(share, w-20), w-19)+fmt.Sprintf("%6.1f%%", 100*share))
	}
	return lines
}

// Peak per-second values retain brief bursts even in a five minute window.
func dnsTrend(history []analysis.DNSSecond, width int, metric int) string {
	bins := make([]float64, width)
	var peak float64
	for i, p := range history {
		v := float64(p.Queries)
		switch metric {
		case 1:
			v = float64(p.Names)
		case 2:
			v = float64(p.RTT) / float64(max(1, p.Samples))
		case 3:
			v = float64(p.Errors) / float64(max(1, p.Responses))
		}
		j := i * width / len(history)
		bins[j] = max(bins[j], v)
		peak = max(peak, v)
	}
	var out strings.Builder
	for _, v := range bins {
		if v == 0 {
			out.WriteString("·")
		} else {
			out.WriteRune('▁' + rune(7*v/peak))
		}
	}
	return out.String()
}

func (m AnalysisModel) dnsHealth(w int) []string {
	if m.fullscreen {
		return nil
	}
	x := m.dns
	c := x.DNSCounts
	if c.Queries+c.Responses == 0 {
		return []string{split(dim.Render("No DNS observed"), fmt.Sprintf("%d names", len(x.Rows)), w)}
	}
	rtt, rate := dnsRTT(c), dnsRate(c)
	if w < 70 || m.height < 21 {
		return []string{fmt.Sprintf("Q %d  Names %d  RTT %s  Err %s", c.Queries, len(x.Rows), rtt, rate)}
	}
	label := "DNS health · all traffic"
	if m.mitmTarget != "" {
		label = "DNS health · target traffic"
	}
	status := fmt.Sprintf("%d replies  ·  %d unanswered", c.Responses, c.Unanswered)
	lines := []string{split(text.Bold(true).Render(label), dim.Render(status), w)}
	headers, values, trends := "", "", ""
	for i, label := range []string{"DNS queries", "Unique names", "Avg RTT", "Error rate"} {
		width := w / 4
		headers += pad(dim.Render(label), width)
		value := []string{fmt.Sprint(c.Queries), fmt.Sprint(len(x.Rows)), rtt, rate}[i]
		color := down
		if i == 1 {
			color = accent
		}
		if i == 3 && c.Errors > 0 {
			color = warning
		}
		values += pad(color.Bold(true).Render(value), width)
		if m.height >= 28 {
			trends += pad(dim.Render(dnsTrend(x.Trend, min(width-2, len(x.Trend)), i)), width)
		}
	}
	lines = append(lines, headers, values)
	if trends != "" {
		lines = append(lines, trends)
	}
	types, codes := dnsBins(c)
	if w >= 94 && m.height >= 31 {
		half := w / 2
		lines = append(lines, "", pad(dim.Render("Query types"), half)+dim.Render("Response codes"))
		left, right := dnsBars(types, c.Queries, half), dnsBars(codes, c.Responses, half)
		for i := 0; i < max(len(left), len(right)); i++ {
			a, b := "", ""
			if i < len(left) {
				a = left[i]
			}
			if i < len(right) {
				b = right[i]
			}
			lines = append(lines, pad(a, half)+b)
		}
	} else {
		lines = append(lines, dim.Render("Types    ")+binText(types), dim.Render("Replies  ")+binText(codes))
	}
	return append(lines, "")
}
