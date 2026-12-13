package tui

import (
	"fmt"
	"gonetwatch/internal/analysis"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
)

type tableRow struct {
	line, detail string
	toggle       bool
}

func shortAddress(ip string, w int) string {
	if len(ip) <= w {
		return ip
	}
	return ip[:w-6] + "…" + ip[len(ip)-5:]
}

func bar(share float64, width int) string {
	n := min(width, max(0, int(share*float64(width)+0.5)))
	if n == 0 && share > 0 {
		return grid.Render("╸")
	}
	return dim.Render(strings.Repeat("━", n))
}

func trafficLine(w int, ip, sent, bps, share string, frac float64) string {
	extra := ""
	if w >= 56 {
		extra = "   " + fmt.Sprintf("%6s", share)
		if w >= 82 {
			extra += "  " + bar(frac, min(20, w-77))
		}
	}
	addrWidth := min(39, w-26)
	if w >= 56 {
		addrWidth = min(39, w-35)
	}
	return fmt.Sprintf("%-*s %10s  %12s", addrWidth, shortAddress(ip, addrWidth), sent, bps) + extra
}

func (m AnalysisModel) trafficRows(w int) []tableRow {
	talkers := m.topTalkers
	if m.sortName {
		talkers = slices.Clone(talkers)
		slices.SortFunc(talkers, func(a, b analysis.IPStat) int {
			l, _ := netip.ParseAddr(a.IP)
			r, _ := netip.ParseAddr(b.IP)
			return l.Compare(r)
		})
	}
	var rows []tableRow
	for _, t := range talkers {
		bps := m.metrics.IPBps[t.IP]
		if m.activeOnly && bps == 0 {
			continue
		}
		speed := rate(bps)
		if bps == 0 {
			speed = "—"
		}
		frac := float64(t.Bytes) / float64(max(1, m.totalBytes))
		share := fmt.Sprintf("%.1f%%", frac*100)
		sent := humanBytes(int64(t.Bytes))
		rows = append(rows, tableRow{
			line:   trafficLine(w, t.IP, sent, speed, share, frac),
			detail: fmt.Sprintf("Source     %s\nSent       %s (%d bytes)\nShare      %s of capture\nIn + out   %s", t.IP, sent, t.Bytes, share, rate(bps)),
		})
	}
	return rows
}

func (m AnalysisModel) portRows(w int) []tableRow {
	var known, other []tableRow
	for _, p := range m.portStats {
		service := analysis.GetServiceName(p.Port)
		unknown := service == strconv.Itoa(p.Port)
		if unknown {
			service = "—"
		}
		frac := float64(p.Bytes) / float64(max(1, m.totalBytes))
		line := fmt.Sprintf("%5d   %-12s %10s   %6.1f%%", p.Port, service, humanBytes(int64(p.Bytes)), frac*100)
		if w >= 52 {
			line += "   " + bar(frac, min(20, w-45))
		}
		r := tableRow{line: line, detail: fmt.Sprintf("Port      %d\nService   %s\nVolume    %d bytes\n\nTraffic can count toward both endpoint ports.", p.Port, service, p.Bytes)}
		if unknown {
			other = append(other, r)
		} else {
			known = append(known, r)
		}
	}
	if len(other) > 0 {
		label := "hidden"
		if m.otherPorts {
			label = "shown"
		}
		known = append(known, tableRow{line: dim.Render(fmt.Sprintf("Other ports   %d %s   Enter toggle", len(other), label)), toggle: true})
		if m.otherPorts || m.filter != "" {
			known = append(known, other...)
		}
	}
	return known
}

type domainGroup struct {
	name, source string
	last         time.Time
	count        int
}

func domainCategory(name string) string {
	switch {
	case strings.HasSuffix(name, ".ip6.arpa"), strings.HasSuffix(name, ".in-addr.arpa"):
		return "reverse"
	case strings.HasSuffix(name, ".local"):
		return "local"
	}
	ip, err := netip.ParseAddr(name)
	if ap, e := netip.ParseAddrPort(name); e == nil {
		ip, err = ap.Addr(), nil
	}
	if err == nil && (ip.IsMulticast() || ip.IsLinkLocalUnicast()) {
		return "local"
	}
	return ""
}

func (m AnalysisModel) domainRows(w int) ([]tableRow, string) {
	var groups []domainGroup
	index := map[string]int{}
	reverse, local := 0, 0
	for i := len(m.domainLog) - 1; i >= 0; i-- {
		d := m.domainLog[i]
		name := clean(d.Hostname)
		if !m.raw {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			switch domainCategory(name) {
			case "reverse":
				reverse++
				if !m.reverse {
					continue
				}
			case "local":
				local++
				if !m.local {
					continue
				}
			}
			key := name + "\x00" + d.Source
			if n, ok := index[key]; ok {
				groups[n].count++
				if d.Timestamp.After(groups[n].last) {
					groups[n].last = d.Timestamp
				}
				continue
			}
			index[key] = len(groups)
		}
		groups = append(groups, domainGroup{name, d.Source, d.Timestamp, 1})
	}
	var rows []tableRow
	for _, g := range groups {
		color := dim
		switch g.source {
		case "SNI":
			color = down
		case "HTTP":
			color = warning
		case "DNS":
			color = accent
		}
		stamp := g.last.Format("15:04:05")
		line := pad(g.name, w-25) + "  " + color.Render(fmt.Sprintf("%-5s", g.source)) + fmt.Sprintf("  %5d   %s", g.count, stamp)
		if m.raw {
			line = dim.Render(stamp) + "  " + color.Render(fmt.Sprintf("%-5s", g.source)) + "  " + g.name
		}
		rows = append(rows, tableRow{line: line, detail: fmt.Sprintf("%s\n\nSource        %s\nObservations  %d\nLast seen     %s", g.name, g.source, g.count, stamp)})
	}
	summary := fmt.Sprintf("%d observations", len(m.domainLog))
	if !m.raw {
		if reverse > 0 && !m.reverse {
			summary += fmt.Sprintf("   d +%d reverse", reverse)
		}
		if local > 0 && !m.local {
			summary += fmt.Sprintf("   l +%d local", local)
		}
	}
	return rows, summary
}

func (m AnalysisModel) tableData() ([]tableRow, string) {
	var rows []tableRow
	var summary string
	w := m.contentWidth() - 2
	switch m.tab {
	case 1:
		rows = m.trafficRows(w)
		summary = "Sent ↓"
		if m.sortName {
			summary = "Address ↑"
		}
		if m.activeOnly {
			summary += "   Active only"
		}
	case 2:
		rows = m.portRows(w)
	case 3:
		rows, summary = m.domainRows(w)
	case 4:
		for i := len(m.alerts) - 1; i >= 0; i-- {
			a := m.alerts[i]
			stamp := a.Timestamp.Format("15:04:05")
			message := clean(a.Message)
			rows = append(rows, tableRow{line: dim.Render(stamp) + "   " + message, detail: fmt.Sprintf("%s   %s\n\n%s", stamp, a.Type, message)})
		}
	}
	if m.filter != "" {
		query := strings.ToLower(m.filter)
		rows = slices.DeleteFunc(rows, func(r tableRow) bool {
			return r.toggle || !strings.Contains(strings.ToLower(r.detail+" "+ansi.Strip(r.line)), query)
		})
	}
	return rows, summary
}

func (m AnalysisModel) rows() []tableRow { rows, _ := m.tableData(); return rows }

func (m AnalysisModel) protocolLines(w int) []string {
	var lines []string
	for _, p := range m.protocols {
		share := float64(p.Count) / float64(max(1, m.totalPackets))
		label := fmt.Sprintf("%-7s %6.1f%%", p.Protocol, share*100)
		if w >= 48 {
			label = fmt.Sprintf("%-7s %10d pkts  %6.1f%%", p.Protocol, p.Count, share*100)
		}
		lines = append(lines, label+"   "+bar(share, min(24, max(1, w-len(label)-3))))
	}
	return lines
}

func (m AnalysisModel) pageSize() int {
	n := m.height - 8
	if m.height >= 22 {
		n--
	}
	if m.tab == 2 {
		n -= len(m.protocols) + 2
	}
	return max(1, n)
}

func (m AnalysisModel) tableView(w, height int) []string {
	rows, summary := m.tableData()
	title := tabs[m.tab]
	heading := "Time       Event"
	var lines []string
	switch m.tab {
	case 1:
		heading = trafficLine(w-2, "Address", "Sent", "In + out", "Share", 0)
	case 2:
		lines = append(lines, text.Bold(true).Render("Transport protocols"))
		lines = append(lines, m.protocolLines(w)...)
		lines = append(lines, "")
		title = "Service ports"
		heading = " Port   Service          Volume    Share"
	case 3:
		heading = pad("Domain", w-27) + "  Type    Count   Last     "
		if m.raw {
			title = "Raw log"
			heading = "Time      Type   Name"
		}
	case 4:
		title = "Alert history"
	}
	if m.filter != "" {
		summary = "/ " + clean(m.filter)
	}
	if len(rows) > 0 {
		title += dim.Render(fmt.Sprintf("   %d/%d", m.offset+1, len(rows)))
	}
	lines = append(lines, split(title, dim.Render(clip(summary, w-21)), w), dim.Render("  "+heading), rule(w))
	if len(rows) == 0 {
		empty := "No entries"
		if m.tab == 3 && len(m.domainLog) > 0 && m.filter == "" {
			empty = "Background lookups hidden · r raw log"
		}
		return append(lines, dim.Render("  "+empty))
	}
	n := max(1, height-len(lines))
	start := min(max(0, len(rows)-n), max(0, m.offset-n/2))
	for i := start; i < min(start+n, len(rows)); i++ {
		line := "  " + rows[i].line
		if i == m.offset {
			line = accent.Bold(true).Render("▸ " + rows[i].line)
		}
		lines = append(lines, line)
	}
	return lines
}
