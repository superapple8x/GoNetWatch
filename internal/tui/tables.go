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

const fullBar = "━━━━━━━━━━━━━━━━━━━━━━━━" // 24 × '━' (3 bytes each)

func bar(share float64, width int) string {
	n := min(width, max(0, int(share*float64(width)+0.5)))
	if n == 0 && share > 0 {
		return grid.Render("╸")
	}
	if n == 0 {
		return ""
	}
	if n <= 24 {
		return dim.Render(fullBar[:n*3])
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

func (m AnalysisModel) orderedTalkers() []analysis.IPStat {
	talkers := m.topTalkers
	if m.activeOnly {
		filtered := make([]analysis.IPStat, 0, len(talkers))
		for _, t := range talkers {
			if m.metrics.IPBps[t.IP] > 0 {
				filtered = append(filtered, t)
			}
		}
		talkers = filtered
	}
	if !m.sortName {
		return talkers
	}
	// Pre-parse IP addresses O(N) instead of O(N log N) inside the sort comparator.
	type keyed struct {
		stat analysis.IPStat
		addr netip.Addr
	}
	items := make([]keyed, len(talkers))
	for i, t := range talkers {
		addr, _ := netip.ParseAddr(t.IP)
		items[i] = keyed{stat: t, addr: addr}
	}
	slices.SortFunc(items, func(a, b keyed) int {
		return a.addr.Compare(b.addr)
	})
	out := make([]analysis.IPStat, len(items))
	for i, it := range items {
		out[i] = it.stat
	}
	return out
}

func (m AnalysisModel) formatTrafficRow(w int, t analysis.IPStat, includeDetail bool) tableRow {
	bps := m.metrics.IPBps[t.IP]
	speed := rate(bps)
	if bps == 0 {
		speed = "—"
	}
	frac := float64(t.Bytes) / float64(max(1, m.totalBytes))
	share := fmt.Sprintf("%.1f%%", frac*100)
	sent := humanBytes(int64(t.Bytes))
	r := tableRow{line: trafficLine(w, t.IP, sent, speed, share, frac)}
	if includeDetail {
		r.detail = fmt.Sprintf("Source     %s\nSent       %s (%d bytes)\nShare      %s of capture\nIn + out   %s", t.IP, sent, t.Bytes, share, rate(bps))
	}
	return r
}

func (m AnalysisModel) trafficRows(w int) []tableRow {
	talkers := m.orderedTalkers()
	rows := make([]tableRow, len(talkers))
	for i, t := range talkers {
		rows[i] = m.formatTrafficRow(w, t, true)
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
	if name == "" {
		return ""
	}
	switch {
	case strings.HasSuffix(name, ".ip6.arpa"), strings.HasSuffix(name, ".in-addr.arpa"):
		return "reverse"
	case strings.HasSuffix(name, ".local"):
		return "local"
	}
	hasColon := strings.IndexByte(name, ':') >= 0
	first := name[0]
	if !hasColon && (first < '0' || first > '9') {
		return ""
	}
	ip, err := netip.ParseAddr(name)
	if err != nil && hasColon {
		if ap, e := netip.ParseAddrPort(name); e == nil {
			ip, err = ap.Addr(), nil
		}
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

func alertMessage(a analysis.Alert) string {
	message := clean(a.Message)
	if a.Source != "DNS" {
		return message
	}
	if a.Recovered != nil {
		return "Recovered · " + message
	}
	return "Warning · " + message
}

func (m AnalysisModel) tableData() ([]tableRow, string) {
	var rows []tableRow
	var summary string
	w := m.contentWidth() - 2
	switch m.currentTab().kind {
	case tabDevices, tabTraffic:
		rows = m.trafficRows(w)
		summary = "Sent ↓"
		if m.sortName {
			summary = "Address ↑"
		}
		if m.activeOnly {
			summary += "   Active only"
		}
	case tabProtocols:
		rows = m.portRows(w)
	case tabDomains:
		rows, summary = m.domainRows(w)
	case tabAlerts:
		for i := len(m.alerts) - 1; i >= 0; i-- {
			a := m.alerts[i]
			stamp := a.Timestamp.Format("15:04:05")
			message := alertMessage(a)
			detail := fmt.Sprintf("%s   %s\n\n%s", stamp, a.Type, message)
			if a.Source == "DNS" && a.Recovered != nil {
				detail += "\nRecovered at " + a.Recovered.Local().Format("15:04:05")
			}
			rows = append(rows, tableRow{line: dim.Render(stamp) + "   " + message, detail: detail})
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

// rowCount returns the number of rows on the current tab without formatting
// off-screen styled strings when no text filter is active.
func (m AnalysisModel) rowCount() int {
	if m.showDevices() {
		return len(m.deviceOrder)
	}
	if m.showDNS() {
		return len(m.dnsNames)
	}
	if m.filter != "" {
		return len(m.rows())
	}
	switch m.currentTab().kind {
	case tabDevices, tabTraffic:
		if !m.activeOnly {
			return len(m.topTalkers)
		}
		n := 0
		for _, t := range m.topTalkers {
			if m.metrics.IPBps[t.IP] > 0 {
				n++
			}
		}
		return n
	case tabProtocols:
		known, other := 0, 0
		for _, p := range m.portStats {
			if analysis.GetServiceName(p.Port) == strconv.Itoa(p.Port) {
				other++
			} else {
				known++
			}
		}
		if other > 0 {
			known++ // toggle row
			if m.otherPorts {
				known += other
			}
		}
		return known
	case tabDomains:
		return len(m.rows())
	case tabAlerts:
		return len(m.alerts)
	default:
		return 0
	}
}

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
	if m.showDevices() && m.contentWidth() >= 54 {
		n--
	}
	if m.showDNS() {
		if m.fullscreen {
			n += 2
		}
		n -= len(m.dnsHealth(m.contentWidth()))
	}
	if m.height >= 22 {
		n--
	}
	if m.currentTab().kind == tabProtocols {
		n -= len(m.protocols) + 2
	}
	return max(1, n)
}

func (m AnalysisModel) tableView(w, height int) []string {
	if m.showDevices() {
		return m.devicesView(w, height)
	}
	if m.showDNS() {
		return m.dnsView(w, height)
	}
	kind := m.currentTab().kind
	title := m.currentTab().label
	if m.showTraffic() {
		title = "Traffic"
		if kind == tabDevices && m.hasDeviceInventory() {
			title = "Traffic · raw IPs"
		}
	}
	heading := "Time       Event"
	var lines []string
	switch kind {
	case tabDevices, tabTraffic:
		heading = trafficLine(w-2, "Address", "Sent", "In + out", "Share", 0)
	case tabProtocols:
		lines = append(lines, text.Bold(true).Render("Transport protocols"))
		lines = append(lines, m.protocolLines(w)...)
		lines = append(lines, "")
		title = "Service ports"
		heading = " Port   Service          Volume    Share"
	case tabDomains:
		heading = pad("Domain", w-27) + "  Type    Count   Last     "
		if m.raw {
			title = "Raw log · recent 50"
			heading = "Time      Type   Name"
		}
	case tabAlerts:
		title = "Alert history"
	}

	// Fast viewport-only path for unfiltered Traffic and Alerts tabs: only
	// format the visible slice instead of styling and building details for all rows.
	if m.filter == "" && (m.showTraffic() || kind == tabAlerts) {
		var total int
		var summary string
		var talkers []analysis.IPStat
		if m.showTraffic() {
			talkers = m.orderedTalkers()
			total = len(talkers)
			summary = "Sent ↓"
			if m.sortName {
				summary = "Address ↑"
			}
			if m.activeOnly {
				summary += "   Active only"
			}
		} else {
			total = len(m.alerts)
		}
		if total > 0 {
			title += dim.Render(fmt.Sprintf("   %d/%d", m.offset+1, total))
		}
		lines = append(lines, split(title, dim.Render(clip(summary, w-21)), w), dim.Render("  "+heading), rule(w))
		if total == 0 {
			return append(lines, dim.Render("  No entries"))
		}
		n := max(1, height-len(lines))
		start := min(max(0, total-n), max(0, m.offset-n/2))
		rowW := w - 2
		for i := start; i < min(start+n, total); i++ {
			var textLine string
			if m.showTraffic() {
				textLine = m.formatTrafficRow(rowW, talkers[i], false).line
			} else {
				a := m.alerts[len(m.alerts)-1-i]
				textLine = dim.Render(a.Timestamp.Format("15:04:05")) + "   " + alertMessage(a)
			}
			line := "  " + textLine
			if i == m.offset {
				line = accent.Bold(true).Render("▸ " + textLine)
			}
			lines = append(lines, line)
		}
		return lines
	}

	rows, summary := m.tableData()
	if m.filter != "" {
		summary = "/ " + clean(m.filter)
	}
	if len(rows) > 0 {
		title += dim.Render(fmt.Sprintf("   %d/%d", m.offset+1, len(rows)))
	}
	lines = append(lines, split(title, dim.Render(clip(summary, w-21)), w), dim.Render("  "+heading), rule(w))
	if len(rows) == 0 {
		empty := "No entries"
		if kind == tabDomains && len(m.domainLog) > 0 && m.filter == "" {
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
