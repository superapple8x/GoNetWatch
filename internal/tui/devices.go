package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
)

func deviceKey(d analysis.Device) string {
	if d.MAC != "" {
		return d.MAC
	}
	return d.IP
}

func deviceDisplayName(d analysis.Device) string {
	if d.Hostname != "" {
		return clean(d.Hostname)
	}
	if len(d.MAC) >= 5 {
		return "dev-" + d.MAC[len(d.MAC)-5:]
	}
	if d.IP != "" {
		return clean(d.IP)
	}
	return "—"
}

func deviceSortLabel(mode int) string {
	switch mode {
	case 1:
		return "OS family ↑"
	case 2:
		return "Confidence ↓"
	case 3:
		return "Traffic ↓"
	default:
		return "Last seen ↓"
	}
}

func (m AnalysisModel) selectedDeviceKey() string {
	if m.offset >= 0 && m.offset < len(m.deviceOrder) {
		idx := m.deviceOrder[m.offset]
		if idx >= 0 && idx < len(m.devices.Devices) {
			return deviceKey(m.devices.Devices[idx])
		}
	}
	return ""
}

func (m *AnalysisModel) orderDevices(selected string) {
	devs := m.devices.Devices
	order := make([]int, 0, len(devs))
	query := strings.ToLower(strings.TrimSpace(m.filter))
	for i, d := range devs {
		if query != "" && !deviceMatchesQuery(d, query) {
			continue
		}
		order = append(order, i)
	}
	slices.SortFunc(order, func(ai, bi int) int {
		a, b := devs[ai], devs[bi]
		var n int
		switch m.deviceSort {
		case 1: // OS family ascending, absent ("") last
			switch {
			case a.OSFamily == "" && b.OSFamily == "":
				n = 0
			case a.OSFamily == "":
				n = 1
			case b.OSFamily == "":
				n = -1
			default:
				n = strings.Compare(strings.ToLower(a.OSFamily), strings.ToLower(b.OSFamily))
			}
		case 2: // Confidence descending
			n = cmp.Compare(b.Confidence, a.Confidence)
		case 3: // Traffic descending
			n = cmp.Compare(b.Bytes, a.Bytes)
		default: // Last seen descending
			n = b.LastSeen.Compare(a.LastSeen)
		}
		return cmp.Or(n, strings.Compare(deviceKey(a), deviceKey(b)))
	})
	m.deviceOrder = order
	if selected != "" {
		for pos, idx := range order {
			if deviceKey(devs[idx]) == selected {
				m.offset = pos
				return
			}
		}
	}
}

func deviceMatchesQuery(d analysis.Device, q string) bool {
	if strings.Contains(strings.ToLower(d.Hostname), q) ||
		strings.Contains(strings.ToLower(d.MAC), q) ||
		strings.Contains(strings.ToLower(d.IP), q) ||
		strings.Contains(strings.ToLower(d.OSFamily), q) ||
		strings.Contains(strings.ToLower(d.BaseFamily), q) ||
		strings.Contains(strings.ToLower(d.VendorClass), q) ||
		strings.Contains(strings.ToLower(d.Client), q) ||
		strings.Contains(strings.ToLower(d.JA4), q) ||
		strings.Contains(strings.ToLower(d.Class), q) {
		return true
	}
	if d.IsRouter && strings.Contains("router", q) {
		return true
	}
	if d.RandomizedMAC && strings.Contains("randomized", q) {
		return true
	}
	if d.Conflict && strings.Contains("conflict", q) {
		return true
	}
	for _, ip := range d.IPs {
		if strings.Contains(strings.ToLower(ip), q) {
			return true
		}
	}
	for _, ev := range d.Evidence {
		if strings.Contains(strings.ToLower(ev), q) {
			return true
		}
	}
	return false
}

type familyCount struct {
	name  string
	count int
}

func sortedFamilies(f map[string]int) []familyCount {
	out := make([]familyCount, 0, len(f))
	for name, count := range f {
		if count > 0 {
			out = append(out, familyCount{name, count})
		}
	}
	slices.SortFunc(out, func(a, b familyCount) int {
		return cmp.Or(cmp.Compare(b.count, a.count), strings.Compare(a.name, b.name))
	})
	return out
}

func formatAge(now, t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
}

func (m AnalysisModel) devicesSummaryLines(w int) []string {
	var lines []string
	fams := sortedFamilies(m.devices.Families)
	var parts []string
	for _, fc := range fams {
		parts = append(parts, fmt.Sprintf("%s %d", fc.name, fc.count))
		if len(parts) >= 5 {
			break
		}
	}
	left := dim.Render("Families  ")
	if len(parts) == 0 {
		left += dim.Render("—")
	} else {
		left += text.Render(strings.Join(parts, "   "))
	}
	var badges []string
	if m.devices.Routers > 0 {
		badges = append(badges, fmt.Sprintf("%d router", m.devices.Routers))
	}
	if m.devices.Conflicts > 0 {
		badges = append(badges, warning.Render(fmt.Sprintf("%d conflict", m.devices.Conflicts)))
	}
	if m.devices.IPOnly {
		badges = append(badges, warning.Render("IP-only"))
	}
	if m.devices.Partial {
		badges = append(badges, warning.Render("partial"))
	}
	right := strings.Join(badges, dim.Render(" · "))
	lines = append(lines, split(left, right, w))
	return lines
}

func deviceRowHeading(w int) string {
	switch {
	case w >= 86:
		nameW := min(18, max(12, w-68))
		evW := max(10, w-nameW-46)
		return fmt.Sprintf("%-*s %-15s %-14s %4s  %5s  %-*s", nameW, "Device", "IP", "OS family", "Conf", "Last", evW, "Evidence")
	case w >= 62:
		nameW := min(20, max(12, w-44))
		return fmt.Sprintf("%-*s %-15s %-14s %4s  %5s", nameW, "Device", "IP", "OS family", "Conf", "Last")
	default:
		nameW := max(10, w-23)
		return fmt.Sprintf("%-*s %-15s %4s", nameW, "Device", "IP", "Conf")
	}
}

func formatDeviceRow(d analysis.Device, now time.Time, w int) string {
	name := deviceDisplayName(d)
	if d.IsRouter {
		name += " [R]"
	}
	ip := d.IP
	if ip == "" {
		ip = "—"
	}
	osLabel := clean(d.OSFamily)
	if osLabel == "" {
		osLabel = "—"
	}
	conf := "—"
	if d.OSFamily != "" || d.Confidence > 0 {
		conf = fmt.Sprintf("%d%%", d.Confidence)
	}
	age := formatAge(now, d.LastSeen)
	ev := clean(strings.Join(d.Evidence, ", "))
	if ev == "" {
		ev = "—"
	}

	switch {
	case w >= 86:
		nameW := min(18, max(12, w-68))
		evW := max(10, w-nameW-46)
		return fmt.Sprintf("%s %s %s %4s  %5s  %s",
			pad(name, nameW),
			pad(shortAddress(ip, 15), 15),
			pad(osLabel, 14),
			conf,
			age,
			clip(ev, evW),
		)
	case w >= 62:
		nameW := min(20, max(12, w-44))
		return fmt.Sprintf("%s %s %s %4s  %5s",
			pad(name, nameW),
			pad(shortAddress(ip, 15), 15),
			pad(osLabel, 14),
			conf,
			age,
		)
	default:
		nameW := max(10, w-23)
		return fmt.Sprintf("%s %s %4s",
			pad(name, nameW),
			pad(shortAddress(ip, 15), 15),
			conf,
		)
	}
}

func (m AnalysisModel) devicesView(w, height int) []string {
	title := "Devices"
	total := len(m.deviceOrder)
	if total > 0 {
		title += dim.Render(fmt.Sprintf("   %d/%d", m.offset+1, total))
	}
	summary := deviceSortLabel(m.deviceSort)
	if m.filter != "" {
		summary = "/ " + clean(m.filter)
	}
	lines := []string{split(text.Bold(true).Render(title), dim.Render(clip(summary, max(12, w-21))), w)}
	if height >= 8 && w >= 54 {
		lines = append(lines, m.devicesSummaryLines(w)...)
	}
	lines = append(lines, dim.Render("  "+deviceRowHeading(w-2)), rule(w))
	if total == 0 {
		empty := "Waiting for devices"
		if m.filter != "" {
			empty = "No matching devices"
		}
		return append(lines, dim.Render("  "+empty))
	}
	now := m.devices.End
	if now.IsZero() {
		now = time.Now()
	}
	n := max(1, height-len(lines))
	start := min(max(0, total-n), max(0, m.offset-n/2))
	rowW := w - 2
	for i := start; i < min(start+n, total); i++ {
		d := m.devices.Devices[m.deviceOrder[i]]
		rowText := formatDeviceRow(d, now, rowW)
		line := "  " + rowText
		if i == m.offset {
			line = accent.Bold(true).Render("▸ " + rowText)
		} else if d.Conflict {
			line = "  " + warning.Render(rowText)
		}
		lines = append(lines, line)
	}
	return lines
}

func (m AnalysisModel) deviceDetails(d analysis.Device) string {
	var b strings.Builder
	write := func(k, v string) {
		if v == "" {
			v = "—"
		}
		fmt.Fprintf(&b, "%-13s %s\n", k, clean(v))
	}
	write("Device", deviceDisplayName(d))
	mac := d.MAC
	if mac == "" {
		mac = "— (no link layer)"
	} else {
		var flags []string
		if d.RandomizedMAC {
			flags = append(flags, "randomized")
		}
		if d.IsRouter {
			flags = append(flags, "router")
		}
		if len(flags) > 0 {
			mac += " (" + strings.Join(flags, ", ") + ")"
		}
	}
	write("MAC", mac)
	write("IP", d.IP)
	if len(d.IPs) > 1 {
		write("All IPs", strings.Join(d.IPs, ", "))
	}
	osStr := d.OSFamily
	if osStr == "" {
		osStr = "—"
	} else {
		osStr = fmt.Sprintf("%s (%d%%)", osStr, d.Confidence)
	}
	write("OS profile", osStr)
	if d.Class != "" {
		write("Class", d.Class)
	}
	if len(d.Evidence) > 0 {
		write("Evidence", strings.Join(d.Evidence, ", "))
	}
	if d.VendorClass != "" {
		write("DHCP class", d.VendorClass)
	}
	if d.Client != "" {
		write("TLS client", d.Client)
	}
	if d.JA4 != "" {
		write("JA4", d.JA4)
	}
	if d.JA3 != "" {
		write("JA3", d.JA3)
	}
	if d.MinTTL > 0 {
		ttl := fmt.Sprintf("%d", d.MinTTL)
		if d.MaxTTL > d.MinTTL {
			ttl = fmt.Sprintf("%d–%d", d.MinTTL, d.MaxTTL)
		}
		write("Observed TTL", ttl)
	}
	write("Traffic", fmt.Sprintf("%s (%d packets)", humanBytes(d.Bytes), d.Packets))
	if !d.FirstSeen.IsZero() {
		write("First seen", d.FirstSeen.Local().Format("15:04:05"))
	}
	if !d.LastSeen.IsZero() {
		write("Last seen", d.LastSeen.Local().Format("15:04:05"))
	}
	if !m.isMITM() && d.IP != "" && m.interfaceName != "" {
		fmt.Fprintf(&b, "\nInspect target:\n  gonetwatch monitor -i %s -target %s", clean(m.interfaceName), clean(d.IP))
	}
	return strings.TrimRight(b.String(), "\n")
}
