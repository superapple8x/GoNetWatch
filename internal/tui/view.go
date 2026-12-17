package tui

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func ink(hex string) lipgloss.Style { return lipgloss.NewStyle().Foreground(lipgloss.Color(hex)) }

var (
	text     = ink("#C0CAF5")
	dim      = ink("#8792B2")
	grid     = ink("#3B4261")
	accent   = ink("#7AA2F7")
	down     = ink("#73DACA")
	up       = ink("#BB9AF7")
	good     = ink("#9ECE6A")
	warning  = ink("#E0AF68")
	critical = ink("#F7768E")
)

var (
	byteUnits = [...]string{"KB", "MB", "GB", "TB", "PB"}
	spacePad  = strings.Repeat(" ", 256)
	rulePad   = strings.Repeat("─", 256)
)

func isPlainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func spaces(n int) string {
	if n <= 0 {
		return ""
	}
	if n <= len(spacePad) {
		return spacePad[:n]
	}
	return strings.Repeat(" ", n)
}

func clean(s string) string {
	if isPlainASCII(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func humanBytes(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n) / 1000
	for _, unit := range byteUnits {
		if v < 1000 || unit == "PB" {
			return fmt.Sprintf("%.1f %s", v, unit)
		}
		v /= 1000
	}
	return ""
}

func clock(d time.Duration) string {
	t := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", t/3600, t/60%60, t%60)
}

func clip(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if isPlainASCII(s) {
		if len(s) <= w {
			return s
		}
		if w == 1 {
			return "…"
		}
		return s[:w-1] + "…"
	}
	return ansi.Truncate(s, w, "…")
}

func pad(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if isPlainASCII(s) {
		if len(s) <= w {
			return s + spaces(w-len(s))
		}
		if w == 1 {
			return "…"
		}
		return s[:w-1] + "…"
	}
	s = ansi.Truncate(s, w, "…")
	return s + spaces(w-lipgloss.Width(s))
}

func split(left, right string, w int) string {
	rw := len(right)
	if !isPlainASCII(right) {
		rw = lipgloss.Width(right)
	}
	return pad(left, max(0, w-rw)) + right
}

func ipv6StatusText(active bool, count int) string {
	if !active {
		return "IPv4 only"
	}
	if count == 1 {
		return "active · 1 target address"
	}
	return fmt.Sprintf("active · %d target addresses", count)
}

func rule(w int) string {
	if w <= 0 {
		return ""
	}
	if w <= 256 {
		return grid.Render(rulePad[:w*3])
	}
	return grid.Render(strings.Repeat("─", w))
}

func (m AnalysisModel) contentWidth() int { return max(44, m.width-4) }

func (m AnalysisModel) header(w int) []string {
	live := good.Render("● Live")
	if m.frozen {
		live = warning.Render("Ⅱ Paused")
	}
	if m.stats != nil && m.stats.HistoryIncomplete.Load() {
		live = critical.Render("History gap")
	}
	name := text.Bold(true).Render("GoNetWatch")
	if m.isMITM() {
		tagStyle := warning.Bold(true)
		status := good.Render("online")
		if m.targetMismatch {
			tagStyle = critical.Bold(true)
			status = critical.Bold(true).Render("MISMATCH")
		} else if !m.targetOnline {
			tagStyle = critical.Bold(true)
			status = critical.Render("OFFLINE")
		} else if m.targetSuspect {
			status = warning.Render("quiet")
		}
		if w >= 72 {
			name += "   " + tagStyle.Render("MITM") + " " + text.Render(clean(m.mitmTarget))
			if w >= 98 && m.hasTargetDevice && m.targetDevice.OSFamily != "" {
				name += dim.Render(fmt.Sprintf(" · %s %d%%", clean(m.targetDevice.OSFamily), m.targetDevice.Confidence))
			}
			name += dim.Render(" · ") + status
		} else {
			name += "   " + tagStyle.Render("MITM") + dim.Render(" · ") + status
		}
	} else if m.devices.Devices != nil {
		if w >= 76 {
			devWord := "devices"
			if len(m.devices.Devices) == 1 {
				devWord = "device"
			}
			badge := fmt.Sprintf("PASSIVE · %d %s", len(m.devices.Devices), devWord)
			if m.devices.IPOnly {
				badge += " · IP-only"
			} else if nFam := len(m.devices.Families); nFam > 0 {
				famWord := "families"
				if nFam == 1 {
					famWord = "family"
				}
				badge += fmt.Sprintf(" · %d %s", nFam, famWord)
			}
			name += "   " + accent.Render(badge)
		} else if w >= 60 {
			name += "   " + accent.Render(fmt.Sprintf("PASSIVE · %d dev", len(m.devices.Devices)))
		}
	}
	if m.dropped+m.rejected > 0 {
		name += warning.Render("  ! Loss [i]")
	}
	right := live + "  " + dim.Render(clock(m.elapsed))
	if w >= 55 {
		right = dim.Render(clean(m.interfaceName)) + "   " + right
	}
	var labels []string
	for i, spec := range m.modeTabs() {
		label, compact := spec.label, spec.compact
		if spec.kind == tabDevices && m.devices.Devices == nil {
			label, compact = "Traffic", "IPs"
		}
		t := label
		if w < 54 {
			t = compact
		}
		if spec.kind == tabAlerts && len(m.alerts) > 0 && w >= 60 {
			t += fmt.Sprintf(" (%d)", len(m.alerts))
		}
		if w >= 74 {
			t = fmt.Sprintf("%d %s", i+1, t)
		}
		if i == m.tab {
			t = accent.Bold(true).Underline(true).Render(t)
		} else {
			t = dim.Render(t)
		}
		labels = append(labels, t)
	}
	gap := "  "
	if w >= 74 {
		gap = "    "
	}
	return []string{split(name, right, w), rule(w), strings.Join(labels, gap)}
}

func (m AnalysisModel) qAction() string {
	if m.recording {
		return "back"
	}
	return "quit"
}

func (m AnalysisModel) footer(w int) string {
	if m.filtering {
		return split("/ "+clean(m.filter), "Enter apply  Esc clear", w)
	}
	spec := m.currentTab()
	hints := spec.hint
	if w < 75 {
		hints = spec.short
	}
	if spec.kind == tabDevices && !m.showDevices() {
		if m.devices.Devices != nil {
			hints = "s sort   a active   r devices"
			if w < 75 {
				hints = "s sort  r devs"
			}
		} else {
			hints = "s sort   a active"
			if w < 75 {
				hints = "s sort  a active"
			}
		}
	}
	if m.fullscreen {
		hints = "g graph   w span   m smooth   Esc back"
		if w < 75 {
			hints = "m smooth  Esc back"
		}
	}
	if spec.kind != tabOverview && spec.kind != tabAlerts {
		hints += "   Enter details"
	}
	if w >= 94 {
		hints = "Tab views   " + hints
	}
	if spec.kind != tabOverview && w >= 64 {
		hints += "   / filter"
	}
	if m.showDNS() {
		hints = "w span  s sort  r raw"
		if w >= 58 {
			hints += "  Enter details"
		}
		if w >= 72 {
			hints += "  f expand  / find"
		}
		if w >= 95 {
			hints += "  d reverse  l local"
		}
		if m.fullscreen {
			hints = "Esc back  s sort  Enter details"
		}
	}
	end := "? help   q " + m.qAction()
	if w >= 76 && lipgloss.Width(hints)+32 <= w {
		end = "Space pause   " + end
	}
	if m.filter != "" {
		hints = "Esc clear filter"
	}
	if m.frozen {
		end = strings.Replace(end, "Space pause", "Space live", 1)
	}
	return split(dim.Render(hints), dim.Render(end), w)
}

func (m AnalysisModel) modal() string {
	body := m.snapshot
	switch m.overlay {
	case "Keyboard shortcuts":
		body = strings.Join([]string{
			"1–5 / Tab / ← →   Change view",
			"Space             Freeze or resume display",
			"g / w             Graph / time span",
			"Domains           w span · s sort · f expand",
			"f / m             Expand / smooth graph",
			"↑ ↓ / PgUp PgDn   Select / page",
			"Enter             Details or expand group",
			"/                 Filter · Esc clears",
			"s / r             Devices sort / raw IPs (passive)",
			"s / a             Traffic sort / active only",
			"o                 Show other ports",
			"r / d / l         Raw / reverse / local DNS",
			"i / q             Session / " + m.qAction(),
		}, "\n")
	case "Session":
		body = fmt.Sprintf("Interface     %s\nElapsed       %s\nTransferred   %s\nPackets       %d\nAll frames    %s\nParse errors  %d\nAnalysis drops %d", clean(m.interfaceName), clock(m.elapsed), humanBytes(m.totalBytes), m.totalPackets, rate(m.metrics.GlobalBps), m.rejected, m.dropped)
		if m.isMITM() {
			status := "online"
			if m.targetMismatch {
				status = "identity mismatch (paused)"
			} else if !m.targetOnline {
				status = "offline"
			} else if m.targetSuspect {
				status = "quiet"
			}
			// Rate must include learned IPv6 addresses, not just IPBps[target],
			// which is IPv4-only.
			body += fmt.Sprintf("\nMITM          %s · %s\nIdle          %s\nRate          %s\nIPv6 NDP      %s",
				m.mitmTarget, status, m.targetIdle.Truncate(time.Second),
				rate(m.metrics.DownloadBps+m.metrics.UploadBps), ipv6StatusText(m.ipv6Active, m.ipv6Count))
			if m.hasTargetDevice {
				d := m.targetDevice
				if d.MAC != "" {
					mac := d.MAC
					if d.RandomizedMAC {
						mac += " (randomized)"
					}
					body += "\nTarget MAC    " + mac
				}
				if d.OSFamily != "" {
					body += fmt.Sprintf("\nOS profile    %s (%d%%)", clean(d.OSFamily), d.Confidence)
				}
				if len(d.Evidence) > 0 {
					body += "\nEvidence      " + clean(strings.Join(d.Evidence, ", "))
				}
				if d.JA4 != "" {
					body += "\nJA4           " + clean(d.JA4)
				}
				if d.VendorClass != "" {
					body += "\nDHCP class    " + clean(d.VendorClass)
				}
			}
		} else if m.devices.Devices != nil {
			body += fmt.Sprintf("\nDevices       %d observed (%d families)", len(m.devices.Devices), len(m.devices.Families))
			if m.devices.IPOnly {
				body += "\nIdentity      IP-only (no link layer)"
			}
		}
	}
	width := min(m.width-4, 80)
	content := text.Width(width).MaxHeight(m.height - 4).Render(body)
	box := accent.Bold(true).Render(m.overlay) + "\n" + rule(width) + "\n" + content + "\n" + dim.Render("Esc back")
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m AnalysisModel) View() string {
	if m.quitting {
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, "Save Session Report?\n[y] Yes  [n] No  [Esc] Return")
	}
	if m.width < 48 || m.height < 15 {
		return "Enlarge to 48×15 · q " + m.qAction()
	}
	if m.overlay != "" {
		return m.modal()
	}
	w := m.contentWidth()
	lines := m.header(w)
	if m.fullscreen {
		lines = lines[:1]
	}
	if m.height >= 22 {
		lines = append(lines, "")
	}
	height := m.height - len(lines) - 2
	if m.currentTab().kind == tabOverview {
		lines = append(lines, m.overview(w, height)...)
	} else {
		lines = append(lines, m.tableView(w, height)...)
	}
	lines = lines[:min(len(lines), m.height-2)]
	for len(lines) < m.height-2 {
		lines = append(lines, "")
	}
	lines = append(lines, rule(w), m.footer(w))
	for i, line := range lines {
		lines[i] = "  " + clip(line, w)
	}
	return strings.Join(lines, "\n")
}
