package tui

import (
	"fmt"
	"gonetwatch/internal/analysis"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// Max-pool the last ten seconds to retain short bursts in a small space.
func spark(history []analysis.Sample, width int, metric func(analysis.Sample) float64) string {
	const count = 10 * analysis.SamplesPerSecond
	history = history[max(0, len(history)-count):]
	bins := make([]float64, width)
	peak := 0.0
	for i, s := range history {
		j := (count - len(history) + i) * width / count
		bins[j] = max(bins[j], metric(s))
		peak = max(peak, bins[j])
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

func (m AnalysisModel) headline(w int, showTrend bool) []string {
	mt := m.metrics
	labels := []string{"Download", "Upload", "Packets/s", "Transferred"}
	values := []string{rate(mt.DownloadBps), rate(mt.UploadBps), fmt.Sprintf("%.1f", mt.GlobalPps), humanBytes(m.totalBytes)}
	colors := []lipgloss.Style{down, up, text, text}
	trends := []func(analysis.Sample) float64{
		func(s analysis.Sample) float64 { return s.Download },
		func(s analysis.Sample) float64 { return s.Upload },
		func(s analysis.Sample) float64 { return s.PPS },
	}
	width := w / 4
	if width < 14 {
		labels = []string{"Down", "Up", "PPS", "Total"}
	}
	lines := []string{"", ""}
	if showTrend {
		lines = append(lines, "")
	}
	for i, label := range labels {
		lines[0] += dim.Render(pad(label, width))
		lines[1] += colors[i].Bold(true).Render(pad(values[i], width))
		if showTrend && i < len(trends) {
			lines[2] += pad(dim.Render(spark(mt.History, min(18, width-2), trends[i])), width)
		}
	}
	return lines
}

func (m AnalysisModel) mitmTargetStrip(w int, compact bool) []string {
	targetLabel := clean(m.mitmTarget)
	macPart := ""
	if m.hasTargetDevice {
		if m.targetDevice.Hostname != "" {
			targetLabel = clean(m.targetDevice.Hostname) + " · " + clean(m.mitmTarget)
		}
		if m.targetDevice.MAC != "" {
			macPart = " (" + m.targetDevice.MAC
			if m.targetDevice.RandomizedMAC {
				macPart += " · rand"
			}
			macPart += ")"
		}
	}
	guard := good.Render("MAC verified")
	if m.targetMismatch {
		guard = critical.Bold(true).Render("MISMATCH — PAUSED")
	} else if !m.targetOnline {
		guard = warning.Render("paused (offline)")
	}
	line1 := split(
		dim.Render("Target  ")+text.Bold(true).Render(clip(targetLabel+macPart, max(16, w-28))),
		dim.Render("Guard  ")+guard,
		w,
	)
	if compact {
		return []string{line1, rule(w)}
	}
	profile := dim.Render("— (waiting for signature)")
	if m.hasTargetDevice && m.targetDevice.OSFamily != "" {
		ev := clean(strings.Join(m.targetDevice.Evidence, ", "))
		p := fmt.Sprintf("%s (%d%%", clean(m.targetDevice.OSFamily), m.targetDevice.Confidence)
		if ev != "" {
			p += " · " + ev
		}
		p += ")"
		if m.targetDevice.Conflict {
			profile = warning.Render(p)
		} else {
			profile = text.Render(p)
		}
	} else if m.hasTargetDevice && m.targetDevice.Client != "" {
		profile = text.Render(clean(m.targetDevice.Client) + " (TLS)")
	}
	ipv6 := dim.Render(ipv6StatusText(m.ipv6Active, m.ipv6Count))
	line2 := split(
		dim.Render("Profile ")+clip(profile, max(16, w-30)),
		dim.Render("IPv6   ")+ipv6,
		w,
	)
	return []string{line1, line2, rule(w)}
}

func (m AnalysisModel) passiveHeadline(w int, showSub bool) []string {
	mt := m.metrics
	devVal := fmt.Sprintf("%d on-link", len(m.devices.Devices))
	devSub := fmt.Sprintf("%d families", len(m.devices.Families))
	if m.devices.IPOnly {
		devSub = "IP-only"
	} else if m.devices.Conflicts > 0 {
		devSub = fmt.Sprintf("%d conflict", m.devices.Conflicts)
	} else if m.devices.Routers > 0 {
		devSub = fmt.Sprintf("%d router", m.devices.Routers)
	}

	fams := sortedFamilies(m.devices.Families)
	famVal := "—"
	famSub := "waiting"
	if len(fams) > 0 {
		famVal = fmt.Sprintf("%s %d", fams[0].name, fams[0].count)
		if len(fams) > 1 {
			famSub = fmt.Sprintf("%s %d", fams[1].name, fams[1].count)
			if len(fams) > 2 {
				famSub += fmt.Sprintf(" +%d", len(fams)-2)
			}
		} else {
			famSub = "1 family"
		}
	}

	trafVal := "↓ " + rate(mt.DownloadBps)
	trafSub := "↑ " + rate(mt.UploadBps)
	totVal := humanBytes(m.totalBytes)
	totSub := fmt.Sprintf("%.1f pps", mt.GlobalPps)
	if len(m.alerts) > 0 {
		totSub = fmt.Sprintf("%d alerts", len(m.alerts))
	}

	labels := []string{"Devices", "OS Families", "Traffic", "Transferred"}
	values := []string{devVal, famVal, trafVal, totVal}
	subs := []string{devSub, famSub, trafSub, totSub}
	colors := []lipgloss.Style{accent, text, down, text}
	width := w / 4
	if width < 14 {
		labels = []string{"Devs", "OS", "Rate", "Total"}
		values[0] = fmt.Sprintf("%d", len(m.devices.Devices))
		values[2] = rate(mt.DownloadBps)
	}
	lines := []string{"", ""}
	if showSub {
		lines = append(lines, "")
	}
	for i, label := range labels {
		lines[0] += dim.Render(pad(label, width))
		lines[1] += colors[i].Bold(true).Render(pad(values[i], width))
		if showSub {
			subStyle := dim
			if i == 0 && m.devices.Conflicts > 0 {
				subStyle = warning
			} else if i == 2 {
				subStyle = up
			}
			lines[2] += subStyle.Render(pad(subs[i], width))
		}
	}
	return lines
}

func alertSeverityTag(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return critical.Render("CRIT")
	case "info":
		return dim.Render("INFO")
	default:
		return warning.Render("WARN")
	}
}

func (m AnalysisModel) overview(w, h int) []string {
	if m.fullscreen {
		return m.chart(w, h-2)
	}
	var lines []string
	if m.isMITM() && h >= 17 {
		lines = append(lines, m.mitmTargetStrip(w, h < 20)...)
	}
	passiveRadar := !m.isMITM() && m.devices.Devices != nil
	if passiveRadar {
		lines = append(lines, m.passiveHeadline(w, h >= 17)...)
	} else {
		lines = append(lines, m.headline(w, h >= 17)...)
	}
	if h >= 16 {
		lines = append(lines, "")
	}
	chartHeight := min(10, max(3, (h-len(lines))/2-1))
	lines = append(lines, m.chart(w, chartHeight)...)
	if h >= 15 {
		lines = append(lines, "")
	}
	remaining := h - len(lines)
	if remaining < 2 {
		return lines
	}
	cols := w >= 68
	left := w
	if cols {
		left = w/2 - 2
	}
	title := "Top sources · sent"
	if passiveRadar {
		title = "Recently active devices"
	}
	if cols {
		title = pad(title, left+4) + "Protocol mix"
	}
	lines = append(lines, text.Bold(true).Render(title))
	if h >= 18 {
		sep := rule(left)
		if cols {
			sep += "    " + rule(w-left-4)
		}
		lines = append(lines, sep)
	}
	var protocols []string
	if cols {
		protocols = m.protocolLines(w - left - 4)
	}
	for i := range min(5, h-len(lines)) {
		source, proto := "", ""
		if passiveRadar {
			if i < len(m.devices.Devices) {
				d := m.devices.Devices[i]
				name := deviceDisplayName(d)
				if d.IsRouter {
					name += " [R]"
				}
				osLabel := clean(d.OSFamily)
				if osLabel == "" {
					osLabel = "—"
				}
				conf := "—"
				if d.OSFamily != "" || d.Confidence > 0 {
					conf = fmt.Sprintf("%d%%", d.Confidence)
				}
				nameW := min(16, max(10, left-22))
				osW := max(8, left-nameW-7)
				source = pad(name, nameW) + " " + pad(osLabel, osW) + fmt.Sprintf(" %4s", conf)
			} else if i == 0 {
				source = dim.Render("Waiting for devices")
			}
		} else {
			if i < len(m.topTalkers) {
				t := m.topTalkers[i]
				addressWidth := min(26, max(16, left-25))
				source = pad(shortAddress(t.IP, addressWidth), addressWidth) + fmt.Sprintf(" %10s", humanBytes(int64(t.Bytes)))
				if left >= 39 {
					share := float64(t.Bytes) / float64(max(1, m.topTalkers[0].Bytes))
					source += "  " + bar(share, min(14, left-addressWidth-13))
				}
			}
			if i == 0 && len(m.topTalkers) == 0 {
				source = dim.Render("Waiting for traffic")
			}
		}
		if cols && i < len(protocols) {
			proto = protocols[i]
		}
		if source == "" && proto == "" {
			break
		}
		if cols {
			source = pad(source, left+4) + proto
		}
		lines = append(lines, source)
	}
	if h-len(lines) >= 3 {
		lines = append(lines, "", text.Bold(true).Render("Recent events"))
		for i := len(m.alerts) - 1; i >= max(0, len(m.alerts)-3) && len(lines) < h; i-- {
			a := m.alerts[i]
			lines = append(lines, dim.Render(a.Timestamp.Format("15:04:05"))+"   "+alertSeverityTag(a.Severity)+"   "+clean(a.Message))
		}
		if len(lines) < h && m.stats != nil {
			lines = append(lines, dim.Render(m.stats.GetStartTime().Format(time.TimeOnly)+"   INFO   Monitoring started"))
		}
	}
	return lines
}
