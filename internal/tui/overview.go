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

func (m AnalysisModel) overview(w, h int) []string {
	if m.fullscreen {
		return m.chart(w, h-2)
	}
	lines := m.headline(w, h >= 17)
	if h >= 16 {
		lines = append(lines, "")
	}
	chartHeight := min(10, max(3, h/3-1))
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
			lines = append(lines, dim.Render(a.Timestamp.Format("15:04:05"))+"   "+warning.Render("WARN")+"   "+clean(a.Message))
		}
		if len(lines) < h && m.stats != nil {
			lines = append(lines, dim.Render(m.stats.GetStartTime().Format(time.TimeOnly)+"   INFO   Monitoring started"))
		}
	}
	return lines
}
