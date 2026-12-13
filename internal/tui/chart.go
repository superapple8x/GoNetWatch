package tui

import (
	"fmt"
	"gonetwatch/internal/analysis"
	"math"
	"strings"
)

// Each Braille cell has two columns and four rows of dots.
var dots = [4][2]byte{{1, 8}, {2, 16}, {4, 32}, {64, 128}}

func plot(values []float64, width, height int, peak float64) []byte {
	grid := make([]byte, width*height)
	point := func(x, y int) { grid[y/4*width+x/2] |= dots[y%4][x%2] }
	var prevX, prevY int
	for i, v := range values {
		if v < 0 { // before the session
			continue
		}
		x := i * (width*2 - 1) / max(1, len(values)-1)
		y := int(math.Round((1 - v/peak) * float64(height*4-1)))
		if i == 0 || values[i-1] < 0 {
			point(x, y)
		} else {
			dx, dy := x-prevX, y-prevY
			n := max(dx, dy, -dy, 1)
			for j := 1; j <= n; j++ {
				point(prevX+dx*j/n, prevY+dy*j/n)
			}
		}
		prevX, prevY = x, y
	}
	return grid
}

func rate(v float64) string {
	for _, unit := range []string{"bps", "Kbps", "Mbps", "Gbps", "Tbps"} {
		if v < 1000 || unit == "Tbps" {
			return fmt.Sprintf("%.1f %s", v, unit)
		}
		v /= 1000
	}
	return ""
}

func smoothSeries(values []float64) {
	// Work backwards to leave previous samples intact for the trailing mean.
	for i := len(values) - 1; i >= 0 && values[i] >= 0; i-- {
		sum, n := 0.0, 0
		for j := i; j >= 0 && j > i-analysis.SamplesPerSecond && values[j] >= 0; j-- {
			sum += values[j]
			n++
		}
		values[i] = sum / float64(n)
	}
}

func (m AnalysisModel) chart(width, height int) []string {
	seconds := spans[m.span]
	count := seconds * analysis.SamplesPerSecond
	h := m.metrics.History
	h = h[max(0, len(h)-count):]
	a, b := make([]float64, count), make([]float64, count)
	for i := range a {
		j := i - count + len(h)
		a[i], b[i] = -1, -1
		if j < 0 {
			continue
		}
		switch m.graph {
		case 0:
			a[i], b[i] = h[j].Download, h[j].Upload
		case 1:
			a[i] = h[j].Total
		case 2:
			a[i] = h[j].PPS
		}
	}
	if m.smooth {
		smoothSeries(a)
		smoothSeries(b)
	}
	peak, sum, combinedPeak := 0.0, 0.0, 0.0
	for i, v := range a {
		if v < 0 {
			continue
		}
		peak = max(peak, v, b[i])
		sum += v + max(0, b[i])
		combinedPeak = max(combinedPeak, v+max(0, b[i]))
	}
	format := func(v float64) string {
		if m.graph != 2 {
			return rate(v)
		}
		if v >= 1e7 {
			return fmt.Sprintf("%.1e pps", v)
		}
		return fmt.Sprintf("%.0f pps", v)
	}
	title := []string{"Local traffic", "All frames", "Packet rate"}[m.graph]
	if m.graph == 0 && m.mitmTarget != "" {
		title = "Target traffic"
	}
	if m.smooth {
		title += " · 1s mean"
	}
	stats := fmt.Sprintf("Peak %s", format(combinedPeak))
	if m.graph == 0 {
		stats = down.Render("↓ Down") + "   " + up.Render("↑ Up")
		if width >= 72 {
			stats += "    Peak " + format(combinedPeak)
		}
	}
	if width >= 96 || (m.graph != 0 && width >= 70) {
		label := "Avg "
		if m.graph == 0 {
			label = "Avg combined "
		}
		stats = label + format(sum/float64(max(1, len(h)))) + "    " + stats
	}
	peak = max(1, peak)
	const axis = 13
	cols := width - axis
	left, right := plot(a, cols, height, peak), plot(b, cols, height, peak)
	lines := []string{split(text.Bold(true).Render(title), stats, width)}
	levels := 2
	if height >= 9 {
		levels = 4
	}
	for y := 0; y < height; y++ {
		label := ""
		for i := 0; i <= levels; i++ {
			if y == i*(height-1)/levels {
				label = format(peak * float64(height-1-y) / float64(height-1))
			}
		}
		if y == height-1 {
			label = "0"
		}
		var row strings.Builder
		row.WriteString(dim.Render(fmt.Sprintf("%11s │", label)))
		for x := 0; x < cols; x++ {
			i := y*cols + x
			cell := string(0x2800 + rune(left[i]|right[i]))
			switch {
			case left[i] != 0 && right[i] != 0:
				row.WriteString(dim.Render(cell))
			case left[i] != 0:
				row.WriteString(down.Render(cell))
			case right[i] != 0:
				row.WriteString(up.Render(cell))
			case label != "" && x%4 == 0:
				row.WriteString(grid.Render("·"))
			default:
				row.WriteByte(' ')
			}
		}
		lines = append(lines, row.String())
	}
	start := fmt.Sprintf("-%ds", seconds)
	end := "now"
	if m.frozen {
		end = "paused"
	}
	middle := fmt.Sprintf("-%ds", seconds/2)
	lines = append(lines, dim.Render(strings.Repeat(" ", axis)+pad(start, cols/2)+split(middle, end, cols-cols/2)))
	return lines
}
