package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
)

type dnsRange struct {
	analysis.DNSHistory
	duration time.Duration
	seconds  int
}

type dnsBaseline struct {
	id          int64
	start, span int
	sample      dnsRange
}

func (r *reviewModel) pages() int {
	if r.hasDNS {
		return 5
	}
	return 4
}

// Aggregate only recorded intervals. Use actual durations for partial seconds
// and weight latency and error rates by matches and replies respectively.
func (r *reviewModel) dnsRange(width int) (dnsRange, []dnsRange) {
	var total dnsRange
	bins := make([]dnsRange, min(width, r.span))
	start := r.s.Start.Add(time.Duration(r.start) * time.Second)
	rows := r.s.Intervals
	first := sort.Search(len(rows), func(i int) bool { return !rows[i].Start.Before(start) })
	for _, v := range rows[first:] {
		i := int(v.Start.Sub(start) / time.Second)
		if i >= r.span {
			break
		}
		if v.DNS == nil || v.DurationNS <= 0 {
			continue
		}
		for _, dst := range []*dnsRange{&total, &bins[i*len(bins)/r.span]} {
			dst.Add(*v.DNS)
			dst.duration += time.Duration(v.DurationNS)
			dst.seconds++
		}
	}
	total.Partial = total.Partial || total.seconds < r.span || r.s.Incomplete
	return total, bins
}

func (v dnsRange) metric(i int) float64 {
	switch i {
	case 0:
		if v.duration > 0 {
			return float64(v.Queries) / v.duration.Seconds()
		}
	case 1:
		if v.Samples > 0 {
			return float64(v.RTT) / float64(time.Millisecond) / float64(v.Samples)
		}
	case 2:
		if v.Responses > 0 {
			return 100 * float64(v.Errors) / float64(v.Responses)
		}
	}
	return -1
}

func (v dnsRange) value(i int) string {
	n := v.metric(i)
	if n < 0 {
		return "—"
	}
	return fmt.Sprintf([]string{"%.2f", "%.2fms", "%.1f%%"}[i], n)
}

func historySpark(bins []dnsRange, metric int) string {
	var peak float64
	for _, b := range bins {
		peak = max(peak, b.metric(metric))
	}
	var s strings.Builder
	for _, b := range bins {
		v := b.metric(metric)
		switch {
		case b.seconds == 0:
			s.WriteRune('×')
		case v < 0:
			s.WriteRune(' ')
		case v == 0:
			s.WriteRune('·')
		default:
			s.WriteRune('▁' + rune(7*v/peak))
		}
	}
	return s.String()
}

func (a *launcher) pinDNS() {
	r := a.review
	if a.dnsPin != nil && a.dnsPin.id == r.s.ID && a.dnsPin.start == r.start && a.dnsPin.span == r.span {
		a.dnsPin = nil
	} else {
		sample, _ := r.dnsRange(1)
		if sample.seconds == 0 {
			return
		}
		a.dnsPin = &dnsBaseline{r.s.ID, r.start, r.span, sample}
	}
	r.baseline = a.dnsPin
	r.offset = 0
}

func (r *reviewModel) dnsLines(w int) []string {
	v, bins := r.dnsRange(max(1, w-24))
	start := r.s.Start.Add(time.Duration(r.start) * time.Second)
	end := start.Add(time.Duration(r.span) * time.Second)
	if end.After(r.s.End) {
		end = r.s.End
	}
	title := start.Local().Format("15:04:05") + " – " + end.Local().Format("15:04:05")
	if v.Partial {
		title += warning.Render("  Partial")
	}
	lines := []string{title}
	if v.seconds == 0 {
		return append(lines, "No DNS samples in this range.")
	}
	lines = append(lines, fmt.Sprintf("Queries %d   Replies %d", v.Queries, v.Responses))
	labels := []string{"Queries/s", "Avg RTT", "Errors"}
	for i, label := range labels {
		lines = append(lines, fmt.Sprintf("%-10s %10s  ", label, v.value(i))+down.Render(historySpark(bins, i)))
	}
	if b := r.baseline; b != nil {
		label := fmt.Sprintf("Baseline #%d · +%ds · %ds", b.id, b.start, b.span)
		if b.sample.Partial {
			label += " !"
		}
		lines = append(lines, rule(w), accent.Render(label), fmt.Sprintf("%-10s %10s %10s", "Metric", "Current", "Baseline"))
		for i, name := range labels {
			lines = append(lines, fmt.Sprintf("%-10s %10s %10s", name, v.value(i), b.sample.value(i)))
		}
	}
	lines = append(lines, rule(w), fmt.Sprintf("RTT samples %d   Errors %d", v.Samples, v.Errors),
		fmt.Sprintf("Unanswered %d   Skipped %d", v.Unanswered, v.Skipped),
		fmt.Sprintf("Intervals %d/%d", v.seconds, r.span),
		dim.Render("× gap   · zero   blank unavailable"))
	return lines
}
