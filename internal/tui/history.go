package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gonetwatch/internal/storage"
)

var periods = []string{"All time", "Today", "24h", "7 days"}
var orders = []string{"Newest", "Oldest", "Duration", "Traffic"}

type browser struct {
	all, visible         []storage.Summary
	period, order, index int
	query                string
	confirm              int64
}

func (b *browser) filter() {
	var selected int64
	if b.index < len(b.visible) {
		selected = b.visible[b.index].ID
	}
	now := time.Now()
	var since time.Time
	switch b.period {
	case 1:
		since = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	case 2:
		since = now.Add(-24 * time.Hour)
	case 3:
		since = now.Add(-7 * 24 * time.Hour)
	}
	b.visible = b.visible[:0]
	q := strings.ToLower(b.query)
	for _, s := range b.all {
		if s.End.Before(since) {
			continue
		}
		if b.query != "" &&
			!strings.Contains(strings.ToLower(s.Interface), q) &&
			!strings.Contains(strings.ToLower(s.Target), q) &&
			!(q == "mitm" && s.Target != "") &&
			!(q == "passive" && s.Target == "") &&
			strconv.FormatInt(s.ID, 10) != strings.TrimPrefix(b.query, "#") {
			continue
		}
		b.visible = append(b.visible, s)
	}
	sort.SliceStable(b.visible, func(i, j int) bool {
		x, y := b.visible[i], b.visible[j]
		switch b.order {
		case 1:
			return x.Start.Before(y.Start)
		case 2:
			return x.End.Sub(x.Start) > y.End.Sub(y.Start)
		case 3:
			return x.Bytes > y.Bytes
		}
		return x.Start.After(y.Start)
	})
	b.index = 0
	for i, s := range b.visible {
		if s.ID == selected {
			b.index = i
			break
		}
	}
}

func (a *launcher) historyKey(k string) tea.Cmd {
	b := &a.history
	switch k {
	case "r":
		return a.refreshList()
	case "/":
		a.editor = &editor{label: "Search ID, interface or target", value: b.query, apply: func(v string) error { b.query = v; b.filter(); return nil }}
	case "esc":
		b.query = ""
		b.period = 0
		b.filter()
	case "left", "right":
		d := 1
		if k == "left" {
			d = -1
		}
		b.period = cycle(b.period, d, len(periods))
		b.filter()
	case "s":
		b.order = cycle(b.order, 1, len(orders))
		b.filter()
	}
	n := len(b.visible)
	if n == 0 {
		return nil
	}
	s := b.visible[b.index]
	switch k {
	case "up":
		b.index = max(0, b.index-1)
	case "down":
		b.index = min(n-1, b.index+1)
	case "pgup":
		b.index = max(0, b.index-max(1, a.height-13))
	case "pgdown":
		b.index = min(n-1, b.index+max(1, a.height-13))
	case "enter":
		return a.openReview(s.ID)
	case "e":
		return a.exportSession(s.ID)
	case "d", "delete":
		if s.Status == "running" {
			a.message("", fmt.Errorf("session #%d is running", s.ID))
		} else {
			b.confirm = s.ID
		}
	}
	return nil
}

func (a *launcher) confirmDelete(k string) tea.Cmd {
	id := a.history.confirm
	a.history.confirm = 0
	if k != "y" && k != "Y" {
		return nil
	}
	path, err := a.database()
	if err != nil {
		a.message("", err)
		return nil
	}
	a.busy = "Deleting…"
	return func() tea.Msg {
		db, err := storage.Open(path, true)
		if err != nil {
			return result{err: err}
		}
		defer db.Close()
		return result{deleted: id, err: db.Delete(id)}
	}
}

func (a *launcher) exportSession(id int64) tea.Cmd {
	a.review = nil
	a.export.id = id
	a.fields[exportPage] = 0
	return a.switchTab(exportPage)
}

func (a *launcher) openReview(id int64) tea.Cmd {
	path, err := a.database()
	if err != nil {
		a.message("", err)
		return nil
	}
	a.busy = "Opening session…"
	return func() tea.Msg {
		db, err := storage.Open(path, false)
		if err != nil {
			return result{err: err}
		}
		defer db.Close()
		s, err := db.Load(id)
		return result{snapshot: &s, err: err}
	}
}

func historyStatus(s storage.Summary) string {
	if s.Incomplete {
		return warning.Render(s.Status + " !")
	}
	if s.Status == "complete" {
		return good.Render(s.Status)
	}
	return warning.Render(s.Status)
}

func (a *launcher) historyLines(w, h int) []string {
	b := &a.history
	if len(b.all) == 0 {
		return emptyHistory()
	}
	lines := []string{fmt.Sprintf("‹ %s ›   %s   %d sessions  %s", periods[b.period], orders[b.order], len(b.visible), clean(b.query))}
	if len(b.visible) == 0 {
		return append(lines, "No matches. Esc clears the filter.")
	}
	wide := w >= 68
	header := "  ID     Interface   Size       Status"
	if w < 42 {
		header = "  ID    Device   " + pad("Size", min(11, w-24)) + "Status"
	}
	if wide {
		header = "  ID     Interface   Started       Duration    Size       Status"
	}
	lines = append(lines, dim.Render(header))
	s := b.visible[b.index]
	mode := "Passive"
	if s.Target != "" {
		mode = "MITM " + clean(s.Target)
	}
	detail := []string{rule(w), fmt.Sprintf("#%d · %s · %s · %s · %d packets · %d alerts", s.ID, mode, s.Start.Local().Format("Jan 02 15:04"), clock(s.End.Sub(s.Start)), s.Packets, s.AlertCount),
		fmt.Sprintf("Parse errors %d   Analysis drops %d   Missing intervals %d", s.ParseErrors, s.AnalysisDrops, s.MissingIntervals)}
	if h < 8 {
		detail = nil
	}
	count := max(1, h-len(lines)-len(detail))
	first := max(0, min(b.index-count/2, len(b.visible)-count))
	for i := first; i < min(first+count, len(b.visible)); i++ {
		x := b.visible[i]
		line := pad(fmt.Sprintf("#%d", x.ID), 7) + pad(clean(x.Interface), 12)
		if w < 42 {
			line = pad(fmt.Sprintf("#%d", x.ID), 6) + pad(clean(x.Interface), 9)
		}
		if wide {
			line += x.Start.Local().Format("Jan 02 15:04") + "  " + pad(clock(x.End.Sub(x.Start)), 12)
		}
		line += pad(humanBytes(x.Bytes), min(11, w-24))
		if i == b.index {
			line = accent.Bold(true).Render("▸ " + line)
		} else {
			line = "  " + line
		}
		lines = append(lines, line+historyStatus(x))
	}
	return append(lines, detail...)
}

func emptyHistory() []string {
	return []string{"No saved sessions yet.", "Start a recording or enable history in Live Monitor."}
}

type reviewModel struct {
	hasDNS                           bool
	baseline                         *dnsBaseline
	reviewWidth                      int
	sections                         [4][]string
	s                                *storage.Snapshot
	page, offset, start, span, total int
	down, up                         int64
	peak                             float64
}

func newReview(s *storage.Snapshot) *reviewModel {
	r := &reviewModel{s: s, total: max(1, int((s.End.Sub(s.Start)+time.Second-1)/time.Second))}
	r.span = r.total
	for _, v := range s.Intervals {
		if v.DNS != nil {
			r.hasDNS = true
		}
		r.down += v.Download
		r.up += v.Upload
		if v.DurationNS > 0 {
			r.peak = max(r.peak, float64(v.Bytes)*8e9/float64(v.DurationNS))
		}
	}
	return r
}

func (a *launcher) reviewKey(k string) tea.Cmd {
	r := a.review
	switch k {
	case "esc", "q":
		a.review = nil
		return a.switchTab(historyPage)
	case "e":
		return a.exportSession(r.s.ID)
	case "c":
		if r.page == 4 {
			a.pinDNS()
		}
	case "tab", "shift+tab", "1", "2", "3", "4", "5":
		if k == "5" && !r.hasDNS {
			return nil
		}
		switch k {
		case "tab":
			r.page = cycle(r.page, 1, r.pages())
		case "shift+tab":
			r.page = cycle(r.page, -1, r.pages())
		default:
			r.page = int(k[0] - '1')
		}
		r.offset = 0
	case "up":
		r.offset = max(0, r.offset-1)
	case "down":
		r.offset = max(0, min(r.offset+1, len(r.details())-1))
	case "+", "=", "-":
		if r.page == 4 {
			r.offset = 0
		}
		old := r.span
		if k == "-" {
			r.span = min(r.total, 2*old)
		} else {
			r.span = max(1, old/2)
		}
		r.start += (old - r.span) / 2
	case "left":
		if r.page == 4 {
			r.offset = 0
		}
		r.start -= max(1, r.span/4)
	case "right":
		if r.page == 4 {
			r.offset = 0
		}
		r.start += max(1, r.span/4)
	}
	r.start = max(0, min(r.start, r.total-r.span))
	return nil
}

func (r *reviewModel) details() []string {
	if r.page == 4 {
		return r.dnsLines(r.reviewWidth)
	}
	if cached := r.sections[r.page]; cached != nil {
		return cached
	}
	s := r.s
	var lines []string
	switch r.page {
	case 1:
		for _, p := range s.Protocols {
			lines = append(lines, fmt.Sprintf("%-12s %10d packets   %5.1f%%", clean(p.Protocol), p.Count, 100*float64(p.Count)/float64(max(1, s.Packets))))
		}
	case 2:
		for _, a := range s.Alerts {
			state := ""
			if a.Recovered != nil {
				state = " · recovered after " + a.Recovered.Sub(a.Timestamp).Round(time.Millisecond).String()
			} else if a.Threshold > 0 {
				state = " · no recovery recorded"
			}
			lines = append(lines, a.Timestamp.Local().Format("Jan 02 15:04:05")+"  "+a.Severity+state, "  "+clean(a.Message))
		}
	case 3:
		lines = []string{fmt.Sprintf("Recorded intervals    %d", len(s.Intervals)), fmt.Sprintf("Missing intervals     %d", s.MissingIntervals), fmt.Sprintf("Unplaced packets      %d", s.UnplacedPackets), fmt.Sprintf("Parse errors          %d", s.ParseErrors), fmt.Sprintf("Analysis drops        %d", s.AnalysisDrops), "Kernel loss           Unknown"}
	}
	if len(lines) == 0 {
		return []string{"No entries recorded."}
	}
	r.sections[r.page] = lines
	return lines
}

func (r *reviewModel) lines(w, h int) []string {
	s := r.s
	iface := clean(s.Interface)
	if s.Target != "" {
		iface += " · MITM " + clean(s.Target)
	}
	lines := []string{fmt.Sprintf("#%d  %s  %s  %s  %s", s.ID, iface, clock(s.End.Sub(s.Start)), humanBytes(s.Bytes), historyStatus(s.Summary))}
	if r.page != 0 {
		r.reviewWidth = w
		details := r.details()
		return append(lines, details[min(r.offset, len(details)):]...)
	}
	avg := float64(s.Bytes) * 8 / max(1e-9, s.End.Sub(s.Start).Seconds())
	lines = append(lines, fmt.Sprintf("↓ %s   ↑ %s   %d packets", humanBytes(r.down), humanBytes(r.up), s.Packets), "Peak "+rate(r.peak)+"    Average "+rate(avg))
	if len(s.Intervals) == 0 {
		return append(lines, "No recorded intervals.")
	}
	// Project capture seconds onto a fixed-width grid; gaps break the line.
	values := make([]float64, min(2*w, r.span))
	for i := range values {
		values[i] = -1
	}
	start := s.Start.Add(time.Duration(r.start) * time.Second)
	end := start.Add(time.Duration(r.span) * time.Second)
	first := sort.Search(len(s.Intervals), func(i int) bool { return !s.Intervals[i].Start.Before(start) })
	for _, v := range s.Intervals[first:] {
		if !v.Start.Before(end) {
			break
		}
		x := int(v.Start.Sub(start)/time.Second) * len(values) / r.span
		values[x] = max(values[x], float64(v.Bytes)*8e9/float64(max(1, v.DurationNS)))
	}
	height := max(1, min(12, h-5))
	chart := plot(values, w, height, max(1, r.peak))
	for y := range height {
		var row strings.Builder
		for _, cell := range chart[y*w : (y+1)*w] {
			row.WriteRune(0x2800 + rune(cell))
		}
		lines = append(lines, down.Render(row.String()))
	}
	if end.After(s.End) {
		end = s.End
	}
	return append(lines, split(start.Local().Format("Jan 02 15:04:05"), end.Local().Format("Jan 02 15:04:05"), w))
}
