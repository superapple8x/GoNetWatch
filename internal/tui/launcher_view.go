package tui

import (
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

func frame(lines []string, footer string, w, width, height int) string {
	lines = lines[:min(len(lines), height-2)]
	lines = append(lines, rule(w), dim.Render(footer))
	for i := range lines {
		// Center the panel as a unit, keeping every row on the same left edge.
		lines[i] = pad(lines[i], w)
	}
	return lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, strings.Join(lines, "\n"))
}

func navigation(names []string, active, w int) string {
	gap := 2
	if w < 58 {
		gap = 1
	}
	var parts []string
	for i, name := range names {
		label := fmt.Sprintf("%d %s", i+1, name)
		if w >= 72 {
			label = fmt.Sprintf("[%d] %s", i+1, name)
		}
		if i == active {
			label = accent.Bold(true).Underline(true).Render("▸" + label)
		} else {
			label = dim.Render(label)
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, strings.Repeat(" ", gap))
}

func (a *launcher) View() string {
	if a.width < 38 || a.height < 11 {
		return "Enlarge to 38×11 or press q."
	}
	w := min(92, a.width-6)
	if a.live.picker {
		return a.live.pickerView(min(64, w))
	}
	names := []string{"Live Monitor", "Record", "History", "Export", "Settings"}
	if w < 72 {
		names = []string{"Live", "Record", "History", "Export", "Settings"}
	}
	if w < 52 {
		names = []string{"Live", "Rec", "Hist", "Exp", "Set"}
	}
	if w < 34 {
		names = []string{"Live", "Rec", "Log", "Out", "Set"}
	}
	title := "Network Monitor"
	tab := a.tab
	if a.review != nil {
		title = "Session review"
		names = []string{"Overview", "Protocols", "Incidents", "Health"}
		if w < 50 {
			names = []string{"Home", "Proto", "Events", "Health"}
		}
		if w < 34 {
			names = []string{"Home", "Mix", "Events", "Loss"}
		}
		tab = a.review.page
	}
	lines := []string{split(text.Bold(true).Render("GoNetWatch"), dim.Render(title), w), navigation(names, tab, w), rule(w)}
	if a.setupOnly {
		lines[1] = accent.Render("Settings")
	}
	if a.height >= 21 {
		lines = append(lines, "")
	}
	notice := a.notice
	style := good
	if a.failed {
		style = critical
	}
	if a.busy != "" {
		notice = a.busy
		style = accent
	}
	if a.tab == livePage {
		if a.live.missing != "" && notice == "" {
			notice = "Unavailable: " + a.live.missing
			style = warning
		}
		if a.live.scanning {
			notice = "Scanning… Esc cancels"
			style = warning
		}
		if a.live.err != "" {
			notice = a.live.err
			style = critical
		}
	}
	h := min(a.height, 28) - len(lines) - 2
	if notice != "" {
		h--
	}
	body, footer := a.content(w, h)
	body = body[:min(len(body), h)]
	lines = append(lines, body...)
	lines = append(lines, make([]string, h-len(body))...)
	if notice != "" {
		lines = append(lines, style.Render(clean(notice)))
	}
	return frame(lines, footer, w, a.width, a.height)
}

func (a *launcher) content(w, h int) ([]string, string) {
	switch {
	case a.help:
		return a.helpLines(), "Any key to return"
	case a.editor != nil:
		e := a.editor
		v := []rune(e.value)
		if len(v) > w {
			v = v[len(v)-w:]
		}
		for len(v) > 0 && lipgloss.Width(string(v)) > w-3 {
			v = v[1:]
		}
		return []string{text.Bold(true).Render(e.label), accent.Render("› " + string(v) + "▏")}, "Enter Apply  Esc Cancel  ^U Clear"
	case a.history.confirm != 0:
		return []string{critical.Render(fmt.Sprintf("Delete session #%d?", a.history.confirm)), "Its samples and alerts will be removed."}, "y Delete permanently    n Cancel"
	case a.completed != nil:
		s := a.completed
		return []string{good.Bold(true).Render(fmt.Sprintf("✓ Session #%d saved", s.ID)), fmt.Sprintf("%s · %s · %d packets", clock(s.End.Sub(s.Start)), humanBytes(s.Bytes), s.Packets), fmt.Sprintf("%s · %d alerts", historyStatus(*s), s.AlertCount), "[1] Review session   [2] Export", "[3] Record again     [4] Live"}, "Enter Review    Esc Back to Record"
	case a.review != nil:
		footer := "Tab Views  ←→ Pan  +/- Zoom  ↑↓ Scroll  e Export  Esc Back"
		if w < 60 {
			footer = "Tab  ←→  +/-  e Export  Esc Back"
		}
		return a.review.lines(w, h), footer
	case a.tab == historyPage:
		footer := "Tab Views  ↑↓ Select  Enter Review  e Export  / Search  s Sort  ? Help"
		if w < 70 {
			footer = "Tab  ↑↓  Enter Review  e Export  ?"
		}
		return a.historyLines(w, h), footer
	default:
		action := []string{"Start", "Record", "", "Export", "Save"}[a.tab]
		footer := "Tab Views   ↑↓ Select   ←→ Change   Enter " + action + "   ? Help   q Quit"
		if w < 66 {
			footer = "Tab  ↑↓  ←→  Enter " + action + "  ?  q"
		}
		if a.tab == settingsPage {
			footer = "Tab Views  ↑↓ Select  ←→ Change  e Edit  Ctrl+S Save  ? Help"
			if w < 62 || a.setupOnly {
				footer = "↑↓  ←→  e Edit  Ctrl+S Save  ?"
			}
		}
		if a.tab == livePage && (a.live.selected == fTarget || a.live.selected == fGateway) {
			footer = "Type IP   Ctrl+U Clear   Tab Views    Enter Start"
		}
		if a.tab != livePage {
			rows := a.form()
			if i := a.fields[a.tab]; i < len(rows) && rows[i].apply != nil && rows[i].step == nil {
				footer = "Enter Edit   ↑↓ Select   Tab Views   ? Help"
			}
		}
		return a.formLines(w, h), footer
	}
}

func (a *launcher) formLines(w, h int) []string {
	var rows []choice
	index := a.fields[a.tab]
	if a.tab == livePage {
		for i, f := range a.live.fields() {
			v := a.live.value(f)
			if f == a.live.selected {
				index = i
				if f == fTarget || f == fGateway {
					v += "▏"
				}
			}
			rows = append(rows, choice{label: setupLabels[f], value: v})
		}
	} else {
		rows = a.form()
	}
	if len(rows) == 0 {
		return emptyHistory()
	}
	index = min(index, len(rows)-1)
	var lines []string
	if h >= len(rows)+5 {
		title := []string{"Live Monitor", "Record Session", "", "Export Report", "Settings"}[a.tab]
		lines = append(lines, text.Bold(true).Render(title), dim.Render([]string{
			"Watch traffic and capture health in real time.",
			"Record a passive session to SQLite, with or without a time limit.",
			"", "Generate a report from a saved session.",
			"Choose a category with ← →. Save preferences with Ctrl+S.",
		}[a.tab]), "")
	}
	first := max(0, index-h+1)
	labelWidth := min(34, max(21, w*2/5))
	for i := first; i < len(rows) && len(lines) < h; i++ {
		c := rows[i]
		v := clean(c.value)
		if v == "" {
			v = "—"
		}
		if c.label == "Filename" && c.value == "" {
			v = "Auto · unique name"
		}
		if c.label == "Database path" && c.value == "" {
			v = "Default"
		}
		if c.step != nil || a.tab == livePage {
			v = "‹ " + clip(v, w-labelWidth-6) + " ›"
		}
		row := pad(c.label, labelWidth) + v
		if i == index {
			lines = append(lines, accent.Bold(true).Render("▸ "+row))
		} else {
			lines = append(lines, "  "+row)
		}
	}
	if h-len(lines) >= 2 {
		if h-len(lines) >= 5 {
			lines = append(lines, "")
		}
		lines = append(lines, rule(w))
		lines = append(lines, a.detail()...)
	}
	return lines
}

func (a *launcher) detail() []string {
	switch a.tab {
	case livePage:
		d := a.live.devices[a.live.index]
		lines := []string{a.live.description()}
		if a.live.selected != fInterface {
			lines = append(lines, clean(d.name+" · "+d.detail))
		}
		if d.mac != "" {
			lines = append(lines, dim.Render("MAC  "+d.mac))
		}
		return lines
	case recordPage:
		d, err := a.rec.length()
		expected := "Until manually stopped"
		if err != nil {
			expected = err.Error()
		} else if d > 0 {
			expected = fmt.Sprintf("%d expected samples", 1+(d-1)/time.Second)
		}
		db, _ := a.database()
		return []string{expected + " · 1 s resolution", fmt.Sprintf("Retention: %d days", a.live.settings.Storage.RetentionDays), dim.Render(clean(db))}
	case exportPage:
		desc := map[string]string{"html": "Charts, traffic, health and incidents", "csv": "One row per recorded interval", "json": "Session summary, samples and alerts"}
		return []string{strings.ToUpper(a.export.format) + " · " + desc[a.export.format], "Leave Filename blank for a unique file.", "Existing files are never overwritten."}
	default:
		if a.category == 5 {
			version := "development"
			if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
				version = info.Main.Version
			}
			return []string{"GoNetWatch " + version, "GNU GPL-2.0-only", "github.com/superapple8x/GoNetWatch"}
		}
		if a.category == 2 {
			path, _ := a.prefs.Database()
			if a.override != "" {
				path = a.override + " (CLI override)"
			}
			return []string{clean(path), "Blank path restores the default. Changes do not move old sessions."}
		}
		return []string{categories[a.category] + " preferences", dim.Render(clean(a.path))}
	}
}

func (a *launcher) helpLines() []string {
	if a.review != nil {
		return []string{"Tab / Shift+Tab · change review section", "← → · pan    + / - · zoom", "↑ ↓ · scroll    e · export", "Esc · back"}
	}
	lines := [][]string{
		{"Enter · start with the displayed options", "Ctrl+S · save live preferences", "q on dashboard · finish monitoring"},
		{"Choose Custom to enter a duration (e.g. 45s).", "e · edit    Enter · start from a selector", "d · dashboard    s · stop and save"},
		{"Enter · review    e · export    d · delete", "/ · search ID or interface   Esc · clear", "← → · period   s · sort   r · refresh", "PgUp / PgDown · page   ! · incomplete"},
		{"← → · choose session or format", "e · edit directory or filename", "Enter on Session or Format · export", "r · refresh sessions"},
		{"← → · category or value   ↑ ↓ · field", "e · edit number/path   Ctrl+S · save", "Esc · return to category"},
	}[a.tab]
	return append(lines, "Tab / Shift+Tab or 1–5 · switch views", "q · quit")
}
