package tui

import (
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"gonetwatch/internal/discovery"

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
	if a.mitm.picker {
		return a.pickerFrame(w)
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
		if a.review.hasDNS {
			names = append(names, "DNS")
			if w < 55 {
				names = []string{"Home", "Mix", "Events", "Loss", "DNS"}
			}
			if w < 38 {
				names = []string{"Top", "Mix", "Log", "Gap", "DNS"}
			}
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
	if a.tab == livePage && a.live.missing != "" && notice == "" {
		notice = "Unavailable: " + a.live.missing
		style = warning
	}
	if (a.tab == livePage || a.tab == recordPage) && a.mitm.scanning {
		notice = fmt.Sprintf("Scanning %s… Esc cancels", clean(a.mitm.scanIface))
		style = warning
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

type pickerCols struct {
	nameW, ipW, osW, macW, statusW int
	showOS, showMAC, showStatus    bool
	ipFirst                        bool
}

func pickerLayout(w int) pickerCols {
	rowW := max(1, w-2)
	switch {
	case w >= 86:
		return pickerCols{
			nameW:      max(12, rowW-62),
			ipW:        15,
			osW:        12,
			macW:       17,
			statusW:    10,
			showOS:     true,
			showMAC:    true,
			showStatus: true,
		}
	case w >= 64:
		return pickerCols{
			nameW:      max(12, rowW-43),
			ipW:        15,
			osW:        12,
			statusW:    10,
			showOS:     true,
			showStatus: true,
		}
	case w >= 46:
		return pickerCols{
			nameW:      max(10, rowW-27),
			ipW:        15,
			statusW:    8,
			showStatus: true,
		}
	default:
		return pickerCols{
			ipW:     15,
			nameW:   max(4, rowW-17),
			ipFirst: true,
		}
	}
}

func pickerHeading(lay pickerCols) string {
	if lay.ipFirst {
		return pad("IP", lay.ipW) + "  " + pad("Device", lay.nameW)
	}
	parts := []string{pad("Device", lay.nameW), pad("IP", lay.ipW)}
	if lay.showOS {
		parts = append(parts, pad("OS", lay.osW))
	}
	if lay.showMAC {
		parts = append(parts, pad("MAC", lay.macW))
	}
	if lay.showStatus {
		parts = append(parts, pad("Status", lay.statusW))
	}
	return strings.Join(parts, "  ")
}

func formatPickerRow(host discovery.Host, lay pickerCols, selected, isGW, isTarget bool) string {
	ip := host.IP.String()
	name := clean(host.Name)
	osLabel := clean(host.Hint)
	mac := host.MAC.String()
	if mac == "" {
		mac = "—"
	}
	nameDisp := name
	if nameDisp == "" {
		nameDisp = "—"
	}
	osDisp := osLabel
	if osDisp == "" {
		osDisp = "—"
	}

	status := ""
	statusStyle := dim
	switch {
	case isGW:
		status = "gateway"
		statusStyle = dim
	case isTarget:
		status = "● target"
		statusStyle = good
	case host.Conflict:
		status = "⚠ conflict"
		if lay.statusW < 10 {
			status = "⚠ dup"
		}
		statusStyle = warning
	}

	prefix := "  "
	if selected {
		prefix = "▸ "
	}

	if lay.ipFirst {
		plain := pad(ip, lay.ipW) + "  " + pad(nameDisp, lay.nameW)
		if isGW {
			return dim.Render(prefix + plain)
		}
		if selected {
			return accent.Bold(true).Render(prefix + plain)
		}
		nameCell := pad(nameDisp, lay.nameW)
		if name == "" {
			nameCell = dim.Render(nameCell)
		}
		return prefix + pad(ip, lay.ipW) + "  " + nameCell
	}

	if isGW || selected {
		parts := []string{pad(nameDisp, lay.nameW), pad(ip, lay.ipW)}
		if lay.showOS {
			parts = append(parts, pad(osDisp, lay.osW))
		}
		if lay.showMAC {
			parts = append(parts, pad(mac, lay.macW))
		}
		main := strings.Join(parts, "  ")
		if isGW {
			if lay.showStatus {
				main += "  " + pad(status, lay.statusW)
			}
			return dim.Render(prefix + main)
		}
		line := accent.Bold(true).Render(prefix + main)
		if lay.showStatus && status != "" {
			line += "  " + statusStyle.Render(pad(status, lay.statusW))
		}
		return line
	}

	nameCell := pad(nameDisp, lay.nameW)
	if name == "" {
		nameCell = dim.Render(nameCell)
	}
	parts := []string{nameCell, pad(ip, lay.ipW)}
	if lay.showOS {
		osCell := pad(osDisp, lay.osW)
		if osLabel == "" {
			osCell = dim.Render(osCell)
		}
		parts = append(parts, osCell)
	}
	if lay.showMAC {
		parts = append(parts, dim.Render(pad(mac, lay.macW)))
	}
	if lay.showStatus && status != "" {
		parts = append(parts, statusStyle.Render(pad(status, lay.statusW)))
	}
	return prefix + strings.Join(parts, "  ")
}

func pickerDetailLine(host discovery.Host, isGW, isTarget bool, w int) string {
	name := clean(host.Name)
	if name == "" {
		name = "Unnamed"
	}
	parts := []string{name, host.IP.String()}
	if mac := host.MAC.String(); mac != "" {
		parts = append(parts, mac)
	}
	if osLabel := clean(host.Hint); osLabel != "" {
		parts = append(parts, osLabel)
	}
	switch {
	case isGW:
		parts = append(parts, "gateway (excluded)")
	case isTarget:
		parts = append(parts, "current target")
	case host.Conflict:
		parts = append(parts, "MAC conflict")
	}
	label := "Selected  "
	if w < 46 {
		label = "Host  "
	}
	return dim.Render(label) + clip(strings.Join(parts, " · "), max(1, w-len(label)))
}

func (a *launcher) pickerFrame(w int) string {
	all := a.mitm.hosts(a.mitm.pickerIface)
	gw := a.live.settings.Gateway
	target := a.live.settings.Target
	gwText := "Gateway not detected"
	if gw != "" {
		gwText = "Gateway " + clean(gw)
	}
	named := 0
	for _, h := range all {
		if clean(h.Name) != "" {
			named++
		}
	}
	subText := fmt.Sprintf("%s · %d devices", clean(a.mitm.pickerIface), len(all))
	if named > 0 {
		withNamed := fmt.Sprintf("%s · %d named", subText, named)
		if lipgloss.Width(withNamed) <= w {
			subText = withNamed
		}
	}
	if withGW := subText + " · " + gwText; lipgloss.Width(withGW) <= w {
		subText = withGW
	}
	if a.mitm.resolvingNames {
		resolvingTag := " · resolving names…"
		if named == len(all) {
			resolvingTag = " · resolving OS…"
		}
		if withResolving := subText + resolvingTag; lipgloss.Width(withResolving) <= w {
			subText = withResolving
		}
	}
	sub := dim.Render(clip(subText, w))
	if a.mitm.scanning {
		sub = warning.Render(clip(fmt.Sprintf("Rescanning %s… Esc cancels", clean(a.mitm.pickerIface)), w))
	}
	lines := []string{
		split(text.Bold(true).Render("GoNetWatch"), dim.Render("Select MITM Target"), w),
		sub,
		rule(w),
	}
	if a.height >= 21 {
		lines = append(lines, "")
	}
	notice := a.mitm.pickerNotice
	style := critical
	if notice == "Rescan cancelled." {
		style = warning
	}
	ordered := a.mitm.orderedHosts(target, gw)
	h, avail, showDetail := a.mitm.pickerViewport(a.height, len(ordered))

	var body []string
	if a.mitm.pickerFiltering {
		body = append(body, accent.Render("/ "+clip(clean(a.mitm.pickerFilter), max(1, w-3))+"▏"))
	} else if a.mitm.pickerFilter != "" {
		body = append(body, dim.Render(clip("Filter: "+clean(a.mitm.pickerFilter)+"   (Esc clears)", w)))
	}
	var detailLines []string
	if len(ordered) == 0 {
		body = append(body, dim.Render("No matching devices. Esc clears filter."))
	} else {
		lay := pickerLayout(w)
		body = append(body, dim.Render("  "+pickerHeading(lay)))
		idx := min(max(a.mitm.pickerIndex, 0), len(ordered)-1)
		off := min(idx, max(a.mitm.pickerOff, 0), max(0, len(ordered)-avail))
		if idx >= off+avail {
			off = idx - avail + 1
		}
		end := min(off+avail, len(ordered))
		for i := off; i < end; i++ {
			host := ordered[i]
			ip := host.IP.String()
			isGW := gw != "" && ip == gw
			isTarget := target != "" && ip == target
			body = append(body, formatPickerRow(host, lay, i == idx, isGW, isTarget))
		}
		if len(ordered) > avail {
			body = append(body, dim.Render(fmt.Sprintf("  %d/%d · ↑↓ scroll", idx+1, len(ordered))))
		}
		if showDetail {
			sel := ordered[idx]
			selIP := sel.IP.String()
			detailLines = []string{
				rule(w),
				pickerDetailLine(sel, gw != "" && selIP == gw, target != "" && selIP == target, w),
			}
		}
	}
	if len(detailLines) > 0 {
		maxRows := max(0, h-len(detailLines))
		body = body[:min(len(body), maxRows)]
		body = append(body, make([]string, maxRows-len(body))...)
		body = append(body, detailLines...)
	} else {
		body = body[:min(len(body), h)]
		body = append(body, make([]string, h-len(body))...)
	}
	lines = append(lines, body...)
	if notice != "" {
		lines = append(lines, style.Render(clip(clean(notice), w)))
	}
	sortLbl := pickerSortLabel(a.mitm.pickerSort)
	footer := fmt.Sprintf("↑↓ Select   Enter Use target   / Filter   s Sort: %s   r Rescan   Esc Back", sortLbl)
	if w < 78 {
		footer = fmt.Sprintf("↑↓  Enter Use  / Filter  s %s  r Rescan  Esc", sortLbl)
	}
	if w < 56 {
		footer = fmt.Sprintf("↑↓  Enter  /  s %s  r  Esc", sortLbl)
	}
	if a.mitm.scanning {
		footer = "Esc Cancel rescan   q Quit"
	}
	if a.mitm.pickerFiltering {
		footer = "Enter Apply   Esc Clear   Ctrl+U Clear"
	}
	return frame(lines, clip(footer, w), w, a.width, a.height)
}

func (a *launcher) content(w, h int) ([]string, string) {
	switch {
	case a.help:
		return a.helpLines(), "Any key to return"
	case a.editor != nil && !a.editor.inline:
		e := a.editor
		v := clipTail(e.value, w-3)
		return []string{text.Bold(true).Render(e.label), accent.Render("› " + v + "▏")}, "Enter Apply  Esc Cancel  ^U Clear"
	case a.history.confirm != 0:
		return []string{critical.Render(fmt.Sprintf("Delete session #%d?", a.history.confirm)), "Its samples and alerts will be removed."}, "y Delete permanently    n Cancel"
	case a.completed != nil:
		s := a.completed
		meta := fmt.Sprintf("%s · %d alerts", historyStatus(*s), s.AlertCount)
		if s.Target != "" {
			meta += " · MITM " + clean(s.Target)
		}
		return []string{good.Bold(true).Render(fmt.Sprintf("✓ Session #%d saved", s.ID)), fmt.Sprintf("%s · %s · %d packets", clock(s.End.Sub(s.Start)), humanBytes(s.Bytes), s.Packets), meta, "[1] Review session   [2] Export", "[3] Record again     [4] Live"}, "Enter Review    Esc Back to Record"
	case a.review != nil:
		footer := "Tab Views  ←→ Pan  +/- Zoom  ↑↓ Scroll  e Export  Esc Back"
		if w < 60 {
			footer = "Tab  ←→  +/-  e Export  Esc Back"
		}
		if a.review.page == 4 {
			footer = "c Pin/clear  ←→ Pan  +/- Zoom  ↑↓ Scroll  Esc Back"
			if w < 52 {
				footer = "c Pin  ←→  +/-  ↑↓  Esc Back"
			}
		}
		return a.review.lines(w, h), footer
	case a.tab == historyPage:
		footer := "Tab Views  ↑↓ Select  Enter Review  e Export  / Search  s Sort  ? Help"
		if w < 70 {
			footer = "Tab  ↑↓  Enter Review  e Export  ?"
		}
		return a.historyLines(w, h), footer
	default:
		return a.formLines(w, h), a.formFooter(w)
	}
}

func (a *launcher) formFooter(w int) string {
	if a.editor != nil && a.editor.inline {
		kind := "Type value"
		if a.editor.ip {
			kind = "Type IPv4"
		}
		if w < 54 {
			return kind + "  Enter Apply  Esc"
		}
		return kind + "   Enter Apply   Esc Cancel   Ctrl+U Clear"
	}
	rows := a.form()
	if len(rows) == 0 {
		return "Tab Views   ? Help   q Quit"
	}
	i := min(a.fields[a.tab], len(rows)-1)
	c := rows[i]
	action := []string{"Start", "Record", "", "Export", "Save"}[a.tab]
	if a.setupOnly {
		switch c.kind {
		case kindInput:
			return "↑↓ Select  Enter Edit  Ctrl+S Save  ?"
		case kindSubmit:
			return "↑↓ Select  Enter Save  ?"
		default:
			if c.apply != nil {
				return "↑↓  ←→  e Edit  Ctrl+S Save  ?"
			}
			return "↑↓  ←→  Ctrl+S Save  ?"
		}
	}
	switch c.kind {
	case kindInput:
		if w < 66 {
			return "Tab  ↑↓  Enter Edit  ?  q"
		}
		return "Tab Views   ↑↓ Select   Enter Edit   ? Help   q Quit"
	case kindAction:
		act := "Enter Scan"
		if len(a.mitm.hosts(a.activeInterface())) > 0 {
			act = "Enter Pick device"
		}
		if w < 66 {
			return "Tab  ↑↓  " + act + "  ?  q"
		}
		return "Tab Views   ↑↓ Select   " + act + "   ? Help   q Quit"
	case kindSubmit:
		if w < 66 {
			return "Tab  ↑↓  Enter " + action + "  ?  q"
		}
		return "Tab Views   ↑↓ Select   Enter " + action + "   ? Help   q Quit"
	default:
		if a.tab == settingsPage {
			if w < 66 {
				return "Tab  ↑↓  ←→  e Edit  ^S Save  ?"
			}
			return "Tab Views  ↑↓ Select  ←→ Change  e Edit  Ctrl+S Save  ? Help"
		}
		if w < 66 {
			return "Tab  ↑↓  ←→ Change  ?  q"
		}
		if a.tab == livePage {
			return "Tab Views   ↑↓ Select   ←→ Change   Ctrl+S Save   ? Help   q Quit"
		}
		return "Tab Views   ↑↓ Select   ←→ Change   ? Help   q Quit"
	}
}

func clipTail(s string, maxW int) string {
	v := []rune(s)
	if maxW <= 0 {
		return ""
	}
	if len(v) > maxW {
		v = v[len(v)-maxW:]
	}
	for len(v) > 0 && lipgloss.Width(string(v)) > maxW {
		v = v[1:]
	}
	return string(v)
}

func (a *launcher) formLines(w, h int) []string {
	rows := a.form()
	if len(rows) == 0 {
		return emptyHistory()
	}
	index := min(a.fields[a.tab], len(rows)-1)
	var lines []string
	if h >= len(rows)+5 {
		title := []string{"Live Monitor", "Record Session", "", "Export Report", "Settings"}[a.tab]
		lines = append(lines, text.Bold(true).Render(title), dim.Render([]string{
			"Watch traffic and capture health in real time.",
			"Record a passive or MITM session to SQLite, with or without a time limit.",
			"", "Generate a report from a saved session.",
			"Choose a category with ← →. Save preferences with Ctrl+S.",
		}[a.tab]), "")
	}
	avail := max(1, h-len(lines))
	first := max(0, index-avail+1)
	labelWidth := min(34, max(21, w*2/5))
	valBudget := max(6, w-labelWidth-6)
	for i := first; i < len(rows) && len(lines) < h; i++ {
		c := rows[i]
		selected := i == index
		if c.kind == kindSubmit {
			if selected {
				lines = append(lines, good.Bold(true).Render("▸ "+c.label))
			} else {
				lines = append(lines, "  "+text.Bold(true).Render(c.label))
			}
			continue
		}
		editing := a.editor != nil && a.editor.inline && selected
		label := c.indent + c.label
		var val string
		switch c.kind {
		case kindSelect:
			if editing {
				val = "[ " + accent.Bold(true).Render(clipTail(a.editor.value, valBudget-1)+"▏") + " ]"
			} else {
				v := clean(c.value)
				if v == "" {
					v = "—"
				}
				val = "‹ " + clip(v, valBudget) + " ›"
			}
		case kindInput:
			if editing {
				val = "[ " + accent.Bold(true).Render(clipTail(a.editor.value, valBudget-1)+"▏") + " ]"
			} else if clean(c.value) == "" {
				ph := c.placeholder
				if ph == "" {
					ph = "—"
				}
				val = "[ " + dim.Render(clip(ph, valBudget)) + " ]"
			} else {
				v := clip(clean(c.value), valBudget)
				val = "[ " + v + " ]"
				if c.tag != "" && lipgloss.Width(v)+len(c.tag)+2 <= valBudget {
					val += dim.Render("  " + c.tag)
				}
			}
		case kindAction:
			val = "[ " + clip(clean(c.value), valBudget) + " ]"
		}
		if selected {
			if editing {
				lines = append(lines, accent.Bold(true).Render("▸ "+pad(label, labelWidth))+val)
			} else {
				lines = append(lines, accent.Bold(true).Render("▸ "+pad(label, labelWidth)+val))
			}
		} else {
			prefix := "  "
			if c.indent != "" {
				lines = append(lines, prefix+dim.Render(c.indent)+pad(c.label, max(0, labelWidth-lipgloss.Width(c.indent)))+val)
			} else {
				lines = append(lines, prefix+pad(label, labelWidth)+val)
			}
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
	case livePage, recordPage:
		rows := a.form()
		i := min(a.fields[a.tab], max(0, len(rows)-1))
		label := ""
		if len(rows) > 0 {
			label = rows[i].label
		}
		iface := a.activeInterface()
		mitmOn := (a.tab == livePage && a.live.settings.MITM) || (a.tab == recordPage && a.rec.mitm)
		var lines []string
		switch label {
		case "Network interface":
			idx := a.live.index
			if a.tab == recordPage {
				idx = a.rec.iface
			}
			if idx >= 0 && idx < len(a.live.devices) {
				d := a.live.devices[idx]
				lines = append(lines, fmt.Sprintf("%d/%d · %s", idx+1, len(a.live.devices), clean(d.detail)))
				if d.mac != "" {
					lines = append(lines, dim.Render("MAC  "+d.mac))
				}
			}
		case "Mode":
			lines = append(lines, "Passive only observes. MITM redirects a target host through this machine.")
		case "Discover devices":
			if len(a.mitm.hosts(iface)) > 0 {
				lines = append(lines, "Press Enter to pick from cached devices, or r inside the list to rescan.")
			} else {
				lines = append(lines, fmt.Sprintf("ARP-scan %s to discover hosts and pick a target.", clean(iface)))
			}
		case "Target IP":
			lines = append(lines, "IPv4 host to intercept. Press Enter to type, or use Discover devices above.")
		case "Gateway IP":
			if a.mitm.gatewayAuto && a.live.settings.Gateway != "" {
				lines = append(lines, "Auto-detected from routing table. Press Enter to override.")
			} else {
				lines = append(lines, "Router IPv4 address. Must differ from Target IP.")
			}
		case "Dashboard refresh":
			lines = append(lines, "Display only. Rate windows stay fixed.")
		case "Save session history":
			lines = append(lines, "Store one-second aggregates and incidents in SQLite.")
		case "Report on exit":
			lines = append(lines, "Save a session report when Live Monitor exits.")
		case "Remember settings":
			lines = append(lines, "Save these preferences for the next launch.")
		default:
			if a.tab == recordPage {
				d, err := a.rec.length()
				expected := "Until manually stopped"
				if err != nil {
					expected = err.Error()
				} else if d > 0 {
					expected = fmt.Sprintf("%d expected samples", 1+(d-1)/time.Second)
				}
				mode := "Passive"
				if mitmOn {
					mode = "MITM"
					if a.live.settings.Target != "" {
						mode += " · " + clean(a.live.settings.Target)
					}
				}
				db, _ := a.database()
				lines = append(lines, expected+" · 1 s resolution · "+mode, fmt.Sprintf("Retention: %d days", a.live.settings.Storage.RetentionDays), dim.Render(clean(db)))
			} else {
				d := a.live.devices[a.live.index]
				lines = append(lines, clean(d.name+" · "+d.detail))
				if d.mac != "" {
					lines = append(lines, dim.Render("MAC  "+d.mac))
				}
			}
		}
		if mitmOn && !isRoot() {
			lines = append(lines, warning.Render("⚠ MITM requires root (sudo) — run with sudo to scan or intercept."))
		}
		return lines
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
		return []string{"Tab / Shift+Tab · change review section", "← → · pan    + / - · zoom", "↑ ↓ · scroll    e · export", "DNS · c pins or clears a comparison", "Esc · back"}
	}
	lines := [][]string{
		{"← → · change selector   Enter on [ ] · edit or scan", "Enter on ▶ Start Live Monitor · begin capture", "Ctrl+S · save preferences   q on dashboard · finish"},
		{"← → · change selector   Enter on [ ] · edit or scan", "Enter on ● Start Recording · begin recording", "d · dashboard   s · stop and save"},
		{"Enter · review    e · export    d · delete", "/ · search ID, interface or target   Esc · clear", "← → · period   s · sort   r · refresh", "PgUp / PgDown · page   ! · incomplete"},
		{"← → · choose session or format", "Enter on [ ] · edit directory or filename", "Enter on ▶ Export Report · write file", "r · refresh sessions"},
		{"← → · category or value   ↑ ↓ · field", "e / Enter on [ ] · edit   Ctrl+S · save", "Esc · return to category"},
	}[a.tab]
	return append(lines, "Tab / Shift+Tab or 1–5 · switch views", "q · quit")
}
