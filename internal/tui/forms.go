package tui

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gonetwatch/internal/discovery"
	"gonetwatch/internal/reporting"
	"gonetwatch/internal/storage"
)

var formats = []string{"html", "json", "csv"}
var durations = []string{"1m", "5m", "15m", "30m", "1h", "6h", "24h", "Custom", "Until stopped"}
var categories = []string{"Monitoring", "Dashboard", "Storage", "Alerts", "Reporting", "About"}

const (
	pickerSortKnown = iota // target -> named -> OS-hinted -> bare IP -> gateway
	pickerSortIP           // IPv4 ascending -> gateway
	pickerSortName         // hostname ascending, unnamed last -> gateway
)

func pickerSortLabel(mode int) string {
	switch mode {
	case pickerSortIP:
		return "IP ↑"
	case pickerSortName:
		return "Name ↑"
	default:
		return "Known"
	}
}

// mitmState holds discovery cache and picker state shared across Live Monitor
// and Record Session so scanning once carries across both workflows.
type mitmState struct {
	gatewayAuto     bool
	hostsByIface    map[string][]discovery.Host
	scanning        bool
	scanIface       string
	scanCancel      context.CancelFunc
	scanID          int
	resolvingNames  bool
	nameCancel      context.CancelFunc
	nameID          int
	nameCh          chan nameUpdateMsg
	picker          bool
	pickerIface     string
	pickerFilter    string
	pickerFiltering bool
	pickerSort      int
	pickerIndex     int
	pickerOff       int
	pickerNotice    string
}

func (m *mitmState) hosts(iface string) []discovery.Host {
	if m.hostsByIface == nil {
		return nil
	}
	return m.hostsByIface[iface]
}

func (m *mitmState) cancelScan() {
	if m.scanCancel != nil {
		m.scanCancel()
		m.scanCancel = nil
	}
	m.scanID++
	m.scanning = false
	m.cancelNames()
}

func (m *mitmState) cancelNames() {
	if m.nameCancel != nil {
		m.nameCancel()
		m.nameCancel = nil
	}
	m.nameCh = nil
	m.nameID++
	m.resolvingNames = false
}

func (m *mitmState) filteredHosts() []discovery.Host {
	all := m.hosts(m.pickerIface)
	q := strings.ToLower(strings.TrimSpace(m.pickerFilter))
	if q == "" {
		return all
	}
	out := make([]discovery.Host, 0, len(all))
	for _, h := range all {
		if strings.Contains(strings.ToLower(h.IP.String()), q) ||
			strings.Contains(strings.ToLower(h.MAC.String()), q) ||
			strings.Contains(strings.ToLower(h.Name), q) ||
			strings.Contains(strings.ToLower(h.Hint), q) {
			out = append(out, h)
		}
	}
	return out
}

func (m *mitmState) orderedHosts(target, gateway string) []discovery.Host {
	filtered := m.filteredHosts()
	if len(filtered) <= 1 {
		return filtered
	}
	out := slices.Clone(filtered)
	tier := func(h discovery.Host) int {
		ip := h.IP.String()
		if gateway != "" && ip == gateway {
			return 4
		}
		if target != "" && ip == target {
			return 0
		}
		if clean(h.Name) != "" {
			return 1
		}
		if clean(h.Hint) != "" {
			return 2
		}
		return 3
	}
	slices.SortStableFunc(out, func(a, b discovery.Host) int {
		aGW := gateway != "" && a.IP.String() == gateway
		bGW := gateway != "" && b.IP.String() == gateway
		if aGW != bGW {
			if aGW {
				return 1
			}
			return -1
		}
		switch m.pickerSort {
		case pickerSortIP:
			return bytes.Compare(a.IP.To4(), b.IP.To4())
		case pickerSortName:
			an, bn := strings.ToLower(clean(a.Name)), strings.ToLower(clean(b.Name))
			switch {
			case an == "" && bn == "":
				return bytes.Compare(a.IP.To4(), b.IP.To4())
			case an == "":
				return 1
			case bn == "":
				return -1
			default:
				return cmp.Or(strings.Compare(an, bn), bytes.Compare(a.IP.To4(), b.IP.To4()))
			}
		default: // pickerSortKnown
			return cmp.Or(cmp.Compare(tier(a), tier(b)), bytes.Compare(a.IP.To4(), b.IP.To4()))
		}
	})
	return out
}

// pickerViewport computes the body height, visible host row count, and whether
// the bottom detail strip fits. Shared between pickerFrame and cursor clamping.
func (m *mitmState) pickerViewport(height, count int) (h, avail int, showDetail bool) {
	topLines := 3
	if height >= 21 {
		topLines++
	}
	h = min(height, 28) - topLines - 2
	if m.pickerNotice != "" {
		h--
	}
	if h < 1 {
		h = 1
	}
	used := 0
	if m.pickerFiltering || m.pickerFilter != "" {
		used++
	}
	if count > 0 {
		used++ // column header
		if h-used >= 5 {
			showDetail = true
			used += 2 // rule + detail line
		}
	}
	avail = max(1, h-used)
	if count > avail && avail > 1 {
		avail-- // reserve 1 line for scroll counter
	}
	return h, avail, showDetail
}

func (m *mitmState) selectedIP(target, gateway string) string {
	list := m.orderedHosts(target, gateway)
	if m.pickerIndex >= 0 && m.pickerIndex < len(list) {
		return list[m.pickerIndex].IP.String()
	}
	return ""
}

func (m *mitmState) clampPicker(target, gateway string, height int) {
	n := len(m.orderedHosts(target, gateway))
	if n == 0 {
		m.pickerIndex, m.pickerOff = 0, 0
		return
	}
	m.pickerIndex = min(max(m.pickerIndex, 0), n-1)
	_, rows, _ := m.pickerViewport(height, n)
	if m.pickerIndex < m.pickerOff {
		m.pickerOff = m.pickerIndex
	}
	if m.pickerIndex >= m.pickerOff+rows {
		m.pickerOff = m.pickerIndex - rows + 1
	}
	maxOff := max(0, n-rows)
	m.pickerOff = min(max(m.pickerOff, 0), maxOff)
}

func (m *mitmState) selectDefaultHost(preferred, target, gateway string, height int) {
	list := m.orderedHosts(target, gateway)
	m.pickerIndex, m.pickerOff = 0, 0
	if len(list) == 0 {
		return
	}
	if preferred != "" && preferred != gateway {
		for i, h := range list {
			if h.IP.String() == preferred {
				m.pickerIndex = i
				m.clampPicker(target, gateway, height)
				return
			}
		}
	}
	// Default to the first selectable (non-gateway) host.
	for i, h := range list {
		if h.IP.String() != gateway {
			m.pickerIndex = i
			m.clampPicker(target, gateway, height)
			return
		}
	}
	m.clampPicker(target, gateway, height)
}

func (m *mitmState) movePicker(step int, target, gateway string, height int) {
	list := m.orderedHosts(target, gateway)
	n := len(list)
	if n == 0 {
		return
	}
	next := m.pickerIndex
	for range n {
		next = (next + step + n) % n
		if list[next].IP.String() != gateway {
			m.pickerIndex = next
			m.clampPicker(target, gateway, height)
			return
		}
	}
	m.pickerIndex = (m.pickerIndex + step + n) % n
	m.clampPicker(target, gateway, height)
}

type recordForm struct {
	iface, duration     int
	mitm                bool
	custom, dir, format string
	export              bool
}

func (r recordForm) length() (time.Duration, error) {
	v := durations[r.duration]
	if v == "Until stopped" {
		return 0, nil
	}
	if v == "Custom" {
		v = r.custom
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, errors.New("enter a positive duration, e.g. 1h30m")
	}
	return d, nil
}

func (r recordForm) settings(devices []device, base Settings) Settings {
	s := base
	s.Interface = ""
	if r.iface >= 0 && r.iface < len(devices) {
		s.Interface = devices[r.iface].name
	}
	s.MITM = r.mitm
	if !r.mitm {
		s.Target, s.Gateway = "", ""
	}
	s.Storage.Enabled = true
	if r.export {
		s.Reporting.Format, s.Reporting.Directory = r.format, r.dir
	}
	return s
}

func modeLabel(mitm bool) string {
	if mitm {
		return "MITM"
	}
	return "Passive"
}

type exportForm struct {
	id                int64
	index             int
	format, dir, name string
}

func (e *exportForm) selectID(list []storage.Summary, id int64) {
	e.index, e.id = 0, 0
	if len(list) == 0 {
		return
	}
	for i, s := range list {
		if s.ID == id {
			e.index = i
			break
		}
	}
	e.id = list[e.index].ID
}

type choiceKind int

const (
	kindSelect choiceKind = iota
	kindInput
	kindAction
	kindSubmit
)

type choice struct {
	kind        choiceKind
	label       string
	value       string
	placeholder string
	tag         string
	indent      string
	step        func(int)
	apply       func(string) error
	action      func() tea.Cmd
}

func options[T comparable](label string, p *T, values []T) choice {
	return choice{kind: kindSelect, label: label, value: fmt.Sprint(*p), step: func(d int) { *p = values[cycle(slices.Index(values, *p), d, len(values))] }}
}
func toggle(label string, p *bool) choice {
	return choice{kind: kindSelect, label: label, value: yesNo(*p), step: func(int) { *p = !*p }}
}
func number(label string, p *int) choice {
	return choice{kind: kindSelect, label: label, value: strconv.Itoa(*p), step: func(d int) { *p = max(1, *p+d) }, apply: func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return errors.New("enter a positive integer")
		}
		*p = n
		return nil
	}}
}
func input(label string, p *string, placeholder string) choice {
	return choice{kind: kindInput, label: label, value: *p, placeholder: placeholder, apply: func(v string) error { *p = v; return nil }}
}
func ipInput(label, indent string, p *string, tag string, onSet func()) choice {
	return choice{kind: kindInput, label: label, indent: indent, value: *p, placeholder: "Enter IPv4…", tag: tag, apply: func(v string) error {
		if v != "" {
			addr, err := netip.ParseAddr(v)
			if err != nil || !addr.Is4() {
				return errors.New("enter an IPv4 address")
			}
			v = addr.String()
		}
		*p = v
		if onSet != nil {
			onSet()
		}
		return nil
	}}
}

func (a *launcher) activeInterface() string {
	devices := a.live.devices
	if a.tab == recordPage {
		if a.rec.iface >= 0 && a.rec.iface < len(devices) {
			return devices[a.rec.iface].name
		}
		return ""
	}
	return a.live.settings.Interface
}

func (a *launcher) autoFillGateway(iface string) {
	if iface == "" || iface == "any" {
		if a.mitm.gatewayAuto {
			a.live.settings.Gateway = ""
			a.mitm.gatewayAuto = false
		}
		return
	}
	if a.live.settings.Gateway != "" && !a.mitm.gatewayAuto {
		return
	}
	if gw, err := findGateway(iface); err == nil && gw.IsValid() {
		a.live.settings.Gateway = gw.String()
		a.mitm.gatewayAuto = true
	} else if a.mitm.gatewayAuto {
		a.live.settings.Gateway = ""
		a.mitm.gatewayAuto = false
	}
}

func (a *launcher) mitmRows(iface string) []choice {
	hosts := a.mitm.hosts(iface)
	scanLabel := "Scan subnet…"
	switch {
	case a.mitm.scanning && a.mitm.scanIface == iface:
		scanLabel = "Scanning…"
	case len(hosts) > 0:
		scanLabel = fmt.Sprintf("Pick from %d found…", len(hosts))
	}
	gwTag := ""
	if a.mitm.gatewayAuto && a.live.settings.Gateway != "" {
		gwTag = "auto"
	}
	return []choice{
		{kind: kindAction, indent: "├─ ", label: "Discover devices", value: scanLabel, action: func() tea.Cmd { return a.openOrScan(iface) }},
		ipInput("Target IP", "├─ ", &a.live.settings.Target, "", nil),
		ipInput("Gateway IP", "└─ ", &a.live.settings.Gateway, gwTag, func() { a.mitm.gatewayAuto = false }),
	}
}

func (a *launcher) form() []choice {
	devices := a.live.devices
	switch a.tab {
	case livePage:
		s := &a.live.settings
		rows := []choice{
			{kind: kindSelect, label: "Network interface", value: s.Interface, step: func(d int) {
				if len(devices) == 0 {
					return
				}
				a.live.index = cycle(a.live.index, d, len(devices))
				s.Interface = devices[a.live.index].name
				if s.MITM {
					a.autoFillGateway(s.Interface)
				}
			}},
			{kind: kindSelect, label: "Mode", value: modeLabel(s.MITM), step: func(int) {
				s.MITM = !s.MITM
				if s.MITM {
					a.autoFillGateway(s.Interface)
				}
			}},
		}
		if s.MITM {
			rows = append(rows, a.mitmRows(s.Interface)...)
		}
		rows = append(rows,
			choice{kind: kindSelect, label: "Dashboard refresh", value: fmt.Sprintf("%d ms", s.RefreshMS), step: func(d int) {
				s.RefreshMS = refreshOptions[cycle(slices.Index(refreshOptions, s.RefreshMS), d, len(refreshOptions))]
			}},
			toggle("Save session history", &s.Storage.Enabled),
			options("Report on exit", &s.Report, reportOptions),
			toggle("Remember settings", &a.live.remember),
			choice{kind: kindSubmit, label: "▶ Start Live Monitor", action: a.startLive},
		)
		return rows
	case recordPage:
		r := &a.rec
		ifaceName := ""
		if r.iface >= 0 && r.iface < len(devices) {
			ifaceName = devices[r.iface].name
		}
		rows := []choice{
			{kind: kindSelect, label: "Network interface", value: ifaceName, step: func(d int) {
				if len(devices) == 0 {
					return
				}
				r.iface = cycle(r.iface, d, len(devices))
				if r.mitm {
					a.autoFillGateway(devices[r.iface].name)
				}
			}},
			{kind: kindSelect, label: "Mode", value: modeLabel(r.mitm), step: func(int) {
				r.mitm = !r.mitm
				if r.mitm {
					a.autoFillGateway(ifaceName)
				}
			}},
		}
		if r.mitm {
			rows = append(rows, a.mitmRows(ifaceName)...)
		}
		rows = append(rows,
			choice{kind: kindSelect, label: "Duration", value: durations[r.duration], step: func(d int) { r.duration = cycle(r.duration, d, len(durations)) }},
		)
		if durations[r.duration] == "Custom" {
			rows = append(rows, input("Custom duration", &r.custom, "e.g. 30m"))
		}
		rows = append(rows, toggle("Export on finish", &r.export))
		if r.export {
			rows = append(rows, options("Export format", &r.format, formats), input("Output directory", &r.dir, "reports"))
		}
		rows = append(rows, choice{kind: kindSubmit, label: "● Start Recording", action: a.startRecording})
		return rows
	case exportPage:
		e := &a.export
		list := a.history.all
		if len(list) == 0 {
			return nil
		}
		s := list[e.index]
		label := fmt.Sprintf("#%d · %s · %s", s.ID, s.Interface, s.Start.Local().Format("Jan 02 15:04"))
		if s.Target != "" {
			label = fmt.Sprintf("#%d · %s · MITM %s · %s", s.ID, s.Interface, s.Target, s.Start.Local().Format("Jan 02 15:04"))
		}
		return []choice{
			{kind: kindSelect, label: "Session", value: label, step: func(d int) { e.index = cycle(e.index, d, len(list)); e.id = list[e.index].ID }},
			options("Format", &e.format, formats),
			input("Output directory", &e.dir, "reports"),
			input("Filename", &e.name, "Auto · unique name"),
			{kind: kindSubmit, label: "▶ Export Report", action: a.startExport},
		}
	default:
		p := &a.prefs
		rows := []choice{{kind: kindSelect, label: "Category", value: categories[a.category], step: func(d int) { a.category = cycle(a.category, d, len(categories)) }}}
		switch a.category {
		case 0:
			names := make([]string, len(devices))
			for i, d := range devices {
				names[i] = d.name
			}
			rows = append(rows, options("Default interface", &p.Interface, names), toggle("Save session history", &p.Storage.Enabled))
		case 1:
			rows = append(rows, options("Refresh (ms)", &p.RefreshMS, refreshOptions), toggle("Raw graph by default", &p.RawGraph))
		case 2:
			rows = append(rows, input("Database path", &p.Storage.Path, "Default"), number("Retention (days)", &p.Storage.RetentionDays), number("Flush interval (s)", &p.Storage.FlushSeconds))
		case 3:
			rows = append(rows, toggle("Adaptive baseline", &p.Alerts.Adaptive), number("Source limit (pps)", &p.Alerts.Source), number("Broadcasts per sec", &p.Alerts.Broadcast), number("Baseline (s)", &p.Alerts.Baseline), number("Cooldown (s)", &p.Alerts.Cooldown))
			d := &p.Alerts.DNS
			rows = append(rows, toggle("DNS alerts", &d.Enabled))
			if d.Enabled {
				rows = append(rows,
					number("DNS mean RTT (ms)", &d.LatencyMS),
					number("DNS error rate (%)", &d.FailurePercent),
					number("Unanswered / 10s", &d.Timeouts),
					number("SERVFAIL / 10s", &d.Servfail),
					number("DNS queries / 10s", &d.Queries),
					number("DNS minimum samples", &d.MinSamples),
					number("DNS cooldown (s)", &d.Cooldown),
				)
			}
		case 4:
			rows = append(rows, options("Report on exit", &p.Report, reportOptions), options("Default format", &p.Reporting.Format, formats), input("Output directory", &p.Reporting.Directory, "reports"))
		}
		if a.category != 5 {
			rows = append(rows, choice{kind: kindSubmit, label: "✓ Save Preferences", action: func() tea.Cmd { return a.savePreferences(false) }})
		}
		return rows
	}
}

func (a *launcher) formKey(k string) tea.Cmd {
	if a.tab == exportPage && k == "r" {
		return a.refreshList()
	}
	rows := a.form()
	if len(rows) == 0 {
		return nil
	}
	i := &a.fields[a.tab]
	*i = min(*i, len(rows)-1)
	c := rows[*i]
	switch k {
	case "down", "up":
		step := 1
		if k == "up" {
			step = -1
		}
		*i = cycle(*i, step, len(rows))
	case "left", "right":
		if c.step != nil {
			d := 1
			if k == "left" {
				d = -1
			}
			c.step(d)
		}
	case " ":
		if c.step != nil {
			c.step(1)
		} else if c.action != nil {
			return c.action()
		}
	case "e":
		if c.apply != nil {
			a.editor = &editor{label: c.label, value: c.value, apply: c.apply, inline: true, ip: c.placeholder == "Enter IPv4…"}
		}
	case "enter":
		switch c.kind {
		case kindInput:
			if c.apply != nil {
				a.editor = &editor{label: c.label, value: c.value, apply: c.apply, inline: true, ip: c.placeholder == "Enter IPv4…"}
			}
		case kindAction, kindSubmit:
			if c.action != nil {
				return c.action()
			}
		case kindSelect:
			if *i < len(rows)-1 {
				*i++
			}
		}
	case "esc":
		*i = 0
	}
	return nil
}

func (a *launcher) startLive() tea.Cmd {
	if err := a.live.settings.Options.Validate(); err != nil {
		a.message("", err)
		return nil
	}
	if err := a.live.settings.validate(); err != nil {
		a.message("", err)
		return nil
	}
	if a.live.remember {
		a.savePreferences(true)
		if a.failed {
			return nil
		}
	}
	a.launch = true
	return tea.Quit
}

func (a *launcher) startExport() tea.Cmd {
	e := a.export
	if e.id == 0 {
		return nil
	}
	path, err := a.database()
	if err != nil {
		a.message("", err)
		return nil
	}
	if e.dir == "" {
		a.message("", errors.New("choose an output directory"))
		return nil
	}
	if e.name != "" && (filepath.Base(e.name) != e.name || e.name == "." || e.name == "..") {
		a.message("", errors.New("filename must not include a directory"))
		return nil
	}
	a.busy = "Exporting…"
	return func() tea.Msg {
		db, err := storage.Open(path, false)
		if err != nil {
			return result{err: err}
		}
		s, err := db.Load(e.id)
		db.Close()
		if err != nil {
			return result{err: err}
		}
		out := ""
		if e.name != "" {
			if err = os.MkdirAll(e.dir, 0755); err != nil {
				return result{err: err}
			}
			name := e.name
			if !strings.HasSuffix(name, "."+e.format) {
				name += "." + e.format
			}
			out = filepath.Join(e.dir, name)
		}
		saved, err := reporting.Save(s, e.format, e.dir, out)
		return result{saved: saved, err: err}
	}
}

func (a *launcher) openOrScan(iface string) tea.Cmd {
	if hosts := a.mitm.hosts(iface); len(hosts) > 0 {
		a.mitm.picker = true
		a.mitm.pickerIface = iface
		a.mitm.pickerFilter = ""
		a.mitm.pickerFiltering = false
		a.mitm.pickerNotice = ""
		a.mitm.selectDefaultHost(a.live.settings.Target, a.live.settings.Target, a.live.settings.Gateway, a.height)
		return a.startNameResolve(iface, hosts)
	}
	return a.startScan(iface, false)
}

func (a *launcher) startScan(iface string, keepPicker bool) tea.Cmd {
	if a.width < 38 || a.height < 12 {
		msg := "Enlarge the terminal to 38×12 before scanning."
		if keepPicker {
			a.mitm.pickerNotice = msg
		} else {
			a.message("", errors.New(msg))
		}
		return nil
	}
	if iface == "" || iface == "any" {
		msg := "Choose a real interface before scanning."
		if keepPicker {
			a.mitm.pickerNotice = msg
		} else {
			a.message("", errors.New(msg))
		}
		return nil
	}
	if a.mitm.scanCancel != nil {
		a.mitm.scanCancel()
	}
	a.mitm.cancelNames()
	a.mitm.scanID++
	id := a.mitm.scanID
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	a.mitm.scanCancel = cancel
	a.mitm.scanning = true
	a.mitm.scanIface = iface
	a.mitm.picker = keepPicker
	a.mitm.pickerNotice = ""
	a.message("", nil)
	var cfg *discovery.ScanConfig
	if existing := a.mitm.hosts(iface); len(existing) > 0 {
		cfg = &discovery.ScanConfig{KnownHosts: slices.Clone(existing)}
	}
	return func() tea.Msg {
		defer cancel()
		var gateway string
		if gw, err := findGateway(iface); err == nil && gw.IsValid() {
			gateway = gw.String()
		}
		hosts, err := scanNetwork(ctx, iface, cfg)
		return scanDoneMsg{id: id, record: true, hosts: hosts, gateway: gateway, err: err}
	}
}

func (a *launcher) finishScan(msg scanDoneMsg) tea.Cmd {
	if msg.id != a.mitm.scanID {
		return nil
	}
	iface := a.mitm.scanIface
	a.mitm.scanning = false
	a.mitm.scanCancel = nil
	if msg.gateway != "" && (a.live.settings.Gateway == "" || a.mitm.gatewayAuto) {
		a.live.settings.Gateway = msg.gateway
		a.mitm.gatewayAuto = true
	}
	reportErr := func(text string) {
		if a.mitm.picker {
			a.mitm.pickerNotice = text
		} else {
			a.message("", errors.New(text))
		}
	}
	switch {
	case msg.err != nil && errors.Is(msg.err, context.Canceled):
		return nil
	case msg.err != nil && errors.Is(msg.err, context.DeadlineExceeded):
		reportErr("Scan timed out. Try again, or enter the target IP manually.")
		return nil
	case msg.err != nil:
		reportErr("Scan failed: " + msg.err.Error())
		return nil
	}
	prevSelected := a.mitm.selectedIP(a.live.settings.Target, a.live.settings.Gateway)
	merged := mergeHosts(a.mitm.hosts(iface), msg.hosts)
	if len(merged) == 0 {
		reportErr("No devices answered. Try again, or enter the target IP manually.")
		return nil
	}
	if a.mitm.hostsByIface == nil {
		a.mitm.hostsByIface = make(map[string][]discovery.Host)
	}
	a.mitm.hostsByIface[iface] = merged
	a.mitm.picker = true
	a.mitm.pickerIface = iface
	a.mitm.pickerNotice = ""
	preferred := a.live.settings.Target
	if preferred == "" {
		preferred = prevSelected
	}
	a.mitm.selectDefaultHost(preferred, a.live.settings.Target, a.live.settings.Gateway, a.height)
	return a.startNameResolve(iface, merged)
}

func (a *launcher) startNameResolve(iface string, hosts []discovery.Host) tea.Cmd {
	a.mitm.cancelNames()
	if len(hosts) == 0 {
		return nil
	}
	hasUnnamed := false
	hasUnhinted := false
	for _, h := range hosts {
		if h.Name == "" {
			hasUnnamed = true
		}
		if h.Hint == "" {
			hasUnhinted = true
		}
	}
	if !hasUnnamed && !hasUnhinted {
		return nil
	}

	id := a.mitm.nameID
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan nameUpdateMsg, 64)
	a.mitm.nameCancel = cancel
	a.mitm.nameCh = ch
	a.mitm.resolvingNames = true

	snapshot := slices.Clone(hosts)
	gw := a.live.settings.Gateway
	dbPath, _ := a.database()
	watchFn := watchHostNames
	watchOSFn := watchHostOS

	go func() {
		defer close(ch)
		defer cancel()

		send := func(msg nameUpdateMsg) {
			select {
			case ch <- msg:
			case <-ctx.Done():
			}
		}

		// 1. Fast SQLite MAC lookup so known hostnames and OS hints appear immediately.
		if dbPath != "" && ctx.Err() == nil {
			if db, err := storage.Open(dbPath, false); err == nil {
				if byMAC, err := db.KnownDeviceHintsByMAC(); err == nil && len(byMAC) > 0 {
					for i := range snapshot {
						if len(snapshot[i].MAC) == 0 {
							continue
						}
						prev, ok := byMAC[strings.ToLower(snapshot[i].MAC.String())]
						if !ok {
							continue
						}
						msg := nameUpdateMsg{id: id, iface: iface, ip: snapshot[i].IP.String()}
						if snapshot[i].Name == "" && prev.Hostname != "" {
							msg.name = prev.Hostname
							if cleaned := discovery.CleanHostName(prev.Hostname, snapshot[i].IP); cleaned != "" {
								snapshot[i].Name = cleaned
							}
						}
						if snapshot[i].Hint == "" && prev.OSFamily != "" {
							msg.hint = prev.OSFamily
							snapshot[i].Hint = prev.OSFamily
						}
						if msg.name != "" || msg.hint != "" {
							send(msg)
						}
					}
				}
				db.Close()
			}
		}

		// 2. Continuous live hostname (mDNS + SSDP + gateway PTR + rDNS + LLMNR + NBNS)
		// and live OS hint (SSDP SERVER + mDNS services + TCP ports + ICMP TTL)
		// resolution until picker closes or all hosts are resolved.
		var wg sync.WaitGroup
		wg.Go(func() {
			watchFn(ctx, iface, gw, snapshot, func(ip, name string) {
				send(nameUpdateMsg{id: id, iface: iface, ip: ip, name: name})
			})
		})
		wg.Go(func() {
			watchOSFn(ctx, iface, snapshot, func(ip, hint string) {
				send(nameUpdateMsg{id: id, iface: iface, ip: ip, hint: hint})
			})
		})
		wg.Wait()
	}()

	return waitForNameUpdate(id, iface, ch)
}

func waitForNameUpdate(id int, iface string, ch <-chan nameUpdateMsg) tea.Cmd {
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return namesDoneMsg{id: id, iface: iface}
		}
		return msg
	}
}

func (a *launcher) applyNameUpdate(msg nameUpdateMsg) tea.Cmd {
	if msg.id != a.mitm.nameID {
		return nil
	}
	target, gw := a.live.settings.Target, a.live.settings.Gateway
	selectedIP := ""
	if a.mitm.picker && a.mitm.pickerIface == msg.iface {
		selectedIP = a.mitm.selectedIP(target, gw)
	}
	hosts := a.mitm.hosts(msg.iface)
	for i := range hosts {
		if hosts[i].IP.String() != msg.ip {
			continue
		}
		if name := discovery.CleanHostName(msg.name, hosts[i].IP); name != "" {
			hosts[i].Name = name
		}
		if hosts[i].Hint == "" {
			if hint := strings.TrimSpace(clean(msg.hint)); hint != "" {
				hosts[i].Hint = hint
			}
		}
		break
	}
	if a.mitm.picker && a.mitm.pickerIface == msg.iface {
		if selectedIP != "" {
			a.mitm.selectDefaultHost(selectedIP, target, gw, a.height)
		} else {
			a.mitm.clampPicker(target, gw, a.height)
		}
	}
	return waitForNameUpdate(a.mitm.nameID, msg.iface, a.mitm.nameCh)
}

func (a *launcher) finishNames(msg namesDoneMsg) tea.Cmd {
	if msg.id != a.mitm.nameID {
		return nil
	}
	a.mitm.resolvingNames = false
	a.mitm.nameCancel = nil
	a.mitm.nameCh = nil
	return nil
}

func (a *launcher) pickerKey(msg tea.KeyMsg) tea.Cmd {
	k := msg.String()
	target, gw := a.live.settings.Target, a.live.settings.Gateway
	if a.mitm.scanning && !a.mitm.picker {
		switch k {
		case "esc":
			a.mitm.cancelScan()
			a.message("", errors.New("Scan cancelled."))
		case "q", "ctrl+c":
			a.mitm.cancelScan()
			return tea.Quit
		}
		return nil
	}
	if a.mitm.pickerFiltering {
		switch k {
		case "enter":
			a.mitm.pickerFiltering = false
		case "esc":
			a.mitm.pickerFiltering = false
			a.mitm.pickerFilter = ""
			a.mitm.selectDefaultHost(target, target, gw, a.height)
		case "ctrl+u":
			a.mitm.pickerFilter = ""
			a.mitm.selectDefaultHost(target, target, gw, a.height)
		case "backspace":
			if v := []rune(a.mitm.pickerFilter); len(v) > 0 {
				a.mitm.pickerFilter = string(v[:len(v)-1])
				a.mitm.selectDefaultHost(target, target, gw, a.height)
			}
		default:
			if (msg.Type == tea.KeyRunes || msg.Type == tea.KeySpace) && len(a.mitm.pickerFilter) < 64 {
				a.mitm.pickerFilter += clean(string(msg.Runes))
				a.mitm.selectDefaultHost(target, target, gw, a.height)
			}
		}
		return nil
	}
	a.mitm.pickerNotice = ""
	switch k {
	case "esc":
		if a.mitm.scanning {
			a.mitm.cancelScan()
			a.mitm.pickerNotice = "Rescan cancelled."
			return nil
		}
		if a.mitm.pickerFilter != "" {
			a.mitm.pickerFilter = ""
			a.mitm.selectDefaultHost(target, target, gw, a.height)
			return nil
		}
		a.mitm.cancelNames()
		a.mitm.picker = false
	case "q", "ctrl+c":
		a.mitm.cancelScan()
		return tea.Quit
	case "up", "k":
		a.mitm.movePicker(-1, target, gw, a.height)
	case "down", "j":
		a.mitm.movePicker(1, target, gw, a.height)
	case "/":
		a.mitm.pickerFiltering = true
	case "s":
		selectedIP := a.mitm.selectedIP(target, gw)
		a.mitm.pickerSort = (a.mitm.pickerSort + 1) % 3
		a.mitm.selectDefaultHost(selectedIP, target, gw, a.height)
	case "r":
		if !a.mitm.scanning {
			return a.startScan(a.mitm.pickerIface, true)
		}
	case "enter":
		list := a.mitm.orderedHosts(target, gw)
		if len(list) == 0 || a.mitm.pickerIndex >= len(list) {
			return nil
		}
		ip := list[a.mitm.pickerIndex].IP.String()
		if ip == gw {
			a.mitm.pickerNotice = "Gateway cannot be selected as target."
			return nil
		}
		a.live.settings.Target = ip
		a.mitm.cancelScan()
		a.mitm.cancelNames()
		a.mitm.picker = false
		a.mitm.pickerFilter = ""
		a.mitm.pickerNotice = ""
		a.message("", nil)
		// Focus Target IP so the chosen address is highlighted, or Gateway IP if still empty.
		if gw == "" {
			a.fields[a.tab] = 4 // Gateway IP
		} else {
			a.fields[a.tab] = 3 // Target IP
		}
	}
	return nil
}
