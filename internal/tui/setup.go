package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"time"

	"gonetwatch/internal/discovery"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type device struct {
	mac          string
	name, detail string
	rank         int
}

func localDevices() ([]device, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var devices []device
	for _, iface := range ifaces {
		d := device{name: iface.Name, detail: "Interface appears down", rank: 3, mac: iface.HardwareAddr.String()}
		if iface.Flags&net.FlagUp != 0 {
			d.detail, d.rank = "Up", 2
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				ip, _, err := net.ParseCIDR(addr.String())
				if err != nil {
					continue
				}
				d.detail = "Up · " + ip.String()
				if iface.Flags&net.FlagLoopback == 0 && ip.IsGlobalUnicast() {
					d.rank = 0
				}
				if ip.To4() != nil {
					break
				}
			}
		}
		devices = append(devices, d)
	}
	if runtime.GOOS == "linux" {
		devices = append(devices, device{name: "any", detail: "All interfaces", rank: 1})
	}
	if len(devices) == 0 {
		return nil, fmt.Errorf("no network interfaces found")
	}
	slices.SortStableFunc(devices, func(a, b device) int { return a.rank - b.rank })
	return devices, nil
}

type field int

const (
	fInterface field = iota
	fMode
	fTarget
	fGateway
	fScan
	fRefresh
	fReport
	fRemember
	fHistory
)

// fields returns the visible rows. Target, gateway and scanning only make
// sense in MITM mode, so they disappear when the mode is Passive.
func (m setupModel) fields() []field {
	visible := []field{fInterface, fMode}
	if m.settings.MITM {
		visible = append(visible, fTarget, fGateway, fScan)
	}
	visible = append(visible, fRefresh)
	if m.tabbed {
		visible = append(visible, fHistory)
	}
	visible = append(visible, fReport)
	// Editing with -setup always saves, so "Remember settings" is irrelevant.
	if !m.editing {
		visible = append(visible, fRemember)
	}
	return visible
}

const scanTimeout = 25 * time.Second

// Hooks kept as variables so setup tests never touch a real network.
var (
	scanNetwork = discovery.Scan
	findGateway = discovery.DefaultGateway
)

type scanDoneMsg struct {
	id      int
	record  bool
	hosts   []discovery.Host
	gateway string
	err     error
}

type setupModel struct {
	tabbed                 bool
	devices                []device
	settings               Settings
	selected               field
	index                  int
	width, height          int
	missing                string
	notice                 string
	err                    string
	remember, start        bool
	editing                bool
	scanning               bool
	scanCancel             context.CancelFunc
	scanID                 int
	picker                 bool
	hosts                  []discovery.Host
	pickerIndex, pickerOff int
}

func newSetup(devices []device, saved Settings) setupModel {
	m := setupModel{devices: devices, settings: saved, remember: true}
	for i, d := range devices {
		if d.name == saved.Interface {
			m.index = i
			return m
		}
	}
	if saved.Interface != "" {
		m.missing = saved.Interface
	}
	m.settings.Interface = devices[0].name
	return m
}

func (m setupModel) Init() tea.Cmd { return nil }

var setupLabels = map[field]string{
	fInterface: "Network interface",
	fMode:      "Mode",
	fTarget:    "MITM target",
	fGateway:   "MITM gateway",
	fScan:      "Scan for devices",
	fRefresh:   "Dashboard refresh",
	fReport:    "Report on exit",
	fRemember:  "Remember settings",
	fHistory:   "Save session history",
}

func (m setupModel) tooSmall() bool { return m.width < 38 || m.height < 11 }

func (m setupModel) fits() bool {
	if m.tooSmall() {
		return false
	}
	return !m.settings.MITM || m.height >= 12
}

func (m *setupModel) move(step int) {
	visible := m.fields()
	i := slices.Index(visible, m.selected)
	if i < 0 {
		i = 0
	}
	m.selected = visible[(i+step+len(visible))%len(visible)]
	m.err = ""
}

func (m *setupModel) change(step int) {
	switch m.selected {
	case fInterface:
		next := m.devices[(m.index+step+len(m.devices))%len(m.devices)].name
		if next != m.settings.Interface {
			m.hosts = nil // results belong to the previous interface
		}
		m.index = (m.index + step + len(m.devices)) % len(m.devices)
		m.settings.Interface = next
	case fMode:
		m.settings.MITM = !m.settings.MITM
	case fRefresh:
		i := slices.Index(refreshOptions, m.settings.RefreshMS)
		m.settings.RefreshMS = refreshOptions[(i+step+len(refreshOptions))%len(refreshOptions)]
	case fReport:
		i := slices.Index(reportOptions, m.settings.Report)
		m.settings.Report = reportOptions[(i+step+len(reportOptions))%len(reportOptions)]
	case fRemember:
		m.remember = !m.remember
	case fHistory:
		m.settings.Storage.Enabled = !m.settings.Storage.Enabled
	}
	m.err = ""
}

func (m *setupModel) typeText(runes []rune) {
	var value *string
	switch m.selected {
	case fTarget:
		value = &m.settings.Target
	case fGateway:
		value = &m.settings.Gateway
	default:
		return
	}
	for _, r := range runes {
		// IPv4 only: keep typing simple and reject junk at the source.
		if (r >= '0' && r <= '9') || r == '.' {
			if len(*value) < 15 {
				*value += string(r)
			}
		}
	}
	m.err = ""
}

func (m *setupModel) backspace() {
	var value *string
	switch m.selected {
	case fTarget:
		value = &m.settings.Target
	case fGateway:
		value = &m.settings.Gateway
	default:
		return
	}
	if len(*value) > 0 {
		*value = (*value)[:len(*value)-1]
	}
	m.err = ""
}

func (m *setupModel) startScan() tea.Cmd {
	if !m.fits() {
		m.err = "Enlarge the terminal to 38×12 before scanning."
		return nil
	}
	if m.settings.Interface == "" || m.settings.Interface == "any" {
		m.err = "Choose a real interface before scanning."
		return nil
	}
	if m.scanCancel != nil {
		m.scanCancel()
	}
	m.scanID++
	id := m.scanID
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	m.scanCancel = cancel
	m.scanning = true
	m.picker = false
	m.err = ""
	iface := m.settings.Interface
	var cfg *discovery.ScanConfig
	if len(m.hosts) > 0 {
		cfg = &discovery.ScanConfig{KnownHosts: slices.Clone(m.hosts)}
	}
	return func() tea.Msg {
		defer cancel()
		var gateway string
		if gw, err := findGateway(iface); err == nil && gw.IsValid() {
			gateway = gw.String()
		}
		hosts, err := scanNetwork(ctx, iface, cfg)
		return scanDoneMsg{id: id, hosts: hosts, gateway: gateway, err: err}
	}
}

func (m *setupModel) cancelScan() {
	if m.scanCancel != nil {
		m.scanCancel()
		m.scanCancel = nil
	}
	m.scanID++ // ignore a result that is already in flight
	m.scanning = false
}

func pickerRowsCount(height, count int) int {
	rows := height - 2 - 4
	if rows < 1 {
		rows = 1
	}
	if rows > count {
		rows = count
	}
	return rows
}

func clampPickerOffset(index, off, height, count int) int {
	rows := pickerRowsCount(height, count)
	if index < off {
		off = index
	}
	if index >= off+rows {
		off = index - rows + 1
	}
	maxOffset := count - rows
	if maxOffset < 0 {
		maxOffset = 0
	}
	return min(max(off, 0), maxOffset)
}

func (m setupModel) pickerRows() int {
	return pickerRowsCount(m.height, len(m.hosts))
}

func (m *setupModel) clampPicker() {
	m.pickerOff = clampPickerOffset(m.pickerIndex, m.pickerOff, m.height, len(m.hosts))
}

func (m *setupModel) movePicker(step int) {
	if len(m.hosts) == 0 {
		return
	}
	m.pickerIndex = (m.pickerIndex + step + len(m.hosts)) % len(m.hosts)
	m.clampPicker()
}

func (m *setupModel) choose() {
	if len(m.hosts) == 0 {
		return
	}
	ip := m.hosts[m.pickerIndex].IP.String()
	m.picker = false
	m.selected = fTarget
	if ip == m.settings.Gateway {
		m.err = "That address is the gateway; choose a different target."
		return
	}
	m.settings.Target = ip
	m.err = ""
}

func (m setupModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case scanDoneMsg:
		if msg.id != m.scanID {
			return m, nil
		}
		m.scanning = false
		m.scanCancel = nil
		if msg.gateway != "" && m.settings.Gateway == "" {
			m.settings.Gateway = msg.gateway
		}
		switch {
		case msg.err != nil && errors.Is(msg.err, context.Canceled):
			return m, nil
		case msg.err != nil && errors.Is(msg.err, context.DeadlineExceeded):
			m.err = "Scan timed out. Try again, or type the target."
			return m, nil
		case msg.err != nil:
			m.err = "Scan failed: " + msg.err.Error()
			return m, nil
		}
		prevSelected := ""
		if m.pickerIndex >= 0 && m.pickerIndex < len(m.hosts) {
			prevSelected = m.hosts[m.pickerIndex].IP.String()
		}
		merged := mergeHosts(m.hosts, msg.hosts)
		if len(merged) == 0 {
			m.err = "No devices answered. Try again, or type the target."
			return m, nil
		}
		m.hosts = merged
		m.picker = true
		m.pickerIndex, m.pickerOff = 0, 0
		preferred := m.settings.Target
		if preferred == "" {
			preferred = prevSelected
		}
		for i, host := range m.hosts {
			if host.IP.String() == preferred {
				m.pickerIndex = i
			}
		}
		m.clampPicker()
		return m, nil
	case tea.KeyMsg:
		if m.scanning {
			switch msg.String() {
			case "esc":
				m.cancelScan()
				m.err = "Scan cancelled."
			case "q", "ctrl+c":
				m.cancelScan()
				return m, tea.Quit
			}
			return m, nil
		}
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		}
		if m.tooSmall() {
			return m, nil
		}
		if m.picker {
			switch msg.String() {
			case "up":
				m.movePicker(-1)
			case "down":
				m.movePicker(1)
			case "r":
				return m, m.startScan()
			case "esc":
				m.picker = false
				m.err = ""
			case "enter":
				m.choose()
			}
			return m, nil
		}
		switch msg.String() {
		case "up", "shift+tab":
			m.move(-1)
		case "down", "tab":
			m.move(1)
		case "left":
			m.change(-1)
		case "right":
			m.change(1)
		case " ":
			if m.selected == fMode || m.selected == fRemember || m.selected == fHistory {
				m.change(1)
			}
		case "backspace":
			m.backspace()
		case "ctrl+u":
			if m.selected == fTarget {
				m.settings.Target = ""
			} else if m.selected == fGateway {
				m.settings.Gateway = ""
			}
			m.err = ""
		case "enter":
			if m.selected == fScan {
				if len(m.hosts) > 0 {
					m.picker = true
					m.clampPicker()
					return m, nil
				}
				return m, m.startScan()
			}
			if !m.fits() {
				m.err = "Enlarge the terminal to 38×12 to start MITM."
				return m, nil
			}
			if err := m.settings.validate(); err != nil {
				m.err = err.Error()
				return m, nil
			}
			m.start = true
			return m, tea.Quit
		default:
			if msg.Type == tea.KeyRunes {
				m.typeText(msg.Runes)
			}
		}
	}
	return m, nil
}

func (m setupModel) value(f field) string {
	switch f {
	case fInterface:
		return m.settings.Interface
	case fMode:
		if m.settings.MITM {
			return "MITM"
		}
		return "Passive"
	case fTarget:
		return m.settings.Target
	case fGateway:
		return m.settings.Gateway
	case fScan:
		switch {
		case m.scanning:
			return "Scanning"
		case len(m.hosts) > 0:
			return fmt.Sprintf("%d found", len(m.hosts))
		default:
			return "Scan now"
		}
	case fRefresh:
		return fmt.Sprintf("%d ms", m.settings.RefreshMS)
	case fReport:
		return m.settings.Report
	case fHistory:
		return yesNo(m.settings.Storage.Enabled)
	default:
		if m.remember {
			return "Yes"
		}
		return "No"
	}
}

func (m setupModel) description() string {
	switch m.selected {
	case fInterface:
		return fmt.Sprintf("%d/%d · %s", m.index+1, len(m.devices), m.devices[m.index].detail)
	case fMode:
		return "Passive only observes. MITM redirects traffic and requires root (sudo)."
	case fTarget:
		return "IPv4 to intercept. Type it, or scan and pick below."
	case fGateway:
		return "Usually the router. Must differ from the target."
	case fScan:
		if len(m.hosts) > 0 {
			return "Enter reopens the last scan; use r there to rescan. Requires root."
		}
		return "ARP-scan the local subnet and pick a target. Requires root."
	case fRefresh:
		return "Display only. Rate windows stay fixed."
	case fReport:
		return "Save a session report on exit."
	case fHistory:
		return "Store one-second aggregates and incidents in SQLite."
	default:
		return "Remember preferences for the next launch."
	}
}

var (
	setupActive = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("81"))
	setupMuted  = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	setupWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	setupBad    = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
)

func fitLine(width int) lipgloss.Style {
	return lipgloss.NewStyle().MaxWidth(width).MaxHeight(1)
}

func setupPanel(lines []string, width int) string {
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("99")).
		Padding(0, 2).
		Width(width + 4).
		Render(strings.Join(lines, "\n"))
}

func (m setupModel) View() string {
	if m.tooSmall() {
		return "Enlarge to 38×11 or press q to quit."
	}
	if !m.fits() {
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center,
			"MITM setup needs 38×12.\nEnlarge, or switch Mode back to Passive.\n\nPress q to quit.")
	}
	width := min(64, m.width-6)
	if m.picker {
		return m.pickerView(width)
	}

	title := "GoNetWatch · Setup"
	if width >= 48 {
		title += "   /   Network monitoring"
	}
	body := []string{setupActive.Render(title)}

	msg, style := m.notice, setupWarn
	if m.missing != "" {
		msg = "Unavailable: " + m.missing
	}
	if m.scanning {
		msg, style = fmt.Sprintf("Scanning %s… Esc cancels", m.settings.Interface), setupWarn
	}
	if m.err != "" {
		msg, style = m.err, setupBad
	}
	if msg != "" {
		body = append(body, style.Render(fitLine(width).Render(msg)))
	}

	rows := make([]string, 0, len(m.fields()))
	for _, f := range m.fields() {
		value := m.value(f)
		if f == m.selected && (f == fTarget || f == fGateway) {
			value += "▏"
		}
		cell := fitLine(width - 24).Width(width - 24).Render(value)
		row := fmt.Sprintf("%-19s%s", setupLabels[f], cell)
		if f == m.selected {
			if f == fTarget || f == fGateway || f == fScan {
				rows = append(rows, setupActive.Render("▸ "+row))
			} else {
				rows = append(rows, setupActive.Render("▸ "+row+"‹ ›"))
			}
		} else {
			rows = append(rows, "  "+row)
		}
	}

	hints := "↑↓ Select   ←→ Change   Enter Start   Esc Cancel"
	if width < 48 {
		hints = "↑↓  ←→  Enter  q"
	}
	switch m.selected {
	case fTarget, fGateway:
		hints = "Type IP   Ctrl+U clear   Enter Start   Esc Cancel"
	case fScan:
		if len(m.hosts) > 0 {
			hints = "Enter Open list   Esc Cancel"
		} else {
			hints = "Enter Scan   Esc Cancel"
		}
	}
	if m.editing {
		hints = strings.Replace(hints, "Enter Start", "Enter Save", 1)
	}

	budget := m.height - 2
	if len(body)+1+len(rows)+1 <= budget {
		body = append(body, "")
	}
	body = append(body, rows...)
	if len(body)+2+1 <= budget {
		body = append(body, setupMuted.Render(strings.Repeat("─", width)), fitLine(width).Render(m.description()))
	}
	if len(body)+1 <= budget {
		body = append(body, setupMuted.Render(fitLine(width).Render(hints)))
	}
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, setupPanel(body, width))
}

func (m setupModel) pickerView(width int) string {
	return renderPickerView(m.hosts, m.settings.Gateway, m.pickerIndex, m.pickerOff, width, m.width, m.height)
}

func renderPickerView(hosts []discovery.Host, gateway string, pickerIndex, pickerOff, width, termWidth, termHeight int) string {
	rows := pickerRowsCount(termHeight, len(hosts))
	end := min(pickerOff+rows, len(hosts))
	lines := []string{
		setupActive.Render(fitLine(width).Render(fmt.Sprintf("Select MITM target · %d found", len(hosts)))),
	}
	for i := pickerOff; i < end; i++ {
		host := hosts[i]
		label := host.IP.String()
		if width >= 46 {
			label = fmt.Sprintf("%-15s %s", label, host.MAC)
		}
		if gateway != "" && host.IP.String() == gateway {
			label += "  (gateway)"
		}
		label = fitLine(width - 2).Render(label)
		if i == pickerIndex {
			lines = append(lines, setupActive.Render("▸ "+label))
		} else {
			lines = append(lines, "  "+label)
		}
	}
	if len(hosts) > rows {
		lines = append(lines, setupMuted.Render(fmt.Sprintf("%d/%d · ↑↓ scroll", pickerIndex+1, len(hosts))))
	}
	hints := "↑↓ Select   Enter Use   r Rescan   Esc Back"
	if width < 48 {
		hints = "↑↓  Enter  r  Esc"
	}
	lines = append(lines, setupMuted.Render(fitLine(width).Render(hints)))
	return lipgloss.Place(termWidth, termHeight, lipgloss.Center, lipgloss.Center, setupPanel(lines, width))
}

// mergeHosts combines existing and newly discovered hosts by IP so rescanning
// accumulates devices instead of dropping hosts that slept through one sweep.
// Newer MAC entries win when a host reappears with an updated NIC.
func mergeHosts(existing, fresh []discovery.Host) []discovery.Host {
	if len(existing) == 0 {
		return fresh
	}
	if len(fresh) == 0 {
		return existing
	}
	byIP := make(map[string]discovery.Host, len(existing)+len(fresh))
	for _, h := range existing {
		byIP[h.IP.String()] = h
	}
	for _, h := range fresh {
		byIP[h.IP.String()] = h
	}
	out := make([]discovery.Host, 0, len(byIP))
	for _, h := range byIP {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b discovery.Host) int {
		return bytes.Compare(a.IP.To4(), b.IP.To4())
	})
	return out
}
