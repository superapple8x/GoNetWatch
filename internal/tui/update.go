package tui

import (
	"gonetwatch/internal/supervisor"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

var tabs = [...]string{"Overview", "Traffic", "Protocols", "Domains", "Alerts"}
var spans = [...]int{10, 60, 300}

func (m *AnalysisModel) refresh() {
	m.elapsed = time.Since(m.stats.GetStartTime())
	m.metrics = m.stats.GetMetrics()
	m.totalBytes = m.stats.GetTotalDataTransferred()
	m.rejected, m.dropped = m.stats.LossCounts()
	m.topTalkers = m.stats.GetTopTalkers(100)
	m.portStats = m.stats.GetTopPorts(50)
	m.protocols = m.stats.GetProtocolStats()
	// Use the same snapshot for both sides of each protocol percentage.
	m.totalPackets = 0
	for _, p := range m.protocols {
		m.totalPackets += p.Count
	}
	m.domainLog, m.alerts = m.stats.GetDomainLog(), m.stats.GetAlerts()
	if m.mitmTarget != "" {
		m.targetIdle = m.stats.GetIdleDuration(m.mitmTarget)
		timeout := m.targetTimeout
		if timeout <= 0 {
			timeout = supervisor.DefaultTargetTimeout
		}
		m.targetOnline = m.isPaused == nil || !m.isPaused()
		m.targetSuspect = m.targetOnline && m.targetIdle >= timeout
	}
}

func (m AnalysisModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch key := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = key.Width, key.Height
	case TickMsg:
		if !m.frozen && m.stats != nil {
			m.refresh()
			m.clampSelection()
		}
		return m, m.tickCmd()
	case tea.KeyMsg:
		k := key.String()
		if m.quitting {
			switch k {
			case "y", "Y", "n", "N":
				m.SaveReport = strings.EqualFold(k, "y")
				return m, tea.Quit
			case "esc", "q":
				m.quitting = false
			}
			return m, nil
		}
		if m.filtering && k != "ctrl+c" {
			switch k {
			case "enter":
				m.filtering = false
			case "esc":
				m.filtering, m.filter = false, ""
			case "backspace":
				if r := []rune(m.filter); len(r) > 0 {
					m.filter = string(r[:len(r)-1])
				}
			default:
				if key.Type == tea.KeyRunes || key.Type == tea.KeySpace {
					m.filter += string(key.Runes)
				}
			}
			m.offset = 0
			return m, nil
		}
		if m.overlay != "" && k != "ctrl+c" {
			switch k {
			case "esc", "enter", "?", "i", "q":
				m.overlay, m.snapshot = "", ""
			}
			return m, nil
		}
		switch k {
		case "?":
			m.overlay = "Keyboard shortcuts"
		case "i":
			m.overlay = "Session"
		case "f":
			if m.tab == 0 {
				m.fullscreen = !m.fullscreen
			}
		case "m":
			if m.tab == 0 {
				m.smooth = !m.smooth
			}
		case "a":
			if m.tab == 1 {
				m.activeOnly = !m.activeOnly
				m.offset = 0
			}
		case "r", "d", "l":
			if m.tab == 3 {
				switch k {
				case "r":
					m.raw = !m.raw
				case "d":
					m.raw = false
					m.reverse = !m.reverse
				case "l":
					m.raw = false
					m.local = !m.local
				}
				m.offset = 0
			}
		case "o":
			if m.tab == 2 {
				m.otherPorts = !m.otherPorts
				m.offset = 0
			}
		case "enter":
			if m.tab != 0 {
				rows := m.rows()
				if m.offset < len(rows) {
					row := rows[m.offset]
					if row.toggle {
						m.otherPorts = !m.otherPorts
					} else {
						m.overlay, m.snapshot = tabs[m.tab]+" details", row.detail
					}
				}
			}
		case "q", "ctrl+c":
			if m.Settings.Report == "Always" || m.Settings.Report == "Never" {
				m.SaveReport = m.Settings.Report == "Always"
				return m, tea.Quit
			}
			m.quitting = true
		case " ":
			m.frozen = !m.frozen
			if !m.frozen && m.stats != nil {
				m.refresh()
			}
		case "tab", "right", "shift+tab", "left", "1", "2", "3", "4", "5":
			switch k {
			case "tab", "right":
				m.tab = (m.tab + 1) % len(tabs)
			case "shift+tab", "left":
				m.tab = (m.tab + len(tabs) - 1) % len(tabs)
			default:
				m.tab = int(k[0] - '1')
			}
			m.offset, m.filter = 0, ""
			m.fullscreen = false
		case "g":
			if m.tab == 0 {
				m.graph = (m.graph + 1) % 3
			}
		case "w":
			if m.tab == 0 {
				m.span = (m.span + 1) % len(spans)
			}
		case "s":
			if m.tab == 1 {
				m.sortName = !m.sortName
				m.offset = 0
			}
		case "/":
			if m.tab != 0 {
				m.filtering = true
			}
		case "esc":
			m.filter, m.offset, m.fullscreen = "", 0, false
		case "up", "k":
			m.offset = max(0, m.offset-1)
		case "down", "j":
			if m.tab != 0 {
				m.offset++
			}
		case "pgup":
			m.offset = max(0, m.offset-m.pageSize())
		case "pgdown":
			m.offset += m.pageSize()
		case "home":
			m.offset = 0
		case "end":
			m.offset = len(m.rows())
		}
	}
	m.clampSelection()
	return m, nil
}

func (m *AnalysisModel) clampSelection() {
	if m.tab != 0 && m.offset > 0 {
		m.offset = max(0, min(m.offset, len(m.rows())-1))
	}
}
