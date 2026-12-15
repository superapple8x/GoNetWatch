package tui

import (
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/supervisor"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

var tabs = [...]string{"Overview", "Traffic", "Protocols", "Domains", "Alerts"}
var spans = [...]int{10, 60, 300}

func (m *AnalysisModel) refreshCommon() {
	m.elapsed = time.Since(m.stats.GetStartTime())
	m.totalBytes = m.stats.GetTotalDataTransferred()
	m.totalPackets = m.stats.GetTotalPackets()
	m.rejected, m.dropped = m.stats.LossCounts()
	m.alerts = m.stats.GetAlerts()
	if m.mitmTarget != "" {
		m.targetIdle = m.stats.GetIdleDuration(m.mitmTarget)
		timeout := m.targetTimeout
		if timeout <= 0 {
			timeout = supervisor.DefaultTargetTimeout
		}
		m.targetOnline = m.isPaused == nil || !m.isPaused()
		m.targetSuspect = m.targetOnline && m.targetIdle >= timeout
		if m.ipv6Status != nil {
			m.ipv6Active, m.ipv6Count = m.ipv6Status()
		}
	}
}

func (m *AnalysisModel) refreshProtocols() {
	m.protocols = m.stats.GetProtocolStats()
	// Use the same snapshot for both sides of each protocol percentage.
	m.totalPackets = 0
	for _, p := range m.protocols {
		m.totalPackets += p.Count
	}
}

func (m *AnalysisModel) refresh() {
	m.refreshCommon()
	if m.overlay == "Session" {
		m.metrics = m.stats.GetOverviewMetrics()
		return
	}
	switch m.tab {
	case 0:
		m.metrics = m.stats.GetOverviewMetrics()
		m.topTalkers = m.stats.GetTopTalkers(5)
		m.refreshProtocols()
	case 1:
		m.metrics.IPBps = m.stats.GetIPBps()
		m.topTalkers = m.stats.GetTopTalkers(100)
	case 2:
		m.portStats = m.stats.GetTopPorts(50)
		m.refreshProtocols()
	case 3:
		m.refreshDomains()
	case 4:
		// Alerts and header counters already refreshed in refreshCommon.
	}
}

// refreshAll captures a complete snapshot across all tabs before freezing so
// the user can inspect any tab of the paused instant.
func (m *AnalysisModel) refreshAll() {
	m.refreshCommon()
	m.metrics = m.stats.GetMetrics()
	m.topTalkers = m.stats.GetTopTalkers(100)
	m.portStats = m.stats.GetTopPorts(50)
	m.refreshProtocols()
	m.refreshDomains()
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
			if m.showDNS() {
				m.orderDNS("")
			}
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
			if !m.frozen && m.stats != nil {
				m.refresh()
			}
		case "f":
			if m.tab == 0 || m.showDNS() {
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
					m.fullscreen = false
				case "d":
					m.raw = false
					m.reverse = !m.reverse
				case "l":
					m.raw = false
					m.local = !m.local
				}
				if m.showDNS() {
					m.orderDNS("")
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
				if m.showDNS() {
					if m.offset < len(m.dnsNames) {
						m.overlay, m.snapshot = "Domain details", m.dnsDetails(m.dnsNames[m.offset])
					}
					break
				}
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
			if !m.frozen {
				m.frozenDNS = [len(spans)]analysis.DNSSnapshot{}
			}
			if m.stats != nil {
				if m.frozen {
					m.refreshAll()
				} else {
					m.refresh()
				}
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
			m.dnsNames = nil
			if m.frozen && m.showDNS() {
				m.orderDNS("")
			}
			m.fullscreen = false
			if !m.frozen && m.stats != nil {
				m.refresh()
			}
		case "g":
			if m.tab == 0 {
				m.graph = (m.graph + 1) % 3
			}
		case "w":
			if m.tab == 0 {
				m.span = (m.span + 1) % len(spans)
			} else if m.showDNS() {
				m.dnsSpan = (m.dnsSpan + 1) % len(spans)
				if m.frozen {
					m.dns = m.frozenDNS[m.dnsSpan]
					m.orderDNS(m.selectedDNS())
				} else if m.stats != nil {
					m.refreshDomains()
				}
			}
		case "s":
			if m.showDNS() {
				m.dnsSort = (m.dnsSort + 1) % 4
				m.offset = 0
				m.orderDNS("")
			} else if m.tab == 1 {
				m.sortName = !m.sortName
				m.offset = 0
			}
		case "/":
			if m.tab != 0 {
				m.filtering = true
			}
		case "esc":
			if m.showDNS() && m.fullscreen {
				m.fullscreen = false
				break
			}
			m.filter, m.offset, m.fullscreen = "", 0, false
			if m.showDNS() {
				m.orderDNS("")
			}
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
			m.offset = m.rowCount()
		}
	}
	m.clampSelection()
	return m, nil
}

func (m *AnalysisModel) clampSelection() {
	if m.tab != 0 && m.offset > 0 {
		m.offset = max(0, min(m.offset, m.rowCount()-1))
	}
}
