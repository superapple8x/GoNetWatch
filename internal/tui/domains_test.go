package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/models"
)

func domainFixture() AnalysisModel {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.width, m.height, m.tab = 80, 24, 3
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	c := analysis.DNSCounts{Queries: 4, Responses: 4, Errors: 1, Samples: 4, RTT: 72 * time.Millisecond, Types: [6]int64{0, 3, 1}, Codes: [16]int64{3, 0, 0, 1}}
	m.dns = analysis.DNSSnapshot{DNSCounts: c, Rows: map[string]analysis.DomainStats{
		"app.example":     {LastSeen: now, SNI: 1, DNSCounts: analysis.DNSCounts{Queries: 3, Responses: 3, Samples: 3, RTT: 48 * time.Millisecond, Types: [6]int64{0, 3}, Codes: [16]int64{3}}},
		"missing.example": {LastSeen: now.Add(-time.Second), DNSCounts: analysis.DNSCounts{Queries: 1, Responses: 1, Samples: 1, RTT: 24 * time.Millisecond, Errors: 1, Types: [6]int64{0, 0, 1}, Codes: [16]int64{0, 0, 0, 1}}},
		"cached.example":  {LastSeen: now.Add(-2 * time.Second), SNI: 1},
	}, Trend: make([]analysis.DNSSecond, 60)}
	m.dns.Trend[59] = analysis.DNSSecond{Queries: 4, Names: 3, Responses: 4, Errors: 1, RTT: c.RTT, Samples: 4}
	m.orderDNS("")
	return m
}

func pressDomain(m *AnalysisModel, keys ...string) {
	for _, key := range keys {
		k := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
		switch key {
		case "enter":
			k.Type = tea.KeyEnter
		case "esc":
			k.Type = tea.KeyEsc
		case " ":
			k.Type = tea.KeySpace
		}
		next, _ := m.Update(k)
		*m = next.(AnalysisModel)
	}
}

func TestDomainsLayout(t *testing.T) {
	m := domainFixture()
	for _, size := range [][2]int{{48, 15}, {80, 24}, {120, 35}} {
		m.width, m.height = size[0], size[1]
		v := ansi.Strip(m.View())
		if m.width >= 80 {
			for _, line := range strings.Split(v, "\n") {
				if strings.Contains(line, ".example") && lipgloss.Width(line) != m.width-2 {
					t.Fatalf("misaligned %q", line)
				}
			}
		}
		if lipgloss.Width(v) > m.width || lipgloss.Height(v) != m.height || !strings.Contains(v, "18ms") || !strings.Contains(v, "25.0%") || !strings.Contains(v, "cached.example") || strings.Count(v, "app.example") != 1 {
			t.Fatal(v)
		}
		if m.width >= 80 && (!strings.Contains(v, "NXDOMAIN") || !strings.Contains(v, "DNS SNI") || !strings.Contains(v, "—")) {
			t.Fatal(v)
		}
	}
}

func TestDomainsControls(t *testing.T) {
	m := domainFixture()
	pressDomain(&m, "s", "s", "s")
	if m.selectedDNS() != "missing.example" || m.dnsNames[2] != "cached.example" {
		t.Fatal(m.dnsNames)
	}
	pressDomain(&m, "enter")
	if !strings.Contains(m.snapshot, "NXDOMAIN 1") || !strings.Contains(m.snapshot, "Samples 1") {
		t.Fatal(m.snapshot)
	}
	pressDomain(&m, "esc", "/", "cached", "enter")
	if m.rowCount() != 1 || !strings.Contains(m.View(), "25.0%") {
		t.Fatal(m.View())
	}
	pressDomain(&m, "esc", "f")
	if !m.fullscreen || strings.Contains(m.View(), "DNS health") {
		t.Fatal(m.View())
	}
	pressDomain(&m, "esc", "r")
	if m.fullscreen || !strings.Contains(m.View(), "Raw log") {
		t.Fatal(m.View())
	}
	pressDomain(&m, "r")
	m.dns.Rows["printer.local"] = analysis.DomainStats{SNI: 1}
	m.dns.Rows["1.in-addr.arpa"] = analysis.DomainStats{SNI: 1}
	pressDomain(&m, "l", "d")
	if m.rowCount() != 5 {
		t.Fatal(m.View())
	}
}

func TestDomainsFrozenWindows(t *testing.T) {
	s := analysis.NewTrafficStats()
	s.EnableDNS()
	now := time.Now()
	s.ProcessPacket(models.PacketData{Timestamp: now.Add(-20 * time.Second), SNI: "old.example"})
	s.ProcessPacket(models.PacketData{Timestamp: now, SNI: "new.example"})
	s.Close()
	m := NewAnalysisModel(s, "eth0", "", 0)
	m.width, m.height = 80, 24
	pressDomain(&m, "4", "j", " ")
	if m.selectedDNS() != "old.example" || !strings.Contains(m.View(), "No DNS observed") {
		t.Fatal(m.View())
	}
	// Expire all live state before switching between frozen windows.
	s.DNSWindow(now.Add(time.Hour), 300)
	pressDomain(&m, "1", "4", "w")
	if m.rowCount() != 2 || m.span != 1 || m.dnsSpan != 2 {
		t.Fatal(m.View())
	}
	pressDomain(&m, "w")
	if m.rowCount() != 1 || m.selectedDNS() != "new.example" {
		t.Fatal(m.View())
	}
	pressDomain(&m, " ")
	if m.rowCount() != 0 {
		t.Fatal(m.View())
	}
}

func TestDomainsFallbackAndLoss(t *testing.T) {
	m := domainFixture()
	m.dns.Partial = true
	if !strings.Contains(m.View(), "Partial") {
		t.Fatal(m.View())
	}
	m.dns = analysis.DNSSnapshot{}
	m.domainLog = []analysis.DomainEntry{{Hostname: "legacy.example", Source: "SNI"}}
	if strings.Contains(m.View(), "DNS health") || !strings.Contains(m.View(), "legacy.example") {
		t.Fatal(m.View())
	}
}

func TestDNSAlertStatus(t *testing.T) {
	m := domainFixture()
	m.tab = 4
	now := time.Now()
	m.alerts = []analysis.Alert{{Type: analysis.AnomalyDNSLatency, Source: "DNS", Message: "DNS mean RTT", Timestamp: now}}
	if !strings.Contains(m.View(), "Warning") {
		t.Fatal(m.View())
	}
	recovered := now.Add(time.Minute)
	m.alerts[0].Recovered = &recovered
	pressDomain(&m, "enter")
	if !strings.Contains(m.snapshot, "Recovered at") || !strings.Contains(m.snapshot, "DNS_HIGH_LATENCY") {
		t.Fatal(m.snapshot)
	}
}
