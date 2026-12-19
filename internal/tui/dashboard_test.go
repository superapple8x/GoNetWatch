package tui

import (
	"fmt"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/models"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func TestDashboardLayout(t *testing.T) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.metrics.History = make([]analysis.Sample, analysis.HistorySize)
	for i := range m.metrics.History {
		m.metrics.History[i] = analysis.Sample{Download: float64(i%13) * 1e6, Upload: float64(i%17) * 1e5}
	}
	m.domainLog = []analysis.DomainEntry{{Hostname: strings.Repeat("x", 200), Source: "DNS"}}
	m.protocols = []analysis.ProtocolStat{{Protocol: "UDP", Count: 100}}
	m.totalPackets = 100
	for _, size := range [][2]int{{48, 15}, {80, 24}, {121, 36}} {
		m.width, m.height = size[0], size[1]
		for i := range tabs {
			m.tab = i
			v := m.View()
			if lipgloss.Width(v) > m.width || lipgloss.Height(v) != m.height || !strings.Contains(v, "q quit") {
				t.Fatalf("size %v tab %d: %dx%d\n%s", size, i, lipgloss.Width(v), lipgloss.Height(v), v)
			}
		}
	}
}

func TestDomainNoiseControls(t *testing.T) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.tab, m.width, m.height = 3, 100, 22
	for _, name := range []string{"Example.org.", "example.org", "7.0.0.10.in-addr.arpa", "a.b.ip6.arpa.", "239.255.255.250:1900", "printer.local"} {
		m.domainLog = append(m.domainLog, analysis.DomainEntry{Hostname: name, Source: "DNS"})
	}
	key := func(k string) {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
		m = next.(AnalysisModel)
	}
	rows := m.rows()
	if len(rows) != 1 || !strings.Contains(rows[0].detail, "Observations  2") || !strings.Contains(m.View(), "+2 reverse") {
		t.Fatal(m.View())
	}
	key("d")
	if len(m.rows()) != 3 {
		t.Fatal(m.View())
	}
	key("l")
	if len(m.rows()) != 5 {
		t.Fatal(m.View())
	}
	key("r")
	if len(m.rows()) != 6 || !strings.Contains(m.View(), "Example.org.") {
		t.Fatal(m.View())
	}
}

func TestTrafficColumnsAndDetails(t *testing.T) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.tab, m.height = 1, 24
	ip := "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"
	m.topTalkers = []analysis.IPStat{{IP: "192.0.2.1", Bytes: 1500}, {IP: ip, Bytes: 1500}}
	m.metrics.IPBps = map[string]float64{ip: 1250}
	for _, w := range []int{48, 80, 140} {
		m.width = w
		rows := m.rows()
		pos := func(row tableRow) int {
			left, _, found := strings.Cut(ansi.Strip(row.line), "1.5 KB")
			if !found {
				t.Fatalf("missing volume: %s", row.line)
			}
			return lipgloss.Width(left)
		}
		if pos(rows[0]) != pos(rows[1]) || !strings.Contains(rows[0].line, "—") {
			t.Fatal(m.View())
		}
	}
	m.width = 48
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	m = next.(AnalysisModel)
	if len(m.rows()) != 1 {
		t.Fatal("idle row visible")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(next.(AnalysisModel).snapshot, ip) {
		t.Fatal("detail lost unabridged address")
	}
}

func TestPortGroupingAndSmoothing(t *testing.T) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.tab, m.width, m.height = 2, 80, 24
	m.portStats = []analysis.PortStat{{Port: 443, Bytes: 500}, {Port: 50234, Bytes: 200}}
	m.totalBytes = 700
	if strings.Contains(m.View(), "50234") || !strings.Contains(m.View(), "HTTPS") {
		t.Fatal(m.View())
	}
	m.offset = 1
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if strings.Count(next.View(), "50234") != 1 {
		t.Fatal(next.View())
	}
	values := []float64{-1, -1, 8, 0, 0, 0, 0}
	smoothSeries(values)
	if values[1] != -1 || values[2] != 8 || values[5] != 2 || values[6] != 0 {
		t.Fatal(values)
	}
}

func TestDashboardFreezeAndFilter(t *testing.T) {
	s := analysis.NewTrafficStats()
	defer s.Close()
	m := NewAnalysisModel(s, "eth0", "", 0)
	step := func(msg tea.Msg) { next, _ := m.Update(msg); m = next.(AnalysisModel) }
	key := func(k string) { step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}) }
	step(tea.WindowSizeMsg{Width: 80, Height: 24})
	for i := range 40 {
		s.ProcessPacket(models.PacketData{Length: i + 1, SrcIP: fmt.Sprintf("192.0.2.%d", i)})
	}
	step(TickMsg(time.Now()))
	key(" ")
	s.ProcessPacket(models.PacketData{Length: 500, SrcIP: "new"})
	step(TickMsg(time.Now()))
	key("2")
	key("/")
	key("new")
	if !strings.Contains(m.View(), "No entries") || !m.frozen {
		t.Fatal("paused screen changed")
	}
	step(tea.KeyMsg{Type: tea.KeyEnter})
	key(" ")
	if len(m.rows()) != 1 || m.totalPackets != 41 {
		t.Fatal("resume did not catch up")
	}
	step(tea.KeyMsg{Type: tea.KeyEsc})
	step(tea.KeyMsg{Type: tea.KeyDown})
	if m.offset != 1 || len(m.rows()) != 41 {
		t.Fatal("scroll or clear filter failed")
	}
}

func TestMITMSessionRateIncludesIPv6(t *testing.T) {
	m := NewAnalysisModel(nil, "eth0", "192.168.100.240", 0)
	m.width, m.height = 100, 30
	m.metrics.DownloadBps = 8000
	m.metrics.UploadBps = 2000
	// Only IPv4 is present in the per-IP map; the Session rate must still use
	// the combined Download+Upload totals.
	m.metrics.IPBps = map[string]float64{"192.168.100.240": 1000}
	m.ipv6Active, m.ipv6Count = true, 2
	m.overlay = "Session"
	v := m.View()
	if !strings.Contains(v, "10.0 Kbps") || !strings.Contains(v, "active · 2 target addresses") {
		t.Fatalf("session modal missing combined rate or IPv6 status:\n%s", v)
	}
}

func TestMITMTargetChartTitle(t *testing.T) {
	passive := NewAnalysisModel(nil, "eth0", "", 0)
	passive.width, passive.height = 100, 24
	if !strings.Contains(passive.View(), "Local traffic") {
		t.Fatalf("passive view missing Local traffic:\n%s", passive.View())
	}

	mitm := NewAnalysisModel(nil, "eth0", "192.168.100.240", 0)
	mitm.width, mitm.height = 100, 24
	v := mitm.View()
	if !strings.Contains(v, "Target traffic") || strings.Contains(v, "Local traffic") {
		t.Fatalf("MITM view should show Target traffic:\n%s", v)
	}
	if !strings.Contains(v, "MITM 192.168.100.240") || !strings.Contains(v, "online") {
		t.Fatalf("MITM header missing target and online state:\n%s", v)
	}
	mitm.targetSuspect = true
	if !strings.Contains(mitm.View(), "quiet") {
		t.Fatalf("MITM header missing quiet state:\n%s", mitm.View())
	}
	mitm.targetOnline = false
	if !strings.Contains(mitm.View(), "OFFLINE") {
		t.Fatalf("MITM header missing OFFLINE state:\n%s", mitm.View())
	}
	mitm.width, mitm.height = 48, 15
	compact := mitm.View()
	if lipgloss.Width(compact) > 48 || !strings.Contains(compact, "OFFLINE") {
		t.Fatalf("compact MITM header overflowed or lost OFFLINE:\n%s", compact)
	}
}

func TestRowCountAndCleanFastPath(t *testing.T) {
	if got := clean("192.168.1.10 example.org"); got != "192.168.1.10 example.org" {
		t.Fatalf("clean ASCII: %q", got)
	}
	if got := clean("a\nb\rc\u0085d"); got != "a b c d" {
		t.Fatalf("clean control: %q", got)
	}
	if got := clean("x\x1b[31mred\x1b[0m\x1b]52;c;SGVsbG8=\x07y"); got != "xredy" {
		t.Fatalf("clean ANSI CSI/OSC: %q", got)
	}

	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.width, m.height = 100, 24
	m.topTalkers = []analysis.IPStat{{IP: "10.0.0.1", Bytes: 100}, {IP: "10.0.0.2", Bytes: 200}}
	m.metrics.IPBps = map[string]float64{"10.0.0.2": 800}
	m.portStats = []analysis.PortStat{{Port: 443, Bytes: 500}, {Port: 50000, Bytes: 100}, {Port: 50001, Bytes: 50}}
	m.alerts = []analysis.Alert{{Message: "alert1"}, {Message: "alert2"}}

	for _, tab := range []int{1, 2, 4} {
		m.tab = tab
		if got, want := m.rowCount(), len(m.rows()); got != want {
			t.Fatalf("tab %d: rowCount=%d want %d", tab, got, want)
		}
	}
	m.tab, m.activeOnly = 1, true
	if got, want := m.rowCount(), len(m.rows()); got != want {
		t.Fatalf("tab 1 activeOnly: rowCount=%d want %d", got, want)
	}
	m.tab, m.otherPorts = 2, true
	if got, want := m.rowCount(), len(m.rows()); got != want {
		t.Fatalf("tab 2 otherPorts: rowCount=%d want %d", got, want)
	}
}

func TestOverviewRecentEventsSeverityTags(t *testing.T) {
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.width, m.height = 100, 30
	now := time.Now()
	m.alerts = []analysis.Alert{
		{Timestamp: now, Severity: "Info", Message: "new host observed"},
		{Timestamp: now, Severity: "Warning", Message: "dns latency high"},
		{Timestamp: now, Severity: "Critical", Message: "mitm target mismatch"},
	}
	view := ansi.Strip(m.View())
	for _, want := range []string{"INFO   new host observed", "WARN   dns latency high", "CRIT   mitm target mismatch"} {
		if !strings.Contains(view, want) {
			t.Fatalf("overview missing %q:\n%s", want, view)
		}
	}
}

func TestDomainCategoryFastPath(t *testing.T) {
	cases := map[string]string{
		"":                     "",
		"example.org":          "",
		"1password.com":        "",
		"8.8.8.8":              "",
		"7.0.0.10.in-addr.arpa": "reverse",
		"a.b.ip6.arpa":         "reverse",
		"printer.local":        "local",
		"239.255.255.250:1900": "local",
		"224.0.0.251":          "local",
		"fe80::1":              "local",
		"[fe80::1]:5353":       "local",
		"ff02::fb":             "local",
	}
	for input, want := range cases {
		if got := domainCategory(input); got != want {
			t.Errorf("domainCategory(%q) = %q, want %q", input, got, want)
		}
	}
}
