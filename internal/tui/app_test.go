package tui

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/discovery"
	"gonetwatch/internal/session"
	"gonetwatch/internal/storage"
	"gonetwatch/internal/supervisor"
)

func fixtureLauncher(t *testing.T) *launcher {
	t.Helper()
	dir := t.TempDir()
	s := DefaultSettings()
	s.Interface = "eth1"
	s.Storage.Path = filepath.Join(dir, "sessions.db")
	s.Reporting.Directory = dir
	a := newLauncher([]device{{name: "eth0"}, {name: "eth1"}}, s)
	a.path = filepath.Join(dir, "config.json")
	a.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	return a
}

// Execute asynchronous storage commands like Bubble Tea, without opening a TTY.
func press(a *launcher, keys ...any) {
	for _, key := range keys {
		msg := tea.KeyMsg{}
		switch k := key.(type) {
		case tea.KeyType:
			msg.Type = k
		case string:
			msg.Type = tea.KeyRunes
			msg.Runes = []rune(k)
		}
		_, cmd := a.Update(msg)
		for cmd != nil {
			_, cmd = a.Update(cmd())
		}
	}
}

func TestLauncherNavigation(t *testing.T) {
	a := fixtureLauncher(t)
	if a.tab != livePage || a.launch || !strings.Contains(a.View(), "eth1") {
		t.Fatal(a.View())
	}
	// Row 3 on Live Monitor (Passive) is Save session history.
	press(a, tea.KeyDown, tea.KeyDown, tea.KeyDown, tea.KeyRight, tea.KeyTab)
	if a.live.settings.Storage.Enabled || a.tab != recordPage {
		t.Fatal("live history toggle or tab failed")
	}
	// Row 2 on Record (Passive) is Duration: 30m -> 1h.
	press(a, tea.KeyDown, tea.KeyDown, tea.KeyRight)
	for _, want := range []int{historyPage, exportPage, settingsPage, livePage, recordPage} {
		press(a, tea.KeyTab)
		if a.tab != want {
			t.Fatalf("tab=%d want=%d", a.tab, want)
		}
	}
	if d, _ := a.rec.length(); d != time.Hour || a.fields[recordPage] != 2 {
		t.Fatal("lost recording draft")
	}
	press(a, tea.KeyShiftTab)
	if a.fields[livePage] != 3 || a.live.settings.Storage.Enabled {
		t.Fatal("lost live draft")
	}
	press(a, "3")
	if !strings.Contains(a.View(), "No saved sessions") {
		t.Fatal(a.View())
	}
	if _, err := os.Stat(a.prefs.Storage.Path); !os.IsNotExist(err) {
		t.Fatal("opening history created a database")
	}
	// Return to Live Monitor, move to explicit ▶ Start Live Monitor row (last row), press Enter.
	press(a, "1", tea.KeyEsc, tea.KeyUp, tea.KeyEnter)
	s, err := loadSettings(a.path)
	if err != nil || s.Storage.Enabled || !a.launch {
		t.Fatalf("start: %+v %v", s, err)
	}
}

func TestLauncherRapidTabAndEditing(t *testing.T) {
	a := fixtureLauncher(t)
	press(a, "2")
	old := a.key(tea.KeyMsg{Type: tea.KeyTab})
	next := a.key(tea.KeyMsg{Type: tea.KeyTab})
	press(a, tea.KeyTab)
	a.Update(next())
	a.Update(old())
	if a.tab != settingsPage || a.busy != "" {
		t.Fatal("tab blocked by stale history read")
	}
	press(a, tea.KeyRight, tea.KeyRight, tea.KeyDown, tea.KeyEnter, tea.KeyCtrlU, "1", "q", "5", tea.KeyTab)
	if a.editor == nil || !a.editor.inline || a.tab != settingsPage || a.editor.value != "1q5" {
		t.Fatalf("text input: %+v", a.editor)
	}
	// Inline editing keeps surrounding form fields visible.
	if !strings.Contains(a.View(), "Retention (days)") {
		t.Fatalf("inline editor hid surrounding form:\n%s", a.View())
	}
	press(a, tea.KeyEsc, tea.KeyDown, "e", tea.KeyCtrlU, "9", tea.KeyEnter, tea.KeyCtrlS)
	s, err := loadSettings(a.path)
	if err != nil || s.Storage.RetentionDays != 9 || s.Storage.Path != a.prefs.Storage.Path {
		t.Fatalf("saved settings: %+v %v", s, err)
	}
}

func TestHistoryReviewExportDelete(t *testing.T) {
	a := fixtureLauncher(t)
	db, err := storage.Open(a.prefs.Storage.Path, true)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Hour).UTC()
	for i, iface := range []string{"eth0", "wlan0"} {
		m := storage.Summary{Start: start.Add(time.Duration(i) * time.Minute), Interface: iface, Options: a.prefs.Options}
		if err = db.Start(&m); err != nil {
			t.Fatal(err)
		}
		m.End = m.Start.Add(10 * time.Second)
		m.Status = "complete"
		m.Bytes = 100
		m.Packets = 1
		if err = db.Save(m, analysis.Batch{Rows: []analysis.Interval{{Start: m.Start, DurationNS: 1e9, Bytes: 100, Packets: 1}}}); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	a.live.devices = nil // Historical workflows must not consult capture devices.
	press(a, "3", "/", "eth0", tea.KeyEnter, tea.KeyEnter, "+", tea.KeyRight)
	if a.review == nil || a.review.s.ID != 1 || a.review.span != 5 || a.review.start == 0 {
		t.Fatalf("review: %+v", a.review)
	}
	press(a, "4")
	if !strings.Contains(a.View(), "Kernel loss") {
		t.Fatal(a.View())
	}
	// Export: change format html -> json, jump up to ▶ Export Report (last row) and press Enter.
	press(a, "e", tea.KeyDown, tea.KeyRight, tea.KeyEsc, tea.KeyUp, tea.KeyEnter)
	if a.tab != exportPage || a.export.id != 1 || a.failed {
		t.Fatal(a.View())
	}
	data, err := os.ReadFile(strings.TrimPrefix(a.notice, "Saved: "))
	if err != nil || !strings.Contains(string(data), `"Interface":"eth0"`) {
		t.Fatalf("selected session not exported: %s %v", data, err)
	}
	press(a, "3", "d", "n")
	if len(a.history.all) != 2 {
		t.Fatal("deleted without confirmation")
	}
	press(a, "d", "y")
	if len(a.history.all) != 1 || a.history.all[0].ID != 2 {
		t.Fatal(a.View())
	}
	a.completed = &a.history.all[0]
	press(a, "1", tea.KeyEsc)
	if a.review != nil || !strings.Contains(a.View(), "wlan0") {
		t.Fatal("stale history after recording review:", a.View())
	}
}

func TestLaunchLayouts(t *testing.T) {
	a := fixtureLauncher(t)
	for _, size := range [][2]int{{38, 11}, {48, 15}, {80, 24}, {120, 32}} {
		a.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		for _, key := range []string{"1", "2", "3", "4", "5"} {
			press(a, key)
			v := a.View()
			if lipgloss.Width(v) > size[0] || lipgloss.Height(v) > size[1] || !strings.Contains(v, "Live") || !strings.Contains(v, "Set") {
				t.Fatalf("%v tab %s:\n%s", size, key, v)
			}
		}
		// Both Live Monitor and Record in MITM mode must fit every terminal size.
		a.live.settings.MITM = true
		a.rec.mitm = true
		a.live.settings.Target, a.live.settings.Gateway = "192.168.1.50", "192.168.1.1"
		for _, key := range []string{"1", "2"} {
			press(a, key)
			v := a.View()
			if lipgloss.Width(v) > size[0] || lipgloss.Height(v) > size[1] {
				t.Fatalf("%v MITM tab %s:\n%s", size, key, v)
			}
		}
		a.live.settings.MITM = false
		a.rec.mitm = false
	}
	// Native MITM device picker must also fit 38×12 through 120×32 without overflow.
	a.mitm.hostsByIface["eth1"] = []discovery.Host{
		{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
		{IP: net.ParseIP("192.168.1.50").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}},
	}
	a.live.settings.Gateway = "192.168.1.1"
	a.live.settings.Target = "192.168.1.50"
	a.mitm.picker = true
	a.mitm.pickerIface = "eth1"
	for _, size := range [][2]int{{38, 12}, {48, 15}, {80, 24}, {120, 32}} {
		a.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		v := a.View()
		if lipgloss.Width(v) > size[0] || lipgloss.Height(v) > size[1] || !strings.Contains(v, "Select MITM Target") {
			t.Fatalf("%v picker:\n%s", size, v)
		}
	}
}

func TestMITMControlAffordancesAndConsistency(t *testing.T) {
	oldRoot := isRoot
	t.Cleanup(func() { isRoot = oldRoot })
	isRoot = func() bool { return false }

	a := fixtureLauncher(t)
	// Switch Live Monitor to MITM.
	press(a, tea.KeyDown, tea.KeyRight)
	v := a.View()
	for _, want := range []string{"‹ MITM ›", "Discover devices", "[ Scan subnet… ]", "Target IP", "[ Enter IPv4… ]", "Gateway IP", "▶ Start Live Monitor", "requires root (sudo)"} {
		if !strings.Contains(v, want) {
			t.Fatalf("Live MITM missing %q:\n%s", want, v)
		}
	}
	// Inputs and action rows must NOT use ‹ › chevrons.
	if strings.Contains(v, "‹ Scan subnet… ›") || strings.Contains(v, "‹ Enter IPv4… ›") {
		t.Fatalf("non-selector rendered with selector chevrons:\n%s", v)
	}
	// Non-root warning disappears when root.
	isRoot = func() bool { return true }
	if strings.Contains(a.View(), "requires root (sudo)") {
		t.Fatalf("root warning shown when running as root:\n%s", a.View())
	}

	// Move to Target IP (row 3) without editing: pressing "2" still switches to Record tab!
	press(a, tea.KeyDown, tea.KeyDown)
	if a.fields[livePage] != 3 {
		t.Fatalf("expected Target IP row 3, got %d", a.fields[livePage])
	}
	press(a, "2")
	if a.tab != recordPage {
		t.Fatalf("number key hijacked when not editing Target IP: tab=%d", a.tab)
	}

	// Back on Live Monitor, press Enter on Target IP -> enters inline edit while keeping form visible.
	press(a, "1", tea.KeyEnter)
	if a.editor == nil || !a.editor.inline {
		t.Fatalf("Target IP did not open inline editor: %+v", a.editor)
	}
	editView := a.View()
	if !strings.Contains(editView, "Gateway IP") || !strings.Contains(editView, "Type IPv4") {
		t.Fatalf("inline edit view missing context or footer:\n%s", editView)
	}
	// Typing "2" while inline editing appends to IP instead of switching tabs.
	press(a, "192.168.1.50")
	if a.tab != livePage || a.editor.value != "192.168.1.50" {
		t.Fatalf("inline typing broken: tab=%d editor=%+v", a.tab, a.editor)
	}
	press(a, tea.KeyEnter)
	if a.editor != nil || a.live.settings.Target != "192.168.1.50" || a.fields[livePage] != 4 {
		t.Fatalf("after inline target edit: target=%q field=%d editor=%+v", a.live.settings.Target, a.fields[livePage], a.editor)
	}
}

func TestMITMSharedCacheAndAutoGateway(t *testing.T) {
	hosts := []discovery.Host{
		{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
		{IP: net.ParseIP("192.168.1.50").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}},
		{IP: net.ParseIP("192.168.1.73").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 3}},
	}
	withFakeScan(t, hosts, "192.168.1.1", nil)

	a := fixtureLauncher(t)
	// Toggle Live Monitor Mode -> MITM: gateway auto-fills from findGateway without scanning!
	press(a, tea.KeyDown, tea.KeyRight)
	if a.live.settings.Gateway != "192.168.1.1" || !a.mitm.gatewayAuto {
		t.Fatalf("gateway not auto-detected on MITM toggle: gw=%q auto=%v", a.live.settings.Gateway, a.mitm.gatewayAuto)
	}
	if !strings.Contains(a.View(), "auto") {
		t.Fatalf("auto tag missing on auto-detected gateway:\n%s", a.View())
	}

	// Row 2 is Discover devices -> press Enter to scan and open native picker.
	press(a, tea.KeyDown, tea.KeyEnter)
	if !a.mitm.picker || len(a.mitm.hosts("eth1")) != 3 {
		t.Fatalf("scan did not open picker: picker=%v hosts=%d notice=%q", a.mitm.picker, len(a.mitm.hosts("eth1")), a.notice)
	}
	// Default picker pins .1 (gateway) at the bottom and pre-selects .50 (index 0).
	if got := a.mitm.selectedIP(a.live.settings.Target, a.live.settings.Gateway); got != "192.168.1.50" || a.mitm.pickerIndex != 0 {
		t.Fatalf("picker pre-selected index %d (%s), expected index 0 (192.168.1.50)", a.mitm.pickerIndex, got)
	}
	pv := a.View()
	if !strings.Contains(pv, "Select MITM Target") || !strings.Contains(pv, "gateway") {
		t.Fatalf("native picker missing header or gateway badge:\n%s", pv)
	}
	// Moving down/up skips gateway (.1 at bottom -> wraps .50 <-> .73).
	press(a, tea.KeyDown)
	if got := a.mitm.selectedIP(a.live.settings.Target, a.live.settings.Gateway); got != "192.168.1.73" || a.mitm.pickerIndex != 1 {
		t.Fatalf("expected index 1 (192.168.1.73), got %d (%s)", a.mitm.pickerIndex, got)
	}
	press(a, tea.KeyDown)
	if got := a.mitm.selectedIP(a.live.settings.Target, a.live.settings.Gateway); got != "192.168.1.50" || a.mitm.pickerIndex != 0 {
		t.Fatalf("expected wrap skipping gateway back to index 0 (192.168.1.50), got %d (%s)", a.mitm.pickerIndex, got)
	}
	// Filter in picker with "/" matches .73, Esc clears filter.
	press(a, "/", "73", tea.KeyEnter)
	if got := a.mitm.filteredHosts(); len(got) != 1 || got[0].IP.String() != "192.168.1.73" {
		t.Fatalf("picker filter failed: %+v", got)
	}
	press(a, tea.KeyEsc)
	if len(a.mitm.filteredHosts()) != 3 {
		t.Fatalf("Esc did not clear picker filter")
	}
	// Pick .50 with Enter.
	press(a, tea.KeyEnter)
	if a.mitm.picker || a.live.settings.Target != "192.168.1.50" {
		t.Fatalf("picked target=%q picker=%v", a.live.settings.Target, a.mitm.picker)
	}

	// Switch to Record tab and enable MITM -> shared target, gateway, AND cached 3 hosts appear immediately!
	press(a, "2", tea.KeyDown, tea.KeyRight)
	rv := a.View()
	for _, want := range []string{"[ Pick from 3 found… ]", "[ 192.168.1.50 ]", "[ 192.168.1.1 ]", "● Start Recording"} {
		if !strings.Contains(rv, want) {
			t.Fatalf("Record MITM missing shared state %q:\n%s", want, rv)
		}
	}

	// Manually overriding Gateway IP clears the auto flag.
	press(a, tea.KeyDown, tea.KeyDown, tea.KeyDown, tea.KeyEnter, tea.KeyCtrlU, "192.168.1.254", tea.KeyEnter)
	if a.live.settings.Gateway != "192.168.1.254" || a.mitm.gatewayAuto {
		t.Fatalf("manual gateway did not clear auto flag: gw=%q auto=%v", a.live.settings.Gateway, a.mitm.gatewayAuto)
	}
}

func TestPickerGatewayOnlyStaysOpen(t *testing.T) {
	hosts := []discovery.Host{
		{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
	}
	withFakeScan(t, hosts, "192.168.1.1", nil)
	a := fixtureLauncher(t)
	press(a, tea.KeyDown, tea.KeyRight, tea.KeyDown, tea.KeyEnter) // Scan
	if !a.mitm.picker {
		t.Fatal("picker did not open")
	}
	press(a, tea.KeyEnter)
	if !a.mitm.picker || a.live.settings.Target != "" || !strings.Contains(a.mitm.pickerNotice, "Gateway") {
		t.Fatalf("selecting sole gateway should stay in picker with notice: picker=%v target=%q notice=%q", a.mitm.picker, a.live.settings.Target, a.mitm.pickerNotice)
	}
}

func TestRecordMITMModeAndValidation(t *testing.T) {
	a := fixtureLauncher(t)
	a.live.devices = []device{{name: "any"}, {name: "eth0"}}
	a.rec.iface = 0 // "any"

	press(a, "2")
	if a.rec.mitm || !strings.Contains(a.View(), "Passive") {
		t.Fatalf("record should default to Passive:\n%s", a.View())
	}
	// Row 1 is Mode; toggle Passive -> MITM.
	press(a, tea.KeyDown, tea.KeyRight)
	if !a.rec.mitm || !strings.Contains(a.View(), "Target IP") || !strings.Contains(a.View(), "Discover devices") {
		t.Fatalf("MITM fields did not appear:\n%s", a.View())
	}
	// Jump to ● Start Recording (last row) without target/gateway -> fails validation.
	press(a, tea.KeyEsc, tea.KeyUp, tea.KeyEnter)
	if a.launch || !a.failed {
		t.Fatalf("started MITM without valid config: launch=%v notice=%q", a.launch, a.notice)
	}
	// Edit Target IP (row 3): invalid IP stays in inline editor.
	a.fields[recordPage] = 3
	press(a, tea.KeyEnter, "notip", tea.KeyEnter)
	if a.editor == nil || !a.failed {
		t.Fatalf("editor accepted invalid IP: editor=%+v notice=%q", a.editor, a.notice)
	}
	// Enter valid target; focus advances to Gateway IP (row 4) because gateway is blank.
	press(a, tea.KeyCtrlU, "192.168.1.50", tea.KeyEnter)
	if a.editor != nil || a.live.settings.Target != "192.168.1.50" || a.fields[recordPage] != 4 {
		t.Fatalf("after target edit: target=%q field=%d editor=%+v", a.live.settings.Target, a.fields[recordPage], a.editor)
	}
	// Enter same address as gateway; interface is "any", so "any" is rejected on Start Recording.
	press(a, tea.KeyEnter, "192.168.1.50", tea.KeyEnter, tea.KeyEsc, tea.KeyUp, tea.KeyEnter)
	if a.launch || !strings.Contains(a.notice, `"any"`) {
		t.Fatalf("accepted any interface in MITM: launch=%v notice=%q", a.launch, a.notice)
	}
	// Switch interface from "any" -> "eth0"; now target==gateway must be rejected.
	press(a, tea.KeyEsc, tea.KeyRight, tea.KeyUp, tea.KeyEnter)
	if a.launch || !strings.Contains(a.notice, "different") {
		t.Fatalf("accepted target==gateway: launch=%v notice=%q", a.launch, a.notice)
	}
	// Fix gateway -> Start Recording succeeds.
	a.live.settings.Gateway = "192.168.1.1"
	press(a, tea.KeyEnter)
	if !a.launch || a.failed {
		t.Fatalf("valid MITM recording did not launch: launch=%v notice=%q", a.launch, a.notice)
	}
	// Switching back to Passive hides MITM fields and permits "any".
	a.launch = false
	a.rec.iface = 0 // "any"
	a.fields[recordPage] = 1
	press(a, tea.KeyLeft)
	if a.rec.mitm || strings.Contains(a.View(), "Target IP") {
		t.Fatalf("MITM rows did not hide in Passive mode:\n%s", a.View())
	}
	press(a, tea.KeyEsc, tea.KeyUp, tea.KeyEnter)
	if !a.launch {
		t.Fatalf("passive recording on any failed: notice=%q", a.notice)
	}
}

type fakeMITMSession struct {
	iface, target, gateway string
	applied                bool
	paused                 bool
	closed                 bool
}

func (f *fakeMITMSession) Apply(m *session.Monitor) {
	f.applied = true
	m.Filter = "not ether src aa:bb:cc:dd:ee:ff"
	m.Target = f.target
	m.TargetMAC = "11:22:33:44:55:66"
}
func (f *fakeMITMSession) IsPaused() bool               { return f.paused }
func (f *fakeMITMSession) IsMismatch() bool             { return false }
func (f *fakeMITMSession) IPv6Status() (bool, int)      { return true, 2 }
func (f *fakeMITMSession) TargetTimeout() time.Duration { return 10 * time.Second }
func (f *fakeMITMSession) Close()                       { f.closed = true }

func TestRunRecordingMITMEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte("#!/bin/sh\nexec /bin/sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}

	oldMITM, oldProg := startMITMSession, runRecordingProgram
	t.Cleanup(func() {
		startMITMSession, runRecordingProgram = oldMITM, oldProg
	})

	var fake *fakeMITMSession
	startMITMSession = func(iface, target, gateway string, cfg supervisor.Config, quiet bool) (mitmSession, error) {
		fake = &fakeMITMSession{iface: iface, target: target, gateway: gateway}
		return fake, nil
	}
	var seenOnline, seenOffline string
	runRecordingProgram = func(ctx context.Context, model recording) error {
		model.dash.width, model.dash.height = 80, 24
		seenOnline = model.View()
		fake.paused = true
		seenOffline = model.View()
		return nil
	}

	a := fixtureLauncher(t)
	a.tab = recordPage
	a.rec.iface = 0 // eth0
	a.rec.mitm = true
	a.live.settings.Target = "192.168.1.50"
	a.live.settings.Gateway = "192.168.1.1"
	a.rec.export = true
	a.rec.format = "html"

	a.runRecording(context.Background())

	if fake == nil || !fake.applied || !fake.closed {
		t.Fatalf("MITM lifecycle incomplete: %+v", fake)
	}
	if fake.iface != "eth0" || fake.target != "192.168.1.50" || fake.gateway != "192.168.1.1" {
		t.Fatalf("unexpected MITM params: %+v", fake)
	}
	if !strings.Contains(seenOnline, "MITM 192.168.1.50") || !strings.Contains(seenOnline, "online") {
		t.Fatalf("online recording view missing MITM info:\n%s", seenOnline)
	}
	if !strings.Contains(seenOffline, "OFFLINE") {
		t.Fatalf("offline recording view missing OFFLINE:\n%s", seenOffline)
	}
	if a.failed || a.completed == nil || a.completed.Target != "192.168.1.50" {
		t.Fatalf("recording completion failed: failed=%v notice=%q completed=%+v", a.failed, a.notice, a.completed)
	}
	reportPath := strings.TrimPrefix(a.notice, "Report saved: ")
	html, err := os.ReadFile(reportPath)
	if err != nil || !strings.Contains(string(html), "MITM target") || !strings.Contains(string(html), "192.168.1.50") {
		t.Fatalf("exported HTML missing MITM target: %v", err)
	}
	if !strings.Contains(a.View(), "MITM 192.168.1.50") {
		t.Fatalf("completion screen missing MITM target:\n%s", a.View())
	}
	// Review from completion screen and verify MITM target appears in Review and History search.
	press(a, "1")
	if a.review == nil || !strings.Contains(a.View(), "MITM 192.168.1.50") {
		t.Fatalf("review screen missing MITM target:\n%s", a.View())
	}
	press(a, tea.KeyEsc, "/", "mitm", tea.KeyEnter)
	if len(a.history.visible) != 1 || !strings.Contains(a.View(), "MITM 192.168.1.50") {
		t.Fatalf("history search for mitm failed: visible=%d view:\n%s", len(a.history.visible), a.View())
	}
}
