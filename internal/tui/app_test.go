package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/storage"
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
	press(a, tea.KeyDown, tea.KeyDown, tea.KeyDown, tea.KeyRight, tea.KeyTab)
	if a.live.settings.Storage.Enabled || a.tab != recordPage {
		t.Fatal("live history toggle or tab failed")
	}
	press(a, tea.KeyDown, tea.KeyRight)
	for _, want := range []int{historyPage, exportPage, settingsPage, livePage, recordPage} {
		press(a, tea.KeyTab)
		if a.tab != want {
			t.Fatalf("tab=%d want=%d", a.tab, want)
		}
	}
	if d, _ := a.rec.length(); d != time.Hour || a.fields[recordPage] != 1 {
		t.Fatal("lost recording draft")
	}
	press(a, tea.KeyShiftTab)
	if a.live.selected != fHistory || a.live.settings.Storage.Enabled {
		t.Fatal("lost live draft")
	}
	press(a, "3")
	if !strings.Contains(a.View(), "No saved sessions") {
		t.Fatal(a.View())
	}
	if _, err := os.Stat(a.prefs.Storage.Path); !os.IsNotExist(err) {
		t.Fatal("opening history created a database")
	}
	press(a, "1", tea.KeyEnter)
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
	if a.editor == nil || a.tab != settingsPage || a.editor.value != "1q5" {
		t.Fatalf("text input: %+v", a.editor)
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
	press(a, "e", tea.KeyDown, tea.KeyRight, tea.KeyEnter)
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
	}
}
