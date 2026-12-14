package tui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"gonetwatch/internal/discovery"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func TestSetupMissingInterface(t *testing.T) {
	saved := Settings{Interface: "old0", RefreshMS: 500, Report: "Never"}
	m := newSetup([]device{{name: "eth0"}, {name: "lo"}}, saved)
	m.width, m.height = 70, 16
	if !strings.Contains(m.View(), "Unavailable: old0") {
		t.Fatal("missing interface warning")
	}
	for _, k := range []tea.KeyType{tea.KeyLeft, tea.KeyUp, tea.KeyRight, tea.KeyEnter} {
		next, _ := m.Update(tea.KeyMsg{Type: k})
		m = next.(setupModel)
	}
	if !m.start || m.remember || m.settings != (Settings{Interface: "lo", RefreshMS: 500, Report: "Never"}) {
		t.Fatalf("unexpected replacement: %+v", m)
	}
}

func TestSetupLayoutAndCancellation(t *testing.T) {
	m := newSetup([]device{{name: "very-long-interface-name"}}, DefaultSettings())
	for _, size := range [][2]int{{38, 11}, {55, 13}, {80, 24}} {
		m.width, m.height = size[0], size[1]
		view := m.View()
		if lipgloss.Width(view) > m.width || lipgloss.Height(view) > m.height || !strings.Contains(view, "Remember settings") || !strings.Contains(view, "Enter") {
			t.Fatalf("bad layout at %v:\n%s", size, view)
		}
	}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd == nil || next.(setupModel).start {
		t.Fatal("cancel would start monitoring")
	}
}

func TestSetupMITMFlow(t *testing.T) {
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 70, 20
	step := func(msg tea.Msg) {
		t.Helper()
		next, _ := m.Update(msg)
		m = next.(setupModel)
	}

	step(tea.KeyMsg{Type: tea.KeyDown})  // Mode
	step(tea.KeyMsg{Type: tea.KeyRight}) // Passive -> MITM
	if !m.settings.MITM || !strings.Contains(m.View(), "MITM target") {
		t.Fatal("MITM rows did not appear")
	}
	step(tea.KeyMsg{Type: tea.KeyDown}) // target
	step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("192.168.1.50")})
	step(tea.KeyMsg{Type: tea.KeyDown}) // gateway
	step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("192.168.1.1")})
	step(tea.KeyMsg{Type: tea.KeyEnter})

	if !m.start {
		t.Fatalf("MITM settings did not start: %q", m.err)
	}
	if !m.settings.MITM || m.settings.Target != "192.168.1.50" || m.settings.Gateway != "192.168.1.1" {
		t.Fatalf("unexpected MITM settings: %+v", m.settings)
	}
}

func TestSetupMITMValidation(t *testing.T) {
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 70, 20
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(setupModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRight})
	m = next.(setupModel)

	// Starting MITM without an address must stay in setup and explain why.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(setupModel)
	if m.start || !strings.Contains(m.err, "IPv4") || !strings.Contains(m.View(), "IPv4") {
		t.Fatalf("missing validation: start=%v err=%q", m.start, m.err)
	}

	cases := []Settings{
		{Interface: "eth0", MITM: true, Target: "192.168.1.50"},
		{Interface: "eth0", MITM: true, Target: "192.168.1.50", Gateway: "192.168.1.50"},
		{Interface: "eth0", MITM: true, Target: "::1", Gateway: "192.168.1.1"},
		{Interface: "eth0", MITM: true, Target: "0.0.0.0", Gateway: "192.168.1.1"},
		{Interface: "any", MITM: true, Target: "192.168.1.50", Gateway: "192.168.1.1"},
	}
	for _, s := range cases {
		if err := s.validate(); err == nil {
			t.Errorf("accepted invalid settings: %+v", s)
		}
	}
	good := Settings{Interface: "eth0", MITM: true, Target: "192.168.1.50", Gateway: "192.168.1.1"}
	if err := good.validate(); err != nil {
		t.Fatalf("rejected valid MITM settings: %v", err)
	}
}

func TestSetupMITMLayout(t *testing.T) {
	m := newSetup([]device{{name: "very-long-interface-name"}}, DefaultSettings())
	m.settings.MITM = true
	m.settings.Target, m.settings.Gateway = "192.168.1.50", "192.168.1.1"
	for _, size := range [][2]int{{38, 12}, {55, 13}, {80, 24}} {
		m.width, m.height = size[0], size[1]
		view := m.View()
		if lipgloss.Width(view) > m.width || lipgloss.Height(view) > m.height {
			t.Fatalf("MITM setup overflows %v:\n%s", size, view)
		}
		if !strings.Contains(view, "MITM gateway") {
			t.Fatalf("MITM rows missing at %v:\n%s", size, view)
		}
	}
}

func TestSetupEditingHidesRemember(t *testing.T) {
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.editing = true
	m.width, m.height = 70, 20
	for _, f := range m.fields() {
		if f == fRemember {
			t.Fatal("-setup should always save, so Remember settings is hidden")
		}
	}
	if view := m.View(); !strings.Contains(view, "Enter Save") {
		t.Fatalf("-setup hint should say Save:\n%s", view)
	}
}

func withFakeScan(t *testing.T, hosts []discovery.Host, gateway string, scanErr error) {
	t.Helper()
	oldScan, oldGateway := scanNetwork, findGateway
	scanNetwork = func(context.Context, string, *discovery.ScanConfig) ([]discovery.Host, error) {
		return hosts, scanErr
	}
	findGateway = func(string) (netip.Addr, error) {
		if gateway == "" {
			return netip.Addr{}, errors.New("no default route")
		}
		return netip.MustParseAddr(gateway), nil
	}
	t.Cleanup(func() { scanNetwork, findGateway = oldScan, oldGateway })
}

func runScan(t *testing.T, m setupModel) setupModel {
	t.Helper()
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(setupModel)
	if cmd == nil {
		t.Fatalf("scan did not start: %q", m.err)
	}
	next, _ = m.Update(cmd())
	return next.(setupModel)
}

func TestSetupScanAndPick(t *testing.T) {
	hosts := []discovery.Host{
		{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
		{IP: net.ParseIP("192.168.1.50").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}},
	}
	withFakeScan(t, hosts, "192.168.1.1", nil)
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 80, 24
	m.settings.MITM = true
	m.selected = fScan

	m = runScan(t, m)
	if !m.picker || len(m.hosts) != 2 {
		t.Fatalf("scan did not open the picker: %+v", m)
	}
	if m.settings.Gateway != "192.168.1.1" {
		t.Fatalf("gateway not detected: %q", m.settings.Gateway)
	}
	if !strings.Contains(m.View(), "(gateway)") {
		t.Fatalf("picker does not mark the gateway:\n%s", m.View())
	}

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(setupModel)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(setupModel)
	if m.picker || m.settings.Target != "192.168.1.50" {
		t.Fatalf("picked target = %q, picker=%v, err=%q", m.settings.Target, m.picker, m.err)
	}
	if m.selected != fTarget {
		t.Fatalf("selection did not return to the target row: %v", m.selected)
	}
}

func TestSetupScanRejectsGatewayAsTarget(t *testing.T) {
	hosts := []discovery.Host{
		{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
	}
	withFakeScan(t, hosts, "192.168.1.1", nil)
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 80, 24
	m.settings.MITM = true
	m.selected = fScan
	m = runScan(t, m)
	if m.pickerIndex != 0 {
		t.Fatalf("unexpected preselection: %d", m.pickerIndex)
	}
	m.choose()
	if m.picker || m.settings.Target != "" || !strings.Contains(m.err, "gateway") {
		t.Fatalf("gateway was accepted as target: %+v", m)
	}
}

func TestSetupScanFailureKeepsTypedEntry(t *testing.T) {
	withFakeScan(t, nil, "", errors.New("permission denied"))
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 80, 24
	m.settings.MITM = true
	m.selected = fScan
	m = runScan(t, m)
	if m.picker || m.scanning || !strings.Contains(m.err, "Scan failed") || !strings.Contains(m.err, "permission denied") {
		t.Fatalf("scan error not shown: %+v", m)
	}
	// Typing still works after a failed scan.
	m.selected = fTarget
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("192.168.1.50")})
	m = next.(setupModel)
	if m.settings.Target != "192.168.1.50" {
		t.Fatalf("typed target lost: %q", m.settings.Target)
	}
}

func TestSetupScanNoDevices(t *testing.T) {
	withFakeScan(t, nil, "192.168.1.1", nil)
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 80, 24
	m.settings.MITM = true
	m.selected = fScan
	m = runScan(t, m)
	if m.picker || !strings.Contains(m.err, "No devices") {
		t.Fatalf("empty scan not reported: %+v", m)
	}
	if m.settings.Gateway != "192.168.1.1" {
		t.Fatalf("gateway should still be filled: %q", m.settings.Gateway)
	}
}

func TestSetupPickerLayout(t *testing.T) {
	hosts := make([]discovery.Host, 20)
	for i := range hosts {
		hosts[i] = discovery.Host{IP: net.ParseIP(fmt.Sprintf("192.168.1.%d", i+2)).To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, byte(i)}}
	}
	withFakeScan(t, hosts, "192.168.1.1", nil)
	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 38, 12
	m.settings.MITM = true
	m.selected = fScan
	m = runScan(t, m)
	for range 25 {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
		m = next.(setupModel)
	}
	view := m.View()
	if lipgloss.Width(view) > m.width || lipgloss.Height(view) > m.height {
		t.Fatalf("picker overflows 38×12:\n%s", view)
	}
	if !strings.Contains(view, "scroll") {
		t.Fatalf("long device list should scroll:\n%s", view)
	}
}

func TestSetupRescanMergesHostsAndSeedsKnown(t *testing.T) {
	oldScan, oldGateway := scanNetwork, findGateway
	t.Cleanup(func() { scanNetwork, findGateway = oldScan, oldGateway })
	findGateway = func(string) (netip.Addr, error) { return netip.MustParseAddr("192.168.1.1"), nil }

	var seenKnown []int
	call := 0
	scanNetwork = func(_ context.Context, _ string, cfg *discovery.ScanConfig) ([]discovery.Host, error) {
		call++
		if cfg != nil {
			seenKnown = append(seenKnown, len(cfg.KnownHosts))
		} else {
			seenKnown = append(seenKnown, 0)
		}
		if call == 1 {
			return []discovery.Host{
				{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
				{IP: net.ParseIP("192.168.1.20").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}},
			}, nil
		}
		// Second scan misses .20, updates .1 MAC, and finds .240.
		return []discovery.Host{
			{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0xbb, 0, 0, 0, 0, 1}},
			{IP: net.ParseIP("192.168.1.240").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 9}},
		}, nil
	}

	m := newSetup([]device{{name: "eth0"}}, DefaultSettings())
	m.width, m.height = 80, 24
	m.settings.MITM = true
	m.selected = fScan

	m = runScan(t, m)
	if len(m.hosts) != 2 {
		t.Fatalf("initial scan hosts = %d, want 2", len(m.hosts))
	}

	// Trigger rescan ('r') from picker.
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	m = next.(setupModel)
	if cmd == nil {
		t.Fatal("rescan did not start")
	}
	next, _ = m.Update(cmd())
	m = next.(setupModel)

	if len(m.hosts) != 3 {
		t.Fatalf("merged hosts = %d, want 3: %+v", len(m.hosts), m.hosts)
	}
	if m.hosts[0].MAC.String() != "bb:00:00:00:00:01" || m.hosts[1].IP.String() != "192.168.1.20" || m.hosts[2].IP.String() != "192.168.1.240" {
		t.Fatalf("unexpected merged host list: %+v", m.hosts)
	}
	if len(seenKnown) != 2 || seenKnown[0] != 0 || seenKnown[1] != 2 {
		t.Fatalf("KnownHosts passed to scans = %v, want [0 2]", seenKnown)
	}
}

func TestSavedSettings(t *testing.T) {
	// Use an isolated path even where UserConfigDir ignores XDG_CONFIG_HOME.
	path := t.TempDir() + "/gonetwatch/config.json"
	want := Settings{Interface: "eth0", MITM: true, Target: "192.168.1.50", Gateway: "192.168.1.1", RefreshMS: 1000, Report: "Always"}
	if err := saveSettings(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := loadSettings(path)
	if err != nil || got != want {
		t.Fatalf("load: %+v %v", got, err)
	}
	if err := os.WriteFile(path, []byte(`{"interface":"eth0","refresh_ms":-1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSettings(path); err == nil {
		t.Fatal("accepted invalid refresh interval")
	}
	if err := os.WriteFile(path, []byte(`{"interface":"eth0","mitm":true,"mitm_target":"not-an-ip","refresh_ms":250,"report_on_exit":"Ask"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSettings(path); err == nil {
		t.Fatal("accepted invalid MITM target")
	}
	if err := os.WriteFile(path, []byte(`{"interface":"eth0","mitm":false,"mitm_target":"stale","refresh_ms":250,"report_on_exit":"Ask"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := loadSettings(path); err != nil || s.MITM || s.Target != "stale" {
		t.Fatalf("passive settings should ignore stale MITM values: %+v %v", s, err)
	}
}
