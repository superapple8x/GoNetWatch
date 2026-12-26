package tui

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/discovery"
	"gonetwatch/internal/storage"
	"path/filepath"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func withFakeScan(t *testing.T, hosts []discovery.Host, gateway string, scanErr error) {
	t.Helper()
	oldScan, oldGateway, oldWatch := scanNetwork, findGateway, watchHostNames
	scanNetwork = func(context.Context, string, *discovery.ScanConfig) ([]discovery.Host, error) {
		return hosts, scanErr
	}
	findGateway = func(string) (netip.Addr, error) {
		if gateway == "" {
			return netip.Addr{}, errors.New("no default route")
		}
		return netip.MustParseAddr(gateway), nil
	}
	watchHostNames = func(context.Context, string, string, []discovery.Host, func(string, string)) {}
	t.Cleanup(func() { scanNetwork, findGateway, watchHostNames = oldScan, oldGateway, oldWatch })
}

func TestLiveConfigMissingInterface(t *testing.T) {
	saved := Settings{Interface: "old0", RefreshMS: 500, Report: "Never"}
	a := newLauncher([]device{{name: "eth0"}, {name: "lo"}}, saved)
	a.width, a.height = 80, 24
	if a.live.missing != "old0" || a.live.settings.Interface != "eth0" {
		t.Fatalf("unexpected fallback: %+v", a.live)
	}
	if !strings.Contains(a.View(), "Unavailable: old0") {
		t.Fatalf("missing interface warning not shown:\n%s", a.View())
	}
}

func TestSettingsMITMValidation(t *testing.T) {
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

func TestLauncherRescanMergesHostsAndSeedsKnown(t *testing.T) {
	oldScan, oldGateway, oldWatch := scanNetwork, findGateway, watchHostNames
	t.Cleanup(func() { scanNetwork, findGateway, watchHostNames = oldScan, oldGateway, oldWatch })
	findGateway = func(string) (netip.Addr, error) { return netip.MustParseAddr("192.168.1.1"), nil }
	watchHostNames = func(context.Context, string, string, []discovery.Host, func(string, string)) {}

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

	a := newLauncher([]device{{name: "eth0"}}, DefaultSettings())
	a.width, a.height = 80, 24
	a.live.settings.MITM = true

	cmd := a.startScan("eth0", false)
	if cmd == nil {
		t.Fatal("initial scan did not start")
	}
	a.Update(cmd())
	if hosts := a.mitm.hosts("eth0"); len(hosts) != 2 {
		t.Fatalf("initial scan hosts = %d, want 2", len(hosts))
	}

	// Trigger rescan ('r') from picker.
	_, cmd = a.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	if cmd == nil {
		t.Fatal("rescan did not start")
	}
	a.Update(cmd())

	hosts := a.mitm.hosts("eth0")
	if len(hosts) != 3 {
		t.Fatalf("merged hosts = %d, want 3: %+v", len(hosts), hosts)
	}
	if hosts[0].MAC.String() != "bb:00:00:00:00:01" || hosts[1].IP.String() != "192.168.1.20" || hosts[2].IP.String() != "192.168.1.240" {
		t.Fatalf("unexpected merged host list: %+v", hosts)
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

func TestMergeHostsPreservesNameWhenMACUnchanged(t *testing.T) {
	existing := []discovery.Host{
		{IP: net.ParseIP("192.168.1.10").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}, Name: "desktop"},
		{IP: net.ParseIP("192.168.1.20").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}, Name: "old-host"},
	}
	fresh := []discovery.Host{
		{IP: net.ParseIP("192.168.1.10").To4(), MAC: net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}},
		{IP: net.ParseIP("192.168.1.20").To4(), MAC: net.HardwareAddr{0xbb, 0, 0, 0, 0, 2}},
	}
	merged := mergeHosts(existing, fresh)
	if len(merged) != 2 {
		t.Fatalf("len = %d, want 2", len(merged))
	}
	if merged[0].Name != "desktop" {
		t.Errorf(".10 Name = %q, want desktop (preserved)", merged[0].Name)
	}
	if merged[1].Name != "" {
		t.Errorf(".20 Name = %q, want empty (MAC changed)", merged[1].Name)
	}
}

func TestPickerAsyncNameResolutionFilterAndFallback(t *testing.T) {
	hosts := []discovery.Host{
		{IP: net.ParseIP("192.168.1.1").To4(), MAC: net.HardwareAddr{0x78, 0xeb, 0x46, 0x1f, 0x5a, 0x74}},
		{IP: net.ParseIP("192.168.1.13").To4(), MAC: net.HardwareAddr{0x32, 0x64, 0xf1, 0x17, 0xd2, 0xc9}},
		{IP: net.ParseIP("192.168.1.71").To4(), MAC: net.HardwareAddr{0x02, 0x8a, 0x5a, 0x21, 0xb4, 0x3f}},
		{IP: net.ParseIP("192.168.1.88").To4(), MAC: net.HardwareAddr{0x70, 0xbb, 0xe9, 0xef, 0x8c, 0x95}},
	}
	withFakeScan(t, hosts, "192.168.1.1", nil)
	var gotIface, gotGW string
	watchHostNames = func(_ context.Context, iface, gw string, _ []discovery.Host, onUpdate func(string, string)) {
		gotIface, gotGW = iface, gw
		onUpdate("192.168.1.1", "_gateway")
		onUpdate("192.168.1.13", "DESKTOP-WORK\x1b[31m")
	}

	// Seed SQLite with a historical hostname for .71's MAC and an OS-only hint for .88's MAC.
	dbPath := filepath.Join(t.TempDir(), "history.db")
	db, err := storage.Open(dbPath, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Nanosecond)
	s := storage.Summary{Interface: "eth0", Start: now}
	if err := db.Start(&s); err != nil {
		t.Fatal(err)
	}
	s.End = now.Add(time.Second)
	s.Status = "complete"
	if err := db.Save(s, analysis.Batch{Devices: []analysis.Device{
		{MAC: "02:8a:5a:21:b4:3f", IP: "192.168.1.99", Hostname: "pixel-8", FirstSeen: now, LastSeen: s.End},
		{MAC: "70:bb:e9:ef:8c:95", IP: "192.168.1.88", Hostname: "*<00><00><00>", OSFamily: "macOS", FirstSeen: now, LastSeen: s.End},
	}}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	settings := DefaultSettings()
	settings.MITM = true
	settings.Target = "192.168.1.13"
	settings.Storage.Path = dbPath
	a := newLauncher([]device{{name: "eth0"}}, settings)
	a.width, a.height = 96, 24

	// 1. Run scan -> opens picker and returns streaming name-resolution cmd.
	scanCmd := a.startScan("eth0", false)
	_, nameCmd := a.Update(scanCmd())
	if !a.mitm.picker || !a.mitm.resolvingNames || nameCmd == nil {
		t.Fatalf("expected picker open with resolvingNames=true and nameCmd!=nil")
	}
	if !strings.Contains(a.View(), "resolving names") {
		t.Fatalf("expected resolving indicator in subtitle:\n%s", a.View())
	}

	// 2. Drain streaming name updates until namesDoneMsg arrives.
	for steps := 0; nameCmd != nil && steps < 20; steps++ {
		_, nameCmd = a.Update(nameCmd())
	}
	if a.mitm.resolvingNames {
		t.Fatal("resolvingNames should be false after namesDoneMsg")
	}
	if gotIface != "eth0" || gotGW != "192.168.1.1" {
		t.Fatalf("watchHostNames got iface=%q gw=%q, want eth0 / 192.168.1.1", gotIface, gotGW)
	}
	view := a.View()
	if !strings.Contains(view, "DESKTOP-WORK") || !strings.Contains(view, "pixel-8") || !strings.Contains(view, "macOS") {
		t.Fatalf("expected resolved names and OS hint in picker view:\n%s", view)
	}
	if strings.Contains(view, "_gateway") || strings.Contains(view, "*<00>") {
		t.Fatalf("synthetic/invalid names leaked into picker view:\n%s", view)
	}
	if strings.Contains(view, "\x1b[31m") {
		t.Fatal("raw ANSI escape leaked into picker view")
	}

	// 3. Narrow terminal must not overflow width.
	for _, size := range [][2]int{{40, 14}, {60, 18}, {96, 24}} {
		a.width, a.height = size[0], size[1]
		v := a.View()
		if lipgloss.Width(v) > size[0] || lipgloss.Height(v) > size[1] {
			t.Fatalf("picker overflowed %dx%d: got %dx%d", size[0], size[1], lipgloss.Width(v), lipgloss.Height(v))
		}
	}

	// 4. Filter by hostname and by OS hint ('/').
	a.mitm.pickerFilter = "pixel"
	filtered := a.mitm.filteredHosts()
	if len(filtered) != 1 || filtered[0].IP.String() != "192.168.1.71" {
		t.Fatalf("hostname filter failed: %+v", filtered)
	}
	a.mitm.pickerFilter = "macos"
	filtered = a.mitm.filteredHosts()
	if len(filtered) != 1 || filtered[0].IP.String() != "192.168.1.88" {
		t.Fatalf("OS hint filter failed: %+v", filtered)
	}
}
