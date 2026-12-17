package tui

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"gonetwatch/internal/discovery"

	tea "github.com/charmbracelet/bubbletea"
)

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
