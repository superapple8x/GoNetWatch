package tui

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/models"
)

func sampleFingerprintSnapshot(now time.Time) analysis.FingerprintSnapshot {
	return analysis.FingerprintSnapshot{
		Devices: []analysis.Device{
			{
				MAC:           "02:aa:bb:cc:dd:01",
				IP:            "10.0.0.44",
				IPs:           []string{"10.0.0.44", "fe80::44"},
				Hostname:      "galaxy-a54",
				VendorClass:   "android-dhcp-14",
				OSFamily:      "Android 14",
				BaseFamily:    "Android",
				Class:         "phone",
				Client:        "Chrome",
				JA4:           "t13d1516h2_8daaf6152771_e5627efa2ab1",
				JA3:           "3bfdb2fe0123456789abcdef01234567",
				Confidence:    85,
				RandomizedMAC: true,
				MinTTL:        64,
				MaxTTL:        64,
				FirstSeen:     now.Add(-5 * time.Minute),
				LastSeen:      now.Add(-2 * time.Second),
				Bytes:         4096,
				Packets:       20,
				Evidence:      []string{"DHCP", "stack", "JA4"},
			},
			{
				MAC:         "00:11:22:33:44:21",
				IP:          "10.0.0.21",
				IPs:         []string{"10.0.0.21"},
				Hostname:    "evil\x1bhost\nwin",
				VendorClass: "MSFT 5.0",
				OSFamily:    "Windows 10/11",
				BaseFamily:  "Windows",
				Class:       "workstation",
				Confidence:  70,
				MinTTL:      128,
				MaxTTL:      128,
				FirstSeen:   now.Add(-4 * time.Minute),
				LastSeen:    now.Add(-10 * time.Second),
				Bytes:       16384,
				Packets:     45,
				Evidence:    []string{"DHCP", "stack"},
			},
			{
				MAC:       "00:11:22:33:44:01",
				IP:        "10.0.0.1",
				IPs:       []string{"10.0.0.1"},
				IsRouter:  true,
				FirstSeen: now.Add(-10 * time.Minute),
				LastSeen:  now.Add(-1 * time.Second),
				Bytes:     65536,
				Packets:   100,
				Evidence:  []string{"ARP/IP only"},
			},
		},
		Families:   map[string]int{"Android": 1, "Windows": 1},
		Routers:    1,
		Randomized: 1,
		Start:      now.Add(-10 * time.Minute),
		End:        now,
	}
}

func TestPassiveRadarAndDevicesLayout(t *testing.T) {
	now := time.Now()
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.devices = sampleFingerprintSnapshot(now)
	m.orderDevices("")
	m.protocols = []analysis.ProtocolStat{{Protocol: "TCP", Count: 80}, {Protocol: "UDP", Count: 20}}
	m.totalPackets = 100

	for _, size := range [][2]int{{48, 15}, {80, 24}, {121, 36}} {
		m.width, m.height = size[0], size[1]
		for i := range m.modeTabs() {
			m.tab = i
			v := m.View()
			if lipgloss.Width(v) > m.width || lipgloss.Height(v) != m.height {
				t.Fatalf("passive size %v tab %d: got %dx%d\n%s", size, i, lipgloss.Width(v), lipgloss.Height(v), v)
			}
			// Untrusted control characters in hostnames must never leak raw escapes.
			if strings.Contains(v, "evil\x1bhost") {
				t.Fatalf("unsanitized escape sequence in tab %d:\n%s", i, v)
			}
		}
	}

	// Wide passive Overview shows Network Radar (PASSIVE badge, Devices tab, Recently active devices).
	m.width, m.height, m.tab = 120, 30, 0
	ov := ansi.Strip(m.View())
	for _, want := range []string{"PASSIVE", "3 devices", "2 Devices", "Recently active devices", "galaxy-a54", "Local traffic"} {
		if !strings.Contains(ov, want) {
			t.Fatalf("passive overview missing %q:\n%s", want, ov)
		}
	}

	// Wide Devices tab shows Evidence column and family bar; 80x24 drops Evidence column.
	m.tab = 1
	wide := ansi.Strip(m.View())
	for _, want := range []string{"Families", "Android 1", "Windows 1", "1 router", "Evidence", "DHCP, stack, JA4", "85%", "—"} {
		if !strings.Contains(wide, want) {
			t.Fatalf("wide devices tab missing %q:\n%s", want, wide)
		}
	}
	m.width, m.height = 80, 24
	mid := ansi.Strip(m.View())
	if strings.Contains(mid, "Evidence") || !strings.Contains(mid, "OS family") {
		t.Fatalf("80x24 devices tab should drop Evidence and keep OS family:\n%s", mid)
	}
	m.width, m.height = 48, 15
	narrow := ansi.Strip(m.View())
	if strings.Contains(narrow, "OS family") || !strings.Contains(narrow, "Conf") {
		t.Fatalf("48x15 devices tab should keep compact Device/IP/Conf:\n%s", narrow)
	}
}

func TestDevicesControlsSortFilterRawToggleAndDetails(t *testing.T) {
	now := time.Now()
	m := NewAnalysisModel(nil, "eth0", "", 0)
	m.width, m.height, m.tab = 110, 28, 1
	m.devices = sampleFingerprintSnapshot(now)
	m.topTalkers = []analysis.IPStat{{IP: "10.0.0.44", Bytes: 4096}}
	m.orderDevices("")

	step := func(msg tea.Msg) { next, _ := m.Update(msg); m = next.(AnalysisModel) }
	key := func(k string) { step(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}) }

	// Default sort is Last seen ↓ -> router (1s ago) first.
	if got := m.selectedDeviceKey(); got != "00:11:22:33:44:01" {
		t.Fatalf("default sort first = %q, want router", got)
	}
	// 's' -> OS family ↑ (Android first, absent OS last).
	key("s")
	if got := m.selectedDeviceKey(); got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("OS sort first = %q, want Android", got)
	}
	// 's' -> Confidence ↓ (85% first).
	key("s")
	if got := m.selectedDeviceKey(); got != "02:aa:bb:cc:dd:01" {
		t.Fatalf("confidence sort first = %q, want galaxy-a54 (85%%)", got)
	}
	// 's' -> Traffic ↓ (router 65KB first).
	key("s")
	if got := m.selectedDeviceKey(); got != "00:11:22:33:44:01" {
		t.Fatalf("traffic sort first = %q, want router (65KB)", got)
	}

	// Filter by "android" narrows to galaxy-a54; Enter opens Device details with inspect hint.
	key("/")
	key("android")
	step(tea.KeyMsg{Type: tea.KeyEnter})
	if m.rowCount() != 1 || m.selectedDeviceKey() != "02:aa:bb:cc:dd:01" {
		t.Fatalf("filter android failed: count=%d key=%q", m.rowCount(), m.selectedDeviceKey())
	}
	step(tea.KeyMsg{Type: tea.KeyEnter})
	if m.overlay != "Device details" {
		t.Fatalf("expected Device details overlay, got %q", m.overlay)
	}
	detail := ansi.Strip(m.View())
	for _, want := range []string{"02:aa:bb:cc:dd:01 (randomized)", "Android 14 (85%)", "t13d1516h2_8daaf6152771_e5627efa2ab1", "gonetwatch monitor -i eth0 -target 10.0.0.44"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("device details missing %q:\n%s", want, detail)
		}
	}
	step(tea.KeyMsg{Type: tea.KeyEsc}) // close modal
	step(tea.KeyMsg{Type: tea.KeyEsc}) // clear filter
	if m.rowCount() != 3 {
		t.Fatalf("expected 3 devices after clearing filter, got %d", m.rowCount())
	}

	// 'r' toggles Passive tab 2 between Devices and Raw IPs (Traffic).
	key("r")
	if !m.showTraffic() || !strings.Contains(ansi.Strip(m.View()), "Traffic · raw IPs") {
		t.Fatalf("r did not toggle to raw IPs:\n%s", ansi.Strip(m.View()))
	}
	key("r")
	if !m.showDevices() || !strings.Contains(ansi.Strip(m.View()), "Devices") {
		t.Fatalf("second r did not return to Devices:\n%s", ansi.Strip(m.View()))
	}

	// IP-only flag surfaces honestly.
	m.devices.IPOnly = true
	if !strings.Contains(ansi.Strip(m.View()), "IP-only") {
		t.Fatalf("expected IP-only badge:\n%s", ansi.Strip(m.View()))
	}
}

func TestMITMTargetConsoleLayoutAndMismatch(t *testing.T) {
	s := analysis.NewTrafficStats()
	defer s.Close()
	s.EnableFingerprints([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
	s.SetLocalIPs([]string{"10.0.0.44"})
	s.ScopeFingerprintsToTarget("02:aa:bb:cc:dd:01")
	s.ProcessPacket(models.PacketData{
		Timestamp: time.Now(),
		SrcIP:     "10.0.0.44",
		DstIP:     "10.0.0.1",
		SrcMAC:    "02:aa:bb:cc:dd:01",
		Protocol:  "UDP",
		Length:    300,
		TTL:       64,
		FP: &models.FingerprintData{
			DHCPMsgType:     3,
			DHCPClientMAC:   "02:aa:bb:cc:dd:01",
			DHCPVendorClass: "android-dhcp-14",
			DHCPHostname:    "galaxy-a54",
		},
	})
	// Wait briefly for worker to process packet.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := s.TargetDeviceProfile(); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mismatch := false
	m := NewAnalysisModel(s, "eth0", "10.0.0.44", 15*time.Second)
	m.SetMismatchChecker(func() bool { return mismatch })
	m.SetIPv6Status(func() (bool, int) { return true, 2 })
	m.refresh()

	// MITM mode keeps 5 tabs with Traffic (not Devices) at tab 2.
	if m.modeTabs()[1].kind != tabTraffic || m.showDevices() {
		t.Fatalf("MITM tab 2 should be Traffic, got %+v", m.modeTabs()[1])
	}

	for _, size := range [][2]int{{48, 15}, {80, 24}, {121, 36}} {
		m.width, m.height = size[0], size[1]
		for i := range m.modeTabs() {
			m.tab = i
			v := m.View()
			if lipgloss.Width(v) > m.width || lipgloss.Height(v) != m.height {
				t.Fatalf("MITM size %v tab %d: got %dx%d\n%s", size, i, lipgloss.Width(v), lipgloss.Height(v), v)
			}
		}
	}

	// Wide MITM Overview shows Target Profile strip + header OS context + Guard verified.
	m.width, m.height, m.tab = 120, 30, 0
	ov := ansi.Strip(m.View())
	for _, want := range []string{"MITM 10.0.0.44 · Android 14 40% · online", "2 Traffic", "Target", "galaxy-a54", "MAC verified", "Android 14 (40%", "active · 2 target addresses"} {
		if !strings.Contains(ov, want) {
			t.Fatalf("MITM overview missing %q:\n%s", want, ov)
		}
	}

	// Session overlay includes target MAC and OS profile.
	m.overlay = "Session"
	sess := ansi.Strip(m.View())
	for _, want := range []string{"02:aa:bb:cc:dd:01 (randomized)", "Android 14 (40%)", "android-dhcp-14"} {
		if !strings.Contains(sess, want) {
			t.Fatalf("MITM Session overlay missing %q:\n%s", want, sess)
		}
	}
	m.overlay = ""

	// Sticky MAC mismatch updates both header and Target Profile strip.
	mismatch = true
	m.refresh()
	mm := ansi.Strip(m.View())
	if !strings.Contains(mm, "MISMATCH — PAUSED") || !strings.Contains(mm, "MISMATCH") {
		t.Fatalf("MITM mismatch state missing from view:\n%s", mm)
	}
}
