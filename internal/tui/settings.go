package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	tea "github.com/charmbracelet/bubbletea"
)

type Settings struct {
	Interface string `json:"interface"`
	MITM      bool   `json:"mitm"`
	Target    string `json:"mitm_target,omitempty"`
	Gateway   string `json:"mitm_gateway,omitempty"`
	RefreshMS int    `json:"refresh_ms"`
	Report    string `json:"report_on_exit"`
}

var refreshOptions = []int{250, 500, 1000, 2000}
var reportOptions = []string{"Ask", "Always", "Never"}

func DefaultSettings() Settings {
	return Settings{RefreshMS: 250, Report: "Ask"}
}

// validate checks the settings that can break a capture before we leave setup.
// MITM implies active ARP spoofing, so a typo must not start the dashboard.
func (s Settings) validate() error {
	if s.Interface == "" {
		return errors.New("select a network interface")
	}
	if !s.MITM {
		return nil
	}
	if s.Interface == "any" {
		return errors.New("MITM needs a real interface, not \"any\"")
	}
	target, err := netip.ParseAddr(s.Target)
	if err != nil || !target.Is4() {
		return errors.New("MITM target must be an IPv4 address")
	}
	gateway, err := netip.ParseAddr(s.Gateway)
	if err != nil || !gateway.Is4() {
		return errors.New("MITM gateway must be an IPv4 address")
	}
	if target == gateway {
		return errors.New("MITM target and gateway must be different")
	}
	for _, addr := range []netip.Addr{target, gateway} {
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
			return fmt.Errorf("MITM address %s is not a usable unicast host", addr)
		}
	}
	return nil
}

func settingsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "gonetwatch", "config.json"), nil
}

func ResetSettings() error {
	path, err := settingsPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func loadSettings(path string) (Settings, error) {
	s := DefaultSettings()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if json.Unmarshal(data, &s) != nil || s.Interface == "" ||
		!slices.Contains(refreshOptions, s.RefreshMS) || !slices.Contains(reportOptions, s.Report) {
		return DefaultSettings(), fmt.Errorf("invalid settings in %s; use -reset to clear them", path)
	}
	if err := s.validate(); err != nil {
		return DefaultSettings(), fmt.Errorf("invalid settings in %s: %v; use -setup to fix them", path, err)
	}
	return s, nil
}

func saveSettings(path string, s Settings) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// Configure returns an empty interface when setup was cancelled.
func Configure(force bool) (Settings, error) {
	path, err := settingsPath()
	if err != nil {
		return Settings{}, err
	}
	saved, err := loadSettings(path)
	notice := ""
	if err != nil {
		// Recover in setup rather than refusing to start: the user can see
		// and correct the fields that are wrong.
		saved, notice = DefaultSettings(), "Saved settings were invalid: "+err.Error()
	}
	devices, err := localDevices()
	if err != nil {
		return Settings{}, err
	}
	m := newSetup(devices, saved)
	m.notice = notice
	m.editing = force
	if !force && notice == "" && saved.Interface != "" && m.missing == "" {
		return saved, nil
	}
	final, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	if err != nil {
		return Settings{}, fmt.Errorf("open setup (use -i for direct capture): %w", err)
	}
	result := final.(setupModel)
	if !result.start {
		return Settings{}, nil
	}
	if result.remember || force {
		if err := saveSettings(path, result.settings); err != nil {
			return Settings{}, fmt.Errorf("save settings: %w", err)
		}
	}
	return result.settings, nil
}
