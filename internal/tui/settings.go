package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"gonetwatch/internal/config"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
)

type Settings struct {
	config.Options
	Interface string `json:"interface"`
	MITM      bool   `json:"mitm"`
	Target    string `json:"mitm_target,omitempty"`
	Gateway   string `json:"mitm_gateway,omitempty"`
	RefreshMS int    `json:"refresh_ms"`
	RawGraph  bool   `json:"raw_graph,omitempty"`
	Report    string `json:"report_on_exit"`
}

var refreshOptions = []int{250, 500, 1000, 2000}
var reportOptions = []string{"Ask", "Always", "Never"}

func DefaultSettings() Settings {
	return Settings{Options: config.Default(), RefreshMS: 250, Report: "Ask"}
}

// Validate checks the settings that can break a capture before starting.
// MITM implies active ARP spoofing, so a typo must not start the capture.
func (s Settings) Validate() error {
	return s.validate()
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
	return config.Path()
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
	data, err := config.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if json.Unmarshal(data, &s) != nil ||
		!slices.Contains(refreshOptions, s.RefreshMS) || !slices.Contains(reportOptions, s.Report) {
		return DefaultSettings(), fmt.Errorf("invalid settings in %s; use -reset to clear them", path)
	}
	if err := s.validate(); err != nil && (s.Interface != "" || s.MITM) {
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
