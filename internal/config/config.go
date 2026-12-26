package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"gonetwatch/internal/analysis"
)

const maxConfigBytes = 1 << 20 // 1 MiB

var (
	geteuid       = os.Geteuid
	rootConfigDir = "/etc/gonetwatch"
	rootStateDir  = "/var/lib/gonetwatch"
)

type Options struct {
	Storage struct {
		Path          string `json:"path,omitempty"`
		Enabled       bool   `json:"enabled"`
		RetentionDays int    `json:"retention_days"`
		FlushSeconds  int    `json:"flush_seconds"`
	} `json:"storage"`
	Alerts struct {
		DNS       analysis.DNSAlertConfig    `json:"dns"`
		Devices   analysis.DeviceAlertConfig `json:"devices"`
		Broadcast int                        `json:"broadcast_pps"`
		Source    int                        `json:"source_pps"`
		Cooldown  int                        `json:"cooldown_seconds"`
		Adaptive  bool                       `json:"adaptive"`
		Baseline  int                        `json:"baseline_seconds"`
	} `json:"alerts"`
	Reporting struct {
		Format    string `json:"format"`
		Directory string `json:"directory"`
	} `json:"reporting"`
	// DisableActiveProbes suppresses the one-time active probe burst
	// (TCP/NBNS/ICMP) fired at the target when a MITM session starts.
	DisableActiveProbes bool `json:"disable_active_probes,omitempty"`
}

func Default() Options {
	var o Options
	o.Storage.Enabled, o.Storage.RetentionDays, o.Storage.FlushSeconds = true, 7, 5
	a := analysis.DefaultConfig()
	o.Alerts.DNS = a.DNS
	o.Alerts.Devices = a.Devices
	o.Alerts.Broadcast, o.Alerts.Source, o.Alerts.Cooldown = a.BroadcastThreshold, a.DoSThreshold, int(a.UnsecureCooldown/time.Second)
	o.Alerts.Adaptive, o.Alerts.Baseline = !a.Fixed, a.Baseline
	o.Reporting.Format, o.Reporting.Directory = "html", "reports"
	return o
}

// An explicit format takes priority over the destination extension and defaults.
func (o Options) ExportFormat(format, path string) string {
	if format != "" {
		return format
	}
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".csv", ".html", ".json":
		return ext[1:]
	}
	return o.Reporting.Format
}

func Path() (string, error) {
	if geteuid() == 0 {
		// Never trust inherited HOME / XDG_CONFIG_HOME (e.g. sudo -E) when
		// running as root.
		return filepath.Join(rootConfigDir, "config.json"), nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "gonetwatch", "config.json"), err
}

func (o Options) Database() (string, error) {
	if o.Storage.Path != "" {
		return o.Storage.Path, nil
	}
	if geteuid() == 0 {
		// Never trust inherited HOME / XDG_STATE_HOME when running as root.
		return filepath.Join(rootStateDir, "history.db"), nil
	}
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "gonetwatch", "history.db"), nil
}

// ReadFile opens a config file without following symlinks and verifies safe
// regular-file permissions (and root ownership when euid == 0).
func ReadFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("config %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return nil, fmt.Errorf("config %s has unsafe writable permissions (%04o); expected 0600 or 0644", path, perm)
	}
	if geteuid() == 0 {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, fmt.Errorf("refusing to load non-root-owned config %s while running as root", path)
		}
	}
	if info.Size() > maxConfigBytes {
		return nil, fmt.Errorf("config %s exceeds maximum size (%d bytes)", path, maxConfigBytes)
	}
	return io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
}

// Direct capture reads monitoring options but never adopts saved targets or interfaces.
func Load() (Options, error) {
	o := Default()
	path, err := Path()
	if err != nil {
		return o, err
	}
	b, err := ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return o, nil
	}
	if err != nil {
		return o, err
	}
	if err = json.Unmarshal(b, &o); err != nil {
		return o, fmt.Errorf("%s: %w", path, err)
	}
	return o, o.Validate()
}

func (o Options) Validate() error {
	s, a := o.Storage, o.Alerts
	if s.RetentionDays < 1 || s.RetentionDays > 36500 || s.FlushSeconds < 1 || s.FlushSeconds > 30 {
		return errors.New("storage: retention_days must be 1–36500 and flush_seconds 1–30")
	}
	if a.Broadcast < 1 || a.Source < 1 || a.Cooldown < 1 || a.Cooldown > 86400 || a.Baseline < 2 || a.Baseline > 86400 {
		return errors.New("alerts: thresholds must be positive, cooldown_seconds 1–86400 and baseline_seconds 2–86400")
	}
	d := a.DNS
	if d.Enabled && (d.LatencyMS < 1 || d.LatencyMS > 5000 || d.FailurePercent < 1 || d.FailurePercent > 100 || d.Timeouts < 1 || d.Servfail < 1 || d.Queries < 1 || d.MinSamples < 1 || d.Cooldown < 1 || d.Cooldown > 86400) {
		return errors.New("alerts.dns: latency_ms must be 1–5000, failure_percent 1–100, cooldown_seconds 1–86400 and counts positive")
	}
	dv := a.Devices
	if dv.Enabled && (dv.WarmupSeconds < 0 || dv.WarmupSeconds > 86400 || dv.NewCooldownSeconds < 1 || dv.NewCooldownSeconds > 86400 || dv.ConflictCooldownSecs < 1 || dv.ConflictCooldownSecs > 86400 || dv.StackCooldownSeconds < 1 || dv.StackCooldownSeconds > 86400) {
		return errors.New("alerts.devices: warmup_seconds must be 0–86400 and cooldowns 1–86400")
	}
	if o.Reporting.Directory == "" {
		return errors.New("reporting.directory cannot be empty")
	}
	switch o.Reporting.Format {
	case "html", "json", "csv":
		return nil
	}
	return errors.New("reporting.format must be html, json or csv")
}

func (o Options) Detector() analysis.Config {
	c := analysis.DefaultConfig()
	c.DNS = o.Alerts.DNS
	c.Devices = o.Alerts.Devices
	c.BroadcastThreshold, c.DoSThreshold = o.Alerts.Broadcast, o.Alerts.Source
	c.UnsecureCooldown = time.Duration(o.Alerts.Cooldown) * time.Second
	c.DataRetention = max(c.DataRetention, c.UnsecureCooldown)
	c.Fixed = !o.Alerts.Adaptive
	c.Baseline = o.Alerts.Baseline
	return c
}
