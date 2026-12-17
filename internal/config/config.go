package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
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
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "gonetwatch", "config.json"), err
}

func (o Options) Database() (string, error) {
	if o.Storage.Path != "" {
		return o.Storage.Path, nil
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

// Direct capture reads monitoring options but never adopts saved targets or interfaces.
func Load() (Options, error) {
	o := Default()
	path, err := Path()
	if err != nil {
		return o, err
	}
	b, err := os.ReadFile(path)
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
