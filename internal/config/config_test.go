package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSharedOptions(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := Path()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"interface":"lo","refresh_ms":500,"alerts":{"source_pps":12,"adaptive":false,"cooldown_seconds":600},"storage":{"enabled":false}}`)
	opts, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	c := opts.Detector()
	if opts.Storage.Enabled || opts.Storage.RetentionDays != 7 || !c.Fixed || c.DoSThreshold != 12 || c.UnsecureCooldown != 10*time.Minute || c.DataRetention < c.UnsecureCooldown {
		t.Fatalf("options %+v detector %+v", opts, c)
	}
	for _, bad := range []string{`{"storage":{"flush_seconds":0}}`, `{"alerts":{"source_pps":-1}}`, `{"reporting":{"format":"bad"}}`} {
		write(bad)
		if _, err := Load(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestDNSAlertOptions(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path, err := Path()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	load := func(fields string) (Options, error) {
		if err := os.WriteFile(path, []byte(`{"alerts":{"dns":{`+fields+`}}}`), 0600); err != nil {
			t.Fatal(err)
		}
		return Load()
	}
	o, err := load(`"queries":45,"cooldown_seconds":2`)
	d := o.Detector().DNS
	if err != nil || !d.Enabled || d.Queries != 45 || d.Cooldown != 2 || d.MinSamples != 10 {
		t.Fatal(o, err)
	}
	for _, bad := range []string{`"latency_ms":5001`, `"failure_percent":101`, `"min_samples":0`, `"cooldown_seconds":86401`, `"timeouts":0`, `"servfail":0`, `"queries":0`} {
		if _, err := load(bad); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestElevatedIgnoresEnvPaths(t *testing.T) {
	origEuid := geteuid
	origCfg := rootConfigDir
	origState := rootStateDir
	t.Cleanup(func() {
		geteuid = origEuid
		rootConfigDir = origCfg
		rootStateDir = origState
	})

	geteuid = func() int { return 0 }
	rootConfigDir = "/etc/gonetwatch"
	rootStateDir = "/var/lib/gonetwatch"

	t.Setenv("HOME", "/tmp/attacker")
	t.Setenv("XDG_CONFIG_HOME", "/tmp/attacker/cfg")
	t.Setenv("XDG_STATE_HOME", "/tmp/attacker/state")

	cfgPath, err := Path()
	if err != nil {
		t.Fatal(err)
	}
	if cfgPath != "/etc/gonetwatch/config.json" {
		t.Fatalf("root Path() = %q, want /etc/gonetwatch/config.json", cfgPath)
	}

	dbPath, err := Default().Database()
	if err != nil {
		t.Fatal(err)
	}
	if dbPath != "/var/lib/gonetwatch/history.db" {
		t.Fatalf("root Database() = %q, want /var/lib/gonetwatch/history.db", dbPath)
	}
}

func TestReadFileRejectsSymlinkAndUnsafePermissions(t *testing.T) {
	dir := t.TempDir()
	realCfg := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realCfg, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(realCfg); err != nil {
		t.Fatalf("valid 0600 config rejected: %v", err)
	}

	// Group-writable config must be rejected.
	if err := os.Chmod(realCfg, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(realCfg); err == nil {
		t.Fatal("accepted group-writable config file")
	}

	// World-writable config must be rejected.
	if err := os.Chmod(realCfg, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(realCfg); err == nil {
		t.Fatal("accepted world-writable config file")
	}

	// Symlink config must be rejected (O_NOFOLLOW).
	if err := os.Chmod(realCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	linkCfg := filepath.Join(dir, "link.json")
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(linkCfg); err == nil {
		t.Fatal("accepted symlink config file")
	}
}
