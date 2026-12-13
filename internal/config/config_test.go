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
