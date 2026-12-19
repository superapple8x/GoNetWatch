package safeexec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookPathElevatedIgnoresPATHAndRejectsWritable(t *testing.T) {
	origElev := isElevated
	origDirs := trustedDirs
	origRoot := requireRootOwnership
	t.Cleanup(func() {
		isElevated = origElev
		trustedDirs = origDirs
		requireRootOwnership = origRoot
	})

	hijackDir := t.TempDir()
	trustedDir := t.TempDir()
	if err := os.Chmod(trustedDir, 0o755); err != nil {
		t.Fatal(err)
	}

	hijackBin := filepath.Join(hijackDir, "fakebin")
	if err := os.WriteFile(hijackBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	trustedBin := filepath.Join(trustedDir, "fakebin")
	if err := os.WriteFile(trustedBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Put hijackDir first in PATH; elevated LookPath must ignore PATH completely.
	t.Setenv("PATH", hijackDir)
	isElevated = func() bool { return true }
	trustedDirs = []string{trustedDir}
	requireRootOwnership = false // unit tests run unprivileged

	got, err := LookPath("fakebin")
	if err != nil {
		t.Fatalf("LookPath failed: %v", err)
	}
	want, _ := filepath.EvalSymlinks(trustedBin)
	if got != want {
		t.Fatalf("LookPath = %q, want trusted %q (PATH was hijacked!)", got, want)
	}

	// Group-writable binary in trusted dir must be rejected when elevated.
	if err := os.Chmod(trustedBin, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := LookPath("fakebin"); err == nil {
		t.Fatal("accepted group-writable binary when elevated")
	}

	// Symlink in trustedDir pointing to a group-writable target dir must be rejected.
	_ = os.Remove(trustedBin)
	badTargetDir := t.TempDir()
	if err := os.Chmod(badTargetDir, 0o777); err != nil {
		t.Fatal(err)
	}
	badTarget := filepath.Join(badTargetDir, "evil")
	if err := os.WriteFile(badTarget, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(badTarget, trustedBin); err != nil {
		t.Fatal(err)
	}
	if _, err := LookPath("fakebin"); err == nil {
		t.Fatal("accepted symlink pointing into world-writable directory")
	}

	// Non-root owner must be rejected when requireRootOwnership is enabled.
	if os.Geteuid() != 0 {
		_ = os.Remove(trustedBin)
		if err := os.WriteFile(trustedBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		requireRootOwnership = true
		if _, err := LookPath("fakebin"); err == nil {
			t.Fatal("accepted non-root-owned binary when elevated")
		}
	}
}

func TestLookPathRejectsInvalidNamesAndWorldWritableNonRoot(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "/bin/sh", "../tshark", "a/b"} {
		if _, err := LookPath(bad); err == nil {
			t.Fatalf("accepted invalid binary name %q", bad)
		}
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "worldwrite")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if _, err := LookPath("worldwrite"); err == nil {
		t.Fatal("accepted world-writable binary even when non-root")
	}
}
