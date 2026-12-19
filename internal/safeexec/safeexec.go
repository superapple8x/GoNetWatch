// Package safeexec resolves external helper binaries without trusting PATH when
// running elevated (euid == 0), preventing PATH hijacking and writable-binary execution.
package safeexec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	isElevated  = func() bool { return os.Geteuid() == 0 }
	trustedDirs = []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"}
	// requireRootOwnership is checked when isElevated() is true; overridable in unit tests.
	requireRootOwnership = true
)

// LookPath resolves a bare binary name (such as "tshark" or "ip6tables").
// When running as root (euid == 0), PATH is ignored completely and only
// root-owned, non-group/world-writable binaries in trusted system directories
// are accepted. When non-root, PATH is consulted but world-writable binaries
// are still rejected.
func LookPath(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("invalid binary name %q", name)
	}

	if isElevated() {
		var lastErr error
		for _, dir := range trustedDirs {
			if err := validateDir(dir, requireRootOwnership); err != nil {
				continue
			}
			candidate := filepath.Join(dir, name)
			resolved, err := filepath.EvalSymlinks(candidate)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					lastErr = err
				}
				continue
			}
			if err := validateExecutable(resolved, requireRootOwnership, true); err != nil {
				lastErr = fmt.Errorf("%s: %w", candidate, err)
				continue
			}
			return resolved, nil
		}
		if lastErr != nil {
			return "", fmt.Errorf("%s not found in trusted system directories (%v)", name, lastErr)
		}
		return "", fmt.Errorf("%s not found in trusted system directories", name)
	}

	found, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if err := validateExecutable(resolved, false, false); err != nil {
		return "", fmt.Errorf("%s: %w", resolved, err)
	}
	return resolved, nil
}

func validateDir(dir string, requireRoot bool) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	perm := info.Mode().Perm()
	if perm&0o022 != 0 {
		return fmt.Errorf("directory %s is group/world-writable (%04o)", dir, perm)
	}
	if requireRoot {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("directory %s is not owned by root", dir)
		}
	}
	return nil
}

func validateExecutable(path string, requireRoot, strictParent bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	perm := info.Mode().Perm()
	if perm&0o111 == 0 {
		return fmt.Errorf("not executable")
	}
	if strictParent {
		if perm&0o022 != 0 {
			return fmt.Errorf("binary is group/world-writable (%04o)", perm)
		}
		if err := validateDir(filepath.Dir(path), requireRoot); err != nil {
			return err
		}
	} else if perm&0o002 != 0 {
		return fmt.Errorf("binary is world-writable (%04o)", perm)
	}
	if requireRoot {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("binary is not owned by root")
		}
	}
	return nil
}
