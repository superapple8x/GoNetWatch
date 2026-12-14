package spoofer

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	ipv4ForwardRel    = "net/ipv4/ip_forward"
	ipv6AllForwardRel = "net/ipv6/conf/all/forwarding"
	ipv6AcceptRARel   = "net/ipv6/conf/%s/accept_ra"
	ipv6IfaceFwdRel   = "net/ipv6/conf/%s/forwarding"

	redirectComment = "gonetwatch-mitm-redirect"
)

// procSysRoot and applyRedirectDrop are variables so tests can use a temporary
// sysctl tree and avoid touching the host firewall.
var (
	procSysRoot       = "/proc/sys"
	applyRedirectDrop = installIP6tablesRedirectDrop
)

type sysctlSetting struct {
	path     string
	original string
	target   string
}

// ForwardingState saves the kernel forwarding knobs it changes and restores
// them when the MITM session ends. IPv6 forwarding is enabled only when the
// interface actually has an IPv6 default route; otherwise the run stays fully
// IPv4-compatible.
type ForwardingState struct {
	settings       []sysctlSetting
	removeRedirect func()
}

func procSysPath(rel string) string {
	return filepath.Join(procSysRoot, filepath.FromSlash(rel))
}

func readSysctl(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func writeSysctl(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0)
}

// remember captures the original value without changing it.
func (f *ForwardingState) remember(path, target string, required bool) error {
	old, err := readSysctl(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", path, err)
	}
	f.settings = append(f.settings, sysctlSetting{path: path, original: old, target: target})
	return nil
}

func (f *ForwardingState) apply() error {
	for i := range f.settings {
		s := &f.settings[i]
		if err := writeSysctl(s.path, s.target); err != nil {
			return fmt.Errorf("write %s: %w", s.path, err)
		}
	}
	return nil
}

// EnableForwarding enables IPv4 forwarding and, when ipv6 is true, IPv6
// forwarding with accept_ra=2 set *before* forwarding so the host keeps its
// own default route. Any partial change is rolled back on error.
func EnableForwarding(iface string, ipv6 bool) (*ForwardingState, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("ip forwarding not implemented for %s", runtime.GOOS)
	}
	if iface == "" || iface == "any" || iface == "." || iface == ".." ||
		strings.ContainsAny(iface, "/\\ \t\n") {
		return nil, fmt.Errorf("forwarding needs a real interface, got %q", iface)
	}

	f := &ForwardingState{}
	// Capture every original before writing: changing all/forwarding also
	// changes per-interface forwarding, so save-iface-after-global would save
	// the wrong baseline.
	if err := f.remember(procSysPath(ipv4ForwardRel), "1", true); err != nil {
		return nil, err
	}
	if ipv6 {
		if err := f.remember(procSysPath(fmt.Sprintf(ipv6AcceptRARel, iface)), "2", true); err != nil {
			return nil, err
		}
		if err := f.remember(procSysPath(ipv6AllForwardRel), "1", true); err != nil {
			return nil, err
		}
		if err := f.remember(procSysPath(fmt.Sprintf(ipv6IfaceFwdRel, iface)), "1", true); err != nil {
			return nil, err
		}
	}

	if err := f.apply(); err != nil {
		f.Restore()
		return nil, err
	}
	if ipv6 {
		remove, err := applyRedirectDrop(iface)
		if err != nil {
			// Redirects can undo the poison, but a missing firewall helper must
			// not abort an otherwise working IPv4 MITM. Surface the warning.
			log.Printf("IPv6 redirect suppression unavailable: %v", err)
		} else {
			f.removeRedirect = remove
		}
	}
	return f, nil
}

// Restore removes the redirect guard and writes back every saved sysctl.
// Safe to call more than once.
func (f *ForwardingState) Restore() {
	if f == nil {
		return
	}
	if f.removeRedirect != nil {
		f.removeRedirect()
		f.removeRedirect = nil
	}
	// Reverse order: stop forwarding before restoring accept_ra/ip_forward.
	for i := len(f.settings) - 1; i >= 0; i-- {
		s := &f.settings[i]
		if err := writeSysctl(s.path, s.original); err != nil {
			log.Printf("Failed to restore %s=%s: %v", s.path, s.original, err)
		}
	}
	f.settings = nil
}

// EnableIPForwarding is the legacy IPv4-only helper.
func EnableIPForwarding() error {
	return writeSysctl(procSysPath(ipv4ForwardRel), "1")
}

// DisableIPForwarding is the legacy IPv4-only helper.
func DisableIPForwarding() error {
	if runtime.GOOS != "linux" {
		return nil // No-op for non-Linux to avoid errors on cleanup.
	}
	return writeSysctl(procSysPath(ipv4ForwardRel), "0")
}

// installIP6tablesRedirectDrop blocks locally generated ICMPv6 Redirect (137)
// frames on iface. Linux has no sysctl to disable them, and forwarding a packet
// back out the receiving interface makes the kernel tell the target that the
// real router MAC is a better next hop, which instantly undoes the NDP poison.
func installIP6tablesRedirectDrop(iface string) (func(), error) {
	path, err := exec.LookPath("ip6tables")
	if err != nil {
		return nil, errors.New("ip6tables not found")
	}
	base := []string{
		"OUTPUT", "-o", iface,
		"-p", "ipv6-icmp", "--icmpv6-type", "137",
		"-m", "comment", "--comment", redirectComment,
		"-j", "DROP",
	}
	check := append([]string{"-C"}, base...)
	if err := exec.Command(path, check...).Run(); err != nil {
		add := append([]string{"-I"}, base...)
		if out, err := exec.Command(path, add...).CombinedOutput(); err != nil {
			// Some minimal images lack xt_comment. Retry without the marker;
			// deletion then matches this exact rule specification.
			base = []string{
				"OUTPUT", "-o", iface,
				"-p", "ipv6-icmp", "--icmpv6-type", "137",
				"-j", "DROP",
			}
			add = append([]string{"-I"}, base...)
			if out, err = exec.Command(path, add...).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("ip6tables insert: %w: %s", err, strings.TrimSpace(string(out)))
			}
		} else {
			_ = out
		}
	}
	return func() {
		del := append([]string{"-D"}, base...)
		_, _ = exec.Command(path, del...).CombinedOutput()
	}, nil
}
