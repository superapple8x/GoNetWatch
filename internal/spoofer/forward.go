package spoofer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"gonetwatch/internal/safeexec"
)

const (
	ipv4ForwardRel            = "net/ipv4/ip_forward"
	ipv4SendRedirectsAllRel   = "net/ipv4/conf/all/send_redirects"
	ipv4SendRedirectsIfaceRel = "net/ipv4/conf/%s/send_redirects"
	ipv6AllForwardRel         = "net/ipv6/conf/all/forwarding"
	ipv6AcceptRARel           = "net/ipv6/conf/%s/accept_ra"
	ipv6IfaceFwdRel           = "net/ipv6/conf/%s/forwarding"

	redirectComment      = "gonetwatch-mitm-redirect"
	forwardingJournalVer = 1
	maxJournalBytes      = 16 * 1024
)

// procSysRoot, forwardingJournalPath, redirect helpers, and process checks are
// variables so tests can run in a temporary tree without touching host state.
var (
	procSysRoot           = "/proc/sys"
	forwardingJournalPath = "/run/gonetwatch/forwarding-state.json"
	applyRedirectDrop     = installIP6tablesRedirectDrop
	deleteRedirectDrop    = removeIP6tablesRedirectDrop
	isProcessAlive        = processAliveLinux
	currentProcessStart   = processStartTimeLinux
)

type sysctlSetting struct {
	rel      string
	path     string
	original string
	target   string
}

type journalSysctl struct {
	Rel      string `json:"rel"`
	Original string `json:"original"`
}

type forwardingJournal struct {
	Version      int             `json:"version"`
	PID          int             `json:"pid"`
	ProcessStart string          `json:"process_start,omitempty"`
	Interface    string          `json:"interface"`
	IPv6         bool            `json:"ipv6"`
	Settings     []journalSysctl `json:"settings"`
}

// ForwardingState saves the kernel forwarding knobs it changes and restores
// them when the MITM session ends. IPv6 forwarding is enabled only when the
// interface actually has an IPv6 default route; otherwise the run stays fully
// IPv4-compatible. Original state is persisted to a journal before mutating
// sysctls so SIGKILL or crashes can be recovered on the next start or via
// `gonetwatch restore`.
type ForwardingState struct {
	settings       []sysctlSetting
	removeRedirect func()
	journalPath    string
}

func isValidInterfaceName(iface string) bool {
	if iface == "" || len(iface) > 15 || iface == "any" || iface == "." || iface == ".." {
		return false
	}
	for i := 0; i < len(iface); i++ {
		c := iface[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

func isAllowedSysctlRel(rel, iface string) bool {
	switch rel {
	case ipv4ForwardRel, ipv6AllForwardRel,
		ipv4SendRedirectsAllRel,
		fmt.Sprintf(ipv4SendRedirectsIfaceRel, iface),
		fmt.Sprintf(ipv6AcceptRARel, iface),
		fmt.Sprintf(ipv6IfaceFwdRel, iface):
		return true
	default:
		return false
	}
}

func isValidSysctlValue(val string) bool {
	return val == "0" || val == "1" || val == "2"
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

func processStartTimeLinux(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	_, start, ok := parseProcStat(string(b))
	if !ok {
		return ""
	}
	return start
}

func processAliveLinux(pid int, expectedStart string) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	state, start, ok := parseProcStat(string(b))
	if !ok || state == "Z" || state == "X" {
		return false
	}
	if expectedStart != "" && start != expectedStart {
		return false
	}
	return true
}

// parseProcStat parses Linux /proc/<pid>/stat, returning the process state
// (field 3) and starttime ticks since boot (field 22).
func parseProcStat(stat string) (state, startTime string, ok bool) {
	rparen := strings.LastIndexByte(stat, ')')
	if rparen < 0 || rparen+2 >= len(stat) {
		return "", "", false
	}
	fields := strings.Fields(stat[rparen+1:])
	// fields[0] is field 3 (state); field 22 (starttime) is index 19.
	if len(fields) < 20 {
		return "", "", false
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", "", false
	}
	return fields[0], fields[19], true
}

func writeForwardingJournal(path string, j forwardingJournal) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create forwarding journal dir %s: %w", dir, err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat forwarding journal dir %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("forwarding journal dir %s is not a real directory", dir)
	}
	if existing, err := os.Lstat(path); err == nil {
		if existing.Mode()&os.ModeSymlink != 0 || !existing.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular forwarding journal %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	payload, err := json.Marshal(j)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp := filepath.Join(dir, fmt.Sprintf(".forwarding-state-%d.tmp", os.Getpid()))
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create forwarding journal temp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func readForwardingJournal(path string) (*forwardingJournal, error) {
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
		return nil, fmt.Errorf("forwarding journal %s is not a regular file", path)
	}
	if info.Size() > maxJournalBytes {
		return nil, fmt.Errorf("forwarding journal %s exceeds size limit", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxJournalBytes+1))
	if err != nil {
		return nil, err
	}
	var j forwardingJournal
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("parse forwarding journal %s: %w", path, err)
	}
	if j.Version != forwardingJournalVer || j.PID <= 0 || !isValidInterfaceName(j.Interface) || len(j.Settings) == 0 {
		return nil, fmt.Errorf("invalid forwarding journal %s", path)
	}
	for _, s := range j.Settings {
		if !isAllowedSysctlRel(s.Rel, j.Interface) || !isValidSysctlValue(s.Original) {
			return nil, fmt.Errorf("invalid sysctl entry in forwarding journal: %q=%q", s.Rel, s.Original)
		}
	}
	return &j, nil
}

// RecoverStaleForwarding checks for a leftover MITM forwarding journal (e.g.,
// after SIGKILL or an abrupt crash), restores the original sysctl values and
// removes any lingering ip6tables redirect-drop rule, and deletes the journal.
// When force is false and the recorded PID is still alive, it returns an error
// instead of clobbering an active session.
func RecoverStaleForwarding(force bool) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, fmt.Errorf("ip forwarding not implemented for %s", runtime.GOOS)
	}
	path := forwardingJournalPath
	if path == "" {
		return false, nil
	}
	j, err := readForwardingJournal(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !force && isProcessAlive(j.PID, j.ProcessStart) {
		return false, fmt.Errorf("another MITM forwarding session (pid %d on %s) is still active; stop it first or run 'gonetwatch restore --force'", j.PID, j.Interface)
	}
	if j.IPv6 {
		deleteRedirectDrop(j.Interface)
	}
	var restoreErr error
	for i := len(j.Settings) - 1; i >= 0; i-- {
		s := j.Settings[i]
		p := procSysPath(s.Rel)
		if err := writeSysctl(p, s.Original); err != nil {
			restoreErr = errors.Join(restoreErr, fmt.Errorf("restore %s=%s: %w", p, s.Original, err))
		}
	}
	if restoreErr != nil {
		return false, restoreErr
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, fmt.Errorf("remove forwarding journal %s: %w", path, err)
	}
	log.Printf("Recovered stale MITM forwarding state from pid %d on %s", j.PID, j.Interface)
	return true, nil
}

// remember captures the original value without changing it.
func (f *ForwardingState) remember(rel, target string, required bool) error {
	path := procSysPath(rel)
	old, err := readSysctl(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", path, err)
	}
	f.settings = append(f.settings, sysctlSetting{rel: rel, path: path, original: old, target: target})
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
// own default route. Any stale crash journal is recovered first so the true
// pre-MITM baseline is captured. Any partial change is rolled back on error.
func EnableForwarding(iface string, ipv6 bool) (*ForwardingState, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("ip forwarding not implemented for %s", runtime.GOOS)
	}
	if !isValidInterfaceName(iface) {
		return nil, fmt.Errorf("forwarding needs a real interface, got %q", iface)
	}

	if _, err := RecoverStaleForwarding(false); err != nil {
		return nil, err
	}

	f := &ForwardingState{}
	// Capture every original before writing: changing all/forwarding also
	// changes per-interface forwarding, so save-iface-after-global would save
	// the wrong baseline.
	if err := f.remember(ipv4ForwardRel, "1", true); err != nil {
		return nil, err
	}
	// Disable IPv4 ICMP redirects while MITM is active: when we forward a
	// packet back out the receiving interface the kernel would otherwise tell
	// the target the real router is a better next hop, undoing the ARP poison.
	// Both all and per-interface are cleared so the setting holds under either
	// kernel AND/OR semantics for send_redirects.
	if err := f.remember(ipv4SendRedirectsAllRel, "0", true); err != nil {
		return nil, err
	}
	if err := f.remember(fmt.Sprintf(ipv4SendRedirectsIfaceRel, iface), "0", true); err != nil {
		return nil, err
	}
	if ipv6 {
		if err := f.remember(fmt.Sprintf(ipv6AcceptRARel, iface), "2", true); err != nil {
			return nil, err
		}
		if err := f.remember(ipv6AllForwardRel, "1", true); err != nil {
			return nil, err
		}
		if err := f.remember(fmt.Sprintf(ipv6IfaceFwdRel, iface), "1", true); err != nil {
			return nil, err
		}
	}

	journal := forwardingJournal{
		Version:      forwardingJournalVer,
		PID:          os.Getpid(),
		ProcessStart: currentProcessStart(os.Getpid()),
		Interface:    iface,
		IPv6:         ipv6,
		Settings:     make([]journalSysctl, 0, len(f.settings)),
	}
	for _, s := range f.settings {
		journal.Settings = append(journal.Settings, journalSysctl{Rel: s.rel, Original: s.original})
	}
	jPath := forwardingJournalPath
	if err := writeForwardingJournal(jPath, journal); err != nil {
		return nil, fmt.Errorf("persist forwarding state journal: %w", err)
	}
	f.journalPath = jPath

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

// Restore removes the redirect guard, writes back every saved sysctl, and
// deletes the crash-recovery journal once restoration succeeds. Safe to call
// more than once.
func (f *ForwardingState) Restore() {
	if f == nil {
		return
	}
	if f.removeRedirect != nil {
		f.removeRedirect()
		f.removeRedirect = nil
	}
	// Reverse order: stop forwarding before restoring accept_ra/ip_forward.
	allRestored := true
	for i := len(f.settings) - 1; i >= 0; i-- {
		s := &f.settings[i]
		if err := writeSysctl(s.path, s.original); err != nil {
			allRestored = false
			log.Printf("Failed to restore %s=%s: %v", s.path, s.original, err)
		}
	}
	f.settings = nil
	if allRestored && f.journalPath != "" {
		if err := os.Remove(f.journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("Failed to remove forwarding journal %s: %v", f.journalPath, err)
		}
		f.journalPath = ""
	}
}

func redirectRuleArgs(iface string, withComment bool) []string {
	if withComment {
		return []string{
			"OUTPUT", "-o", iface,
			"-p", "ipv6-icmp", "--icmpv6-type", "137",
			"-m", "comment", "--comment", redirectComment,
			"-j", "DROP",
		}
	}
	return []string{
		"OUTPUT", "-o", iface,
		"-p", "ipv6-icmp", "--icmpv6-type", "137",
		"-j", "DROP",
	}
}

// removeIP6tablesRedirectDrop idempotently deletes any lingering ICMPv6
// Redirect (137) drop rule installed for iface (commented or fallback).
func removeIP6tablesRedirectDrop(iface string) {
	path, err := safeexec.LookPath("ip6tables")
	if err != nil {
		return
	}
	for _, withComment := range []bool{true, false} {
		del := append([]string{"-D"}, redirectRuleArgs(iface, withComment)...)
		_, _ = exec.Command(path, del...).CombinedOutput()
	}
}

// installIP6tablesRedirectDrop blocks locally generated ICMPv6 Redirect (137)
// frames on iface. Linux has no sysctl to disable them, and forwarding a packet
// back out the receiving interface makes the kernel tell the target that the
// real router MAC is a better next hop, which instantly undoes the NDP poison.
func installIP6tablesRedirectDrop(iface string) (func(), error) {
	path, err := safeexec.LookPath("ip6tables")
	if err != nil {
		return nil, fmt.Errorf("ip6tables not found: %w", err)
	}
	base := redirectRuleArgs(iface, true)
	check := append([]string{"-C"}, base...)
	if err := exec.Command(path, check...).Run(); err != nil {
		add := append([]string{"-I"}, base...)
		if out, err := exec.Command(path, add...).CombinedOutput(); err != nil {
			// Some minimal images lack xt_comment. Retry without the marker;
			// deletion then matches this exact rule specification.
			base = redirectRuleArgs(iface, false)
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
