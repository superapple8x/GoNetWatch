package spoofer

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func requireLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("sysctl forwarding is Linux-only")
	}
}

func writeFixture(t *testing.T, path, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFixture(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func useTempSysctlRoot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := procSysRoot
	oldJournal := forwardingJournalPath
	procSysRoot = dir
	forwardingJournalPath = filepath.Join(t.TempDir(), "state", "forwarding-state.json")
	t.Cleanup(func() {
		procSysRoot = old
		forwardingJournalPath = oldJournal
	})
	return dir
}

func TestForwardingStateRestoresIPv4(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	path := filepath.Join(dir, "net/ipv4/ip_forward")
	writeFixture(t, path, "0")

	st, err := EnableForwarding("test0", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFixture(t, path); got != "1\n" {
		t.Fatalf("ip_forward = %q, want 1", got)
	}
	st.Restore()
	if got := readFixture(t, path); got != "0\n" {
		t.Fatalf("ip_forward after restore = %q, want 0", got)
	}
	// Double restore must stay harmless.
	st.Restore()
}

func TestForwardingStateRestoresIPv6AndRedirectRule(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	ipv4 := filepath.Join(dir, "net/ipv4/ip_forward")
	acceptRA := filepath.Join(dir, "net/ipv6/conf/test0/accept_ra")
	allFwd := filepath.Join(dir, "net/ipv6/conf/all/forwarding")
	ifaceFwd := filepath.Join(dir, "net/ipv6/conf/test0/forwarding")
	writeFixture(t, ipv4, "0")
	writeFixture(t, acceptRA, "1")
	writeFixture(t, allFwd, "0")
	writeFixture(t, ifaceFwd, "0")

	oldDrop := applyRedirectDrop
	applied, removed := 0, 0
	applyRedirectDrop = func(iface string) (func(), error) {
		if iface != "test0" {
			t.Fatalf("redirect guard for %q", iface)
		}
		applied++
		return func() { removed++ }, nil
	}
	t.Cleanup(func() { applyRedirectDrop = oldDrop })

	st, err := EnableForwarding("test0", true)
	if err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("redirect guard applied %d times, want 1", applied)
	}
	for path, want := range map[string]string{
		ipv4:     "1\n",
		acceptRA: "2\n",
		allFwd:   "1\n",
		ifaceFwd: "1\n",
	} {
		if got := readFixture(t, path); got != want {
			t.Fatalf("%s = %q, want %q", path, got, want)
		}
	}
	st.Restore()
	if removed != 1 {
		t.Fatalf("redirect guard removed %d times, want 1", removed)
	}
	for path, want := range map[string]string{
		ipv4:     "0\n",
		acceptRA: "1\n",
		allFwd:   "0\n",
		ifaceFwd: "0\n",
	} {
		if got := readFixture(t, path); got != want {
			t.Fatalf("%s after restore = %q, want %q", path, got, want)
		}
	}
}

func TestEnableForwardingMissingIPv6LeavesIPv4Untouched(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	ipv4 := filepath.Join(dir, "net/ipv4/ip_forward")
	writeFixture(t, ipv4, "0")
	// Missing IPv6 accept_ra makes the required remember step fail before any
	// write; IPv4 must stay untouched.
	if _, err := EnableForwarding("test0", true); err == nil {
		t.Fatal("expected missing IPv6 sysctl to fail")
	}
	if got := readFixture(t, ipv4); got != "0\n" {
		t.Fatalf("ip_forward mutated on failed enable: %q", got)
	}
}

func TestForwardingJournalPersistedAndRemovedOnRestore(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	ipv4 := filepath.Join(dir, "net/ipv4/ip_forward")
	writeFixture(t, ipv4, "0")

	st, err := EnableForwarding("test0", false)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(forwardingJournalPath)
	if err != nil {
		t.Fatalf("expected forwarding journal to exist while active: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("journal mode = %o, want 0600", perm)
	}
	st.Restore()
	if _, err := os.Lstat(forwardingJournalPath); !os.IsNotExist(err) {
		t.Fatalf("expected forwarding journal to be removed on Restore, got err=%v", err)
	}
}

func TestRecoverStaleForwardingAfterSimulatedSIGKILL(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	ipv4 := filepath.Join(dir, "net/ipv4/ip_forward")
	acceptRA := filepath.Join(dir, "net/ipv6/conf/test0/accept_ra")
	allFwd := filepath.Join(dir, "net/ipv6/conf/all/forwarding")
	ifaceFwd := filepath.Join(dir, "net/ipv6/conf/test0/forwarding")
	writeFixture(t, ipv4, "0")
	writeFixture(t, acceptRA, "1")
	writeFixture(t, allFwd, "0")
	writeFixture(t, ifaceFwd, "0")

	oldApply := applyRedirectDrop
	oldDelete := deleteRedirectDrop
	oldAlive := isProcessAlive
	t.Cleanup(func() {
		applyRedirectDrop = oldApply
		deleteRedirectDrop = oldDelete
		isProcessAlive = oldAlive
	})

	applyRedirectDrop = func(iface string) (func(), error) { return func() {}, nil }
	deletedIface := ""
	deleteRedirectDrop = func(iface string) { deletedIface = iface }

	// Enable forwarding and drop the returned state without calling Restore()
	// to simulate SIGKILL.
	if _, err := EnableForwarding("test0", true); err != nil {
		t.Fatal(err)
	}
	// Simulate the recorded process having exited.
	isProcessAlive = func(int, string) bool { return false }

	restored, err := RecoverStaleForwarding(false)
	if err != nil {
		t.Fatalf("RecoverStaleForwarding failed: %v", err)
	}
	if !restored {
		t.Fatal("expected restored=true for stale journal")
	}
	if deletedIface != "test0" {
		t.Fatalf("deleteRedirectDrop called with %q, want test0", deletedIface)
	}
	for path, want := range map[string]string{
		ipv4:     "0\n",
		acceptRA: "1\n",
		allFwd:   "0\n",
		ifaceFwd: "0\n",
	} {
		if got := readFixture(t, path); got != want {
			t.Fatalf("%s after crash recovery = %q, want %q", path, got, want)
		}
	}
	if _, err := os.Lstat(forwardingJournalPath); !os.IsNotExist(err) {
		t.Fatalf("stale journal not removed: %v", err)
	}
}

func TestEnableForwardingRecoversStaleBaselineBeforeCapture(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	ipv4 := filepath.Join(dir, "net/ipv4/ip_forward")
	writeFixture(t, ipv4, "0")

	oldAlive := isProcessAlive
	t.Cleanup(func() { isProcessAlive = oldAlive })

	// Run 1 enables forwarding (0 -> 1) and crashes without Restore().
	if _, err := EnableForwarding("test0", false); err != nil {
		t.Fatal(err)
	}
	if got := readFixture(t, ipv4); got != "1\n" {
		t.Fatalf("ip_forward = %q, want 1", got)
	}

	// While run 1 is still alive, a concurrent EnableForwarding must refuse.
	isProcessAlive = func(int, string) bool { return true }
	if _, err := EnableForwarding("test0", false); err == nil {
		t.Fatal("expected EnableForwarding to refuse while another session is alive")
	}
	if _, err := RecoverStaleForwarding(false); err == nil {
		t.Fatal("expected RecoverStaleForwarding(false) to refuse while PID is alive")
	}

	// Once run 1 dies, run 2 must auto-recover run 1's baseline (0) first so
	// run 2 restores back to 0 instead of sticking at 1.
	isProcessAlive = func(int, string) bool { return false }
	st2, err := EnableForwarding("test0", false)
	if err != nil {
		t.Fatalf("run 2 EnableForwarding failed: %v", err)
	}
	st2.Restore()
	if got := readFixture(t, ipv4); got != "0\n" {
		t.Fatalf("ip_forward after run 2 Restore = %q, want 0 (true pre-crash baseline)", got)
	}
}

func TestForwardingJournalRejectsSymlinkAndTamperedEntries(t *testing.T) {
	requireLinux(t)
	dir := useTempSysctlRoot(t)
	ipv4 := filepath.Join(dir, "net/ipv4/ip_forward")
	writeFixture(t, ipv4, "0")

	// Symlink at journal path must be rejected on read and write.
	if err := os.MkdirAll(filepath.Dir(forwardingJournalPath), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, forwardingJournalPath); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverStaleForwarding(true); err == nil {
		t.Fatal("accepted symlink forwarding journal on read")
	}
	if _, err := EnableForwarding("test0", false); err == nil {
		t.Fatal("accepted symlink forwarding journal on write")
	}
	_ = os.Remove(forwardingJournalPath)

	// Tampered sysctl relative path must be rejected.
	tampered := `{"version":1,"pid":999999,"interface":"test0","ipv6":false,"settings":[{"rel":"../../etc/passwd","original":"0"}]}`
	if err := os.WriteFile(forwardingJournalPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverStaleForwarding(true); err == nil {
		t.Fatal("accepted tampered sysctl path in journal")
	}

	// Tampered sysctl value must be rejected.
	badVal := `{"version":1,"pid":999999,"interface":"test0","ipv6":false,"settings":[{"rel":"net/ipv4/ip_forward","original":"99"}]}`
	if err := os.WriteFile(forwardingJournalPath, []byte(badVal), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RecoverStaleForwarding(true); err == nil {
		t.Fatal("accepted tampered sysctl value in journal")
	}
}

func TestParseProcStat(t *testing.T) {
	// Include spaces and nested parens in comm name (field 2).
	line := "4242 (go (test) bin) S 1 4242 4242 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 4 0 9876543 10000 500"
	state, start, ok := parseProcStat(line)
	if !ok || state != "S" || start != "9876543" {
		t.Fatalf("parseProcStat = (%q, %q, %v), want (S, 9876543, true)", state, start, ok)
	}
	if _, _, ok := parseProcStat("malformed"); ok {
		t.Fatal("accepted malformed stat line")
	}
}
