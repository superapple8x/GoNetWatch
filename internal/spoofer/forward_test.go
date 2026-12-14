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
	procSysRoot = dir
	t.Cleanup(func() { procSysRoot = old })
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
