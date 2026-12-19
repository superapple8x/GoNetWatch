package tshark

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"gonetwatch/internal/models"

	"golang.org/x/sys/unix"
)

func TestDumpcapAndDissectArgs(t *testing.T) {
	dc := dumpcapCaptureArgs("eth0", "not ether src aa:bb:cc:dd:ee:ff")
	for _, want := range []string{"-q", "-i", "eth0", "-s", fingerprintSnapLen, "-B", captureBufferMiB, "-w", "-", "-f", "not ether src aa:bb:cc:dd:ee:ff"} {
		if !slices.Contains(dc, want) {
			t.Fatalf("dumpcapCaptureArgs missing %q in %v", want, dc)
		}
	}
	if slices.Contains(dumpcapCaptureArgs("eth0", ""), "-f") {
		t.Fatal("dumpcapCaptureArgs included -f for empty filter")
	}

	ts := fingerprintDissectArgs(false)
	for _, want := range []string{"-r", "-", "-M", captureSessionReset, "-l", "-n", "-T", "fields", "eth.src"} {
		if !slices.Contains(ts, want) {
			t.Fatalf("fingerprintDissectArgs missing %q in %v", want, ts)
		}
	}
	for _, forbidden := range []string{"-i", "-f", "-s", "-B", fpSLLField} {
		if slices.Contains(ts, forbidden) {
			t.Fatalf("fingerprintDissectArgs(false) should not contain %q in %v", forbidden, ts)
		}
	}
	if !slices.Contains(fingerprintDissectArgs(true), fpSLLField) {
		t.Fatalf("fingerprintDissectArgs(true) missing %s", fpSLLField)
	}
}

func TestResolveUnprivilegedAccount(t *testing.T) {
	origLookup := lookupUser
	origLookupID := lookupUserByID
	t.Cleanup(func() {
		lookupUser = origLookup
		lookupUserByID = origLookupID
	})

	// 1. Prefers dedicated gonetwatch account.
	lookupUser = func(name string) (*user.User, error) {
		if name == "gonetwatch" {
			return &user.User{Uid: "995", Gid: "995", Username: "gonetwatch"}, nil
		}
		if name == "nobody" {
			return &user.User{Uid: "65534", Gid: "65534", Username: "nobody"}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	uid, gid, err := resolveUnprivilegedAccount()
	if err != nil || uid != 995 || gid != 995 {
		t.Fatalf("gonetwatch lookup = (%d, %d, %v), want (995, 995, nil)", uid, gid, err)
	}

	// 2. Falls back to nobody when gonetwatch does not exist.
	lookupUser = func(name string) (*user.User, error) {
		if name == "nobody" {
			return &user.User{Uid: "65534", Gid: "65534", Username: "nobody"}, nil
		}
		return nil, user.UnknownUserError(name)
	}
	uid, gid, err = resolveUnprivilegedAccount()
	if err != nil || uid != 65534 || gid != 65534 {
		t.Fatalf("nobody fallback = (%d, %d, %v), want (65534, 65534, nil)", uid, gid, err)
	}

	// 3. Falls back to verified SUDO_USER/SUDO_UID; fails closed on mismatch or missing.
	lookupUser = func(name string) (*user.User, error) { return nil, user.UnknownUserError(name) }
	lookupUserByID = func(id string) (*user.User, error) {
		if id == "1000" {
			return &user.User{Uid: "1000", Gid: "1000", Username: "alice"}, nil
		}
		return nil, user.UnknownUserIdError(0)
	}
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("SUDO_UID", "1000")
	uid, gid, err = resolveUnprivilegedAccount()
	if err != nil || uid != 1000 || gid != 1000 {
		t.Fatalf("SUDO_USER fallback = (%d, %d, %v), want (1000, 1000, nil)", uid, gid, err)
	}

	t.Setenv("SUDO_USER", "mallory")
	if _, _, err := resolveUnprivilegedAccount(); err == nil {
		t.Fatal("accepted mismatched SUDO_USER/SUDO_UID")
	}

	t.Setenv("SUDO_USER", "")
	if _, _, err := resolveUnprivilegedAccount(); err == nil {
		t.Fatal("expected fail-closed error when no unprivileged user exists")
	}
}

func TestConfigureElevatedCredentials(t *testing.T) {
	tsCmd := exec.Command("/usr/bin/tshark", "-r", "-")
	configureElevatedTShark(tsCmd, 65534, 65534)
	if tsCmd.SysProcAttr == nil || tsCmd.SysProcAttr.Credential == nil {
		t.Fatal("tshark missing SysProcAttr.Credential")
	}
	cred := tsCmd.SysProcAttr.Credential
	if cred.Uid != 65534 || cred.Gid != 65534 || len(cred.Groups) != 0 {
		t.Fatalf("unexpected tshark credential: %+v", cred)
	}
	if len(tsCmd.SysProcAttr.AmbientCaps) != 0 {
		t.Fatalf("tshark must have zero ambient caps, got %v", tsCmd.SysProcAttr.AmbientCaps)
	}
	if !slices.Contains(tsCmd.Env, "HOME=/nonexistent") || !slices.Contains(tsCmd.Env, "XDG_CONFIG_HOME=/nonexistent") {
		t.Fatalf("tshark env missing plugin isolation: %v", tsCmd.Env)
	}

	// Simulate 0750 dumpcap owned by group 963 (wireshark).
	tmp := filepath.Join(t.TempDir(), "dumpcap")
	if err := os.WriteFile(tmp, []byte("#!/bin/sh\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(tmp)
	if err != nil {
		t.Fatal(err)
	}
	expectedGID := info.Sys().(*syscall.Stat_t).Gid

	dcCmd := exec.Command(tmp, "-w", "-")
	configureElevatedDumpcap(dcCmd, tmp, 65534, 65534)
	if dcCmd.SysProcAttr == nil || dcCmd.SysProcAttr.Credential == nil {
		t.Fatal("dumpcap missing SysProcAttr.Credential")
	}
	if !slices.Equal(dcCmd.SysProcAttr.AmbientCaps, []uintptr{uintptr(unix.CAP_NET_RAW)}) {
		t.Fatalf("dumpcap ambient caps = %v, want [CAP_NET_RAW]", dcCmd.SysProcAttr.AmbientCaps)
	}
	if expectedGID != 65534 && !slices.Equal(dcCmd.SysProcAttr.Credential.Groups, []uint32{expectedGID}) {
		t.Fatalf("dumpcap supplementary groups = %v, want [%d]", dcCmd.SysProcAttr.Credential.Groups, expectedGID)
	}
}

func TestStartWithZeroCapsSetsNoNewPrivsWithoutLeakingToParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only prctl test")
	}
	var out bytes.Buffer
	cmd := exec.Command("/bin/cat", "/proc/self/status")
	cmd.Stdout = &out
	if err := startWithZeroCaps(cmd); err != nil {
		t.Fatalf("startWithZeroCaps failed: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("child failed: %v", err)
	}
	status := out.String()
	if !strings.Contains(status, "NoNewPrivs:\t1\n") {
		t.Fatalf("expected child NoNewPrivs=1, got:\n%s", status)
	}
	if !strings.Contains(status, "CapAmb:\t0000000000000000\n") {
		t.Fatalf("expected child CapAmb=0, got:\n%s", status)
	}
}

func TestStreamPipelineAndSiblingDumpcap(t *testing.T) {
	dir := t.TempDir()
	// Mock dumpcap writes a marker line to stdout (representing pcapng bytes) and blocks.
	dumpcapScript := "#!/bin/sh\necho DUMPCAP_STREAM\nexec /bin/sleep 30\n"
	if err := os.WriteFile(filepath.Join(dir, "dumpcap"), []byte(dumpcapScript), 0o700); err != nil {
		t.Fatal(err)
	}
	// Mock tshark verifies it was invoked with "-r -" (not "-i"), reads the dumpcap marker from stdin, and outputs a packet line.
	tsharkScript := "#!/bin/sh\n" +
		"case \"$*\" in\n" +
		"  *\"-r -\"*) ;;\n" +
		"  *) echo 'expected -r -' >&2; exit 3 ;;\n" +
		"esac\n" +
		"IFS= read -r marker || exit 4\n" +
		"[ \"$marker\" = \"DUMPCAP_STREAM\" ] || { echo \"bad marker: $marker\" >&2; exit 5; }\n" +
		"printf '%s\\n' '" + sample + emptyDNSAndTail + "'\n" +
		"exec /bin/sleep 30\n"
	if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte(tsharkScript), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	gotPackets := 0
	err := CaptureWithFingerprints(ctx, "eth0", "not ether src 02:00:00:00:00:01", func(p models.PacketData) {
		gotPackets++
		cancel()
	}, func() {
		t.Error("unexpected parse error")
	})
	if err != nil {
		t.Fatalf("CaptureWithFingerprints pipeline failed: %v", err)
	}
	if gotPackets != 1 {
		t.Fatalf("got %d packets, want 1", gotPackets)
	}

	// Verify dumpcap failure surfaces dumpcap stderr cleanly.
	failDumpcap := "#!/bin/sh\necho 'permission denied on eth0' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "dumpcap"), []byte(failDumpcap), 0o700); err != nil {
		t.Fatal(err)
	}
	err = CaptureWithFingerprints(context.Background(), "eth0", "", func(models.PacketData) {}, func() {})
	if err == nil || !strings.Contains(err.Error(), "permission denied on eth0") {
		t.Fatalf("expected dumpcap stderr in error, got: %v", err)
	}
}

func TestCaptureElevatedFailsClosedWithoutDumpcap(t *testing.T) {
	origEuid := geteuid
	origLook := lookPathBinary
	t.Cleanup(func() {
		geteuid = origEuid
		lookPathBinary = origLook
	})

	geteuid = func() int { return 0 }
	lookPathBinary = func(name string) (string, error) {
		if name == "tshark" {
			return "/usr/bin/tshark", nil
		}
		return "", errors.New("dumpcap missing")
	}

	err := CaptureWithFingerprints(context.Background(), "eth0", "", func(models.PacketData) {}, func() {})
	if err == nil || !strings.Contains(err.Error(), "dumpcap") {
		t.Fatalf("expected fail-closed dumpcap error when root, got: %v", err)
	}
}
