package tshark

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"gonetwatch/internal/safeexec"

	"golang.org/x/sys/unix"
)

const (
	// Linux CAP_NET_RAW capability number (include/uapi/linux/capability.h).
	capNetRaw = uintptr(unix.CAP_NET_RAW)
)

var (
	geteuid         = os.Geteuid
	lookupUser      = user.Lookup
	lookupUserByID  = user.LookupId
	lookPathBinary  = safeexec.LookPath
	accessExecutable = func(path string) error {
		return unix.Access(path, unix.X_OK)
	}
	statBinary = os.Stat
)

var unprivilegedTSharkEnv = []string{
	"HOME=/nonexistent",
	"XDG_CONFIG_HOME=/nonexistent",
	"XDG_CACHE_HOME=/nonexistent",
	"PATH=/usr/bin:/bin",
	"LANG=C",
}

var dumpcapEnv = []string{
	"HOME=/nonexistent",
	"PATH=/usr/sbin:/sbin:/usr/bin:/bin",
	"LANG=C",
}

// resolveUnprivilegedAccount picks a non-root UID/GID to run packet dissectors
// (and dumpcap with CAP_NET_RAW) when GoNetWatch is invoked as root (e.g. MITM
// mode via sudo). Preference: dedicated "gonetwatch" user -> "nobody" (no access
// to the operator's home directory) -> verified invoking SUDO_USER.
func resolveUnprivilegedAccount() (uid, gid uint32, err error) {
	for _, name := range []string{"gonetwatch", "nobody"} {
		if acct, err := lookupUser(name); err == nil && acct != nil {
			if u, g, ok := parseNonRootIDs(acct); ok {
				return u, g, nil
			}
		}
	}
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		uidStr := strings.TrimSpace(os.Getenv("SUDO_UID"))
		if acct, err := lookupUserByID(uidStr); err == nil && acct != nil && acct.Username == sudoUser {
			if u, g, ok := parseNonRootIDs(acct); ok {
				return u, g, nil
			}
		}
	}
	return 0, 0, fmt.Errorf("no unprivileged account (gonetwatch or nobody) available to drop tshark root privileges")
}

func parseNonRootIDs(acct *user.User) (uid, gid uint32, ok bool) {
	u, err := strconv.ParseUint(acct.Uid, 10, 32)
	if err != nil || u == 0 {
		return 0, 0, false
	}
	g, err := strconv.ParseUint(acct.Gid, 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(u), uint32(g), true
}

func dumpcapCaptureArgs(iface, filter string) []string {
	args := []string{
		"-q",
		"-i", iface,
		"-s", fingerprintSnapLen,
		"-B", captureBufferMiB,
		"-w", "-",
	}
	if filter != "" {
		args = append(args, "-f", filter)
	}
	return args
}

func fingerprintDissectArgs(withSLL bool) []string {
	args := make([]string, 0, 10+len(tsharkPrefs)*2+fpTotalColsWithSL*2)
	args = append(args,
		"-r", "-",
		"-M", captureSessionReset,
		"-l", "-n",
		"-T", "fields", "-E", "occurrence=f",
	)
	for _, pref := range tsharkPrefs {
		args = append(args, "-o", pref)
	}
	for _, f := range fields {
		args = append(args, "-e", f)
	}
	for _, f := range dnsFields {
		args = append(args, "-e", f)
	}
	for _, f := range fpScalarFields {
		args = append(args, "-e", f)
	}
	if withSLL {
		args = append(args, "-e", fpSLLField)
	}
	for _, f := range fpRareFields {
		args = append(args, "-e", f)
	}
	return args
}

// findSiblingDumpcap returns a validated dumpcap binary in the same directory
// as tsharkPath when it exists, is not world-writable, and is executable by
// the current process.
func findSiblingDumpcap(tsharkPath string) (string, bool) {
	candidate := filepath.Join(filepath.Dir(tsharkPath), "dumpcap")
	info, err := statBinary(candidate)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o002 != 0 {
		return "", false
	}
	if err := accessExecutable(candidate); err != nil {
		return "", false
	}
	return candidate, true
}

// configureElevatedDumpcap drops dumpcap to an unprivileged UID/GID keeping
// only CAP_NET_RAW (and dumpcap's owning group when mode is group-exec-only
// such as 0750 root:wireshark).
func configureElevatedDumpcap(cmd *exec.Cmd, dumpcapPath string, uid, gid uint32) {
	var groups []uint32
	if info, err := statBinary(dumpcapPath); err == nil {
		perm := info.Mode().Perm()
		if perm&0o001 == 0 && perm&0o010 != 0 {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Gid != gid {
				groups = []uint32{st.Gid}
			}
		}
	}
	cmd.Env = dumpcapEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uid,
			Gid:    gid,
			Groups: groups,
		},
		AmbientCaps: []uintptr{capNetRaw},
	}
}

// configureElevatedTShark drops tshark's entire dissector process to an
// unprivileged UID/GID with zero capabilities, zero supplementary groups, and
// a minimal environment that prevents loading user plugins.
func configureElevatedTShark(cmd *exec.Cmd, uid, gid uint32) {
	cmd.Env = unprivilegedTSharkEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uid,
			Gid: gid,
		},
	}
}

// startWithZeroCaps starts cmd on a dedicated, disposable OS thread after
// clearing all Linux ambient capabilities and enabling PR_SET_NO_NEW_PRIVS.
// Leaving the thread locked when the goroutine exits instructs the Go runtime
// to terminate that OS thread, so ambient capabilities on other threads (such
// as systemd AmbientCapabilities=CAP_NET_RAW for future dumpcap spawns) remain
// intact.
func startWithZeroCaps(cmd *exec.Cmd) error {
	if runtime.GOOS != "linux" {
		return cmd.Start()
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// Intentionally do not unlock: the Go runtime terminates this OS thread
		// when the goroutine returns so capability/nnp changes cannot leak.
		_ = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
		_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
		done <- cmd.Start()
	}()
	return <-done
}
