package reporting

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/storage"
)

func TestHistoricalExports(t *testing.T) {
	start := time.Unix(123456, 0).UTC()
	end := start.Add(1500 * time.Millisecond)
	s := storage.Snapshot{
		Summary:   storage.Summary{ID: 42, Start: start, End: end, Bytes: 120, Packets: 2, Status: "complete", ParseErrors: 3},
		Intervals: []analysis.Interval{{Start: start, DurationNS: 1e9, Bytes: 20, Packets: 1, ParseErrors: 3}, {Start: start.Add(time.Second), DurationNS: 5e8, Bytes: 100, Packets: 1}},
		Alerts:    []analysis.Alert{{Timestamp: start, Message: "<script>wrong</script>", Recovered: &end, Severity: "Warning"}},
	}
	dir := t.TempDir()
	export := func(format string) string {
		t.Helper()
		path, err := Save(s, format, dir, "")
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var decoded storage.Snapshot
	if err := json.Unmarshal([]byte(export("json")), &decoded); err != nil || decoded.Bytes != 120 || decoded.Intervals[0].ParseErrors != 3 {
		t.Fatalf("json: %+v %v", decoded, err)
	}
	rows, err := csv.NewReader(strings.NewReader(export("csv"))).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][3] != "20" || rows[1][7] != "3" || rows[2][3] != "100" || rows[2][2] != "500000000" {
		t.Fatalf("csv: %v %v", rows, err)
	}
	html := export("html")
	for _, want := range []string{"120 bytes", "Parse errors: 3", "Recovered", "1.5s", "Traffic timeline", formatBps(640), formatBps(1600), "&lt;script&gt;wrong"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestSavedReportsArePrivate(t *testing.T) {
	start := time.Unix(123456, 0).UTC()
	s := storage.Snapshot{
		Summary: storage.Summary{ID: 1, Start: start, End: start.Add(time.Second), Status: "complete"},
	}
	reportDir := filepath.Join(t.TempDir(), "reports")
	autoPath, err := Save(s, "html", reportDir, "")
	if err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(reportDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("report dir mode = %04o, want 0700", dirInfo.Mode().Perm())
	}
	autoInfo, err := os.Stat(autoPath)
	if err != nil {
		t.Fatal(err)
	}
	if autoInfo.Mode().Perm() != 0o600 {
		t.Fatalf("auto report mode = %04o, want 0600", autoInfo.Mode().Perm())
	}

	explicitPath := filepath.Join(reportDir, "custom.json")
	if _, err := Save(s, "json", reportDir, explicitPath); err != nil {
		t.Fatal(err)
	}
	explicitInfo, err := os.Stat(explicitPath)
	if err != nil {
		t.Fatal(err)
	}
	if explicitInfo.Mode().Perm() != 0o600 {
		t.Fatalf("explicit report mode = %04o, want 0600", explicitInfo.Mode().Perm())
	}

	// Symlink at explicit destination must be rejected.
	target := filepath.Join(reportDir, "target.json")
	link := filepath.Join(reportDir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(s, "json", reportDir, link); err == nil {
		t.Fatal("expected symlink explicit report destination to fail")
	}
}

func TestSudoOwnerValidation(t *testing.T) {
	origEuid := geteuid
	origLookup := lookupUserByID
	t.Cleanup(func() {
		geteuid = origEuid
		lookupUserByID = origLookup
	})

	geteuid = func() int { return 0 }
	lookupUserByID = func(uid string) (*user.User, error) {
		if uid == "1000" {
			return &user.User{Uid: "1000", Gid: "1000", Username: "alice"}, nil
		}
		return nil, user.UnknownUserIdError(9999)
	}

	// Valid consistent SUDO_USER/SUDO_UID/SUDO_GID.
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("SUDO_UID", "1000")
	t.Setenv("SUDO_GID", "1000")
	uid, gid, ok := sudoOwner()
	if !ok || uid != 1000 || gid != 1000 {
		t.Fatalf("sudoOwner() = (%d, %d, %v), want (1000, 1000, true)", uid, gid, ok)
	}

	// Missing SUDO_USER must be rejected.
	t.Setenv("SUDO_USER", "")
	if _, _, ok := sudoOwner(); ok {
		t.Fatal("accepted SUDO_UID without SUDO_USER")
	}

	// Mismatched SUDO_USER vs SUDO_UID must be rejected.
	t.Setenv("SUDO_USER", "bob")
	if _, _, ok := sudoOwner(); ok {
		t.Fatal("accepted mismatched SUDO_USER/SUDO_UID")
	}

	// Mismatched SUDO_GID must be rejected.
	t.Setenv("SUDO_USER", "alice")
	t.Setenv("SUDO_GID", "0")
	if _, _, ok := sudoOwner(); ok {
		t.Fatal("accepted unrelated SUDO_GID")
	}

	// Non-root caller never trusts SUDO_* env vars.
	geteuid = func() int { return 1000 }
	t.Setenv("SUDO_GID", "1000")
	if _, _, ok := sudoOwner(); ok {
		t.Fatal("trusted SUDO_* when non-root")
	}
}
