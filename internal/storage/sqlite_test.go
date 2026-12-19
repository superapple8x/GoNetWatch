package storage

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
)

func TestActiveInterruptedAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	open := func(write bool) *Store {
		t.Helper()
		db, err := Open(path, write)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	writer := open(true)
	m := Summary{Start: time.Now().Add(-8 * 24 * time.Hour)}
	if err := writer.Start(&m); err != nil {
		t.Fatal(err)
	}
	if err := writer.Save(m, analysis.Batch{Rows: []analysis.Interval{{Start: m.Start, DurationNS: 1}}, Changes: map[int64]analysis.Alert{1: {ID: 1}}}); err != nil {
		t.Fatal(err)
	}
	if second, err := Open(path, true); err == nil {
		second.Close()
		t.Fatal("concurrent writer allowed")
	}
	if err := writer.Prune(time.Now()); err != nil {
		t.Fatal(err)
	}
	check := func(status string) {
		t.Helper()
		reader := open(false)
		defer reader.Close()
		s, err := reader.Load(m.ID)
		if err != nil || s.Status != status || s.Incomplete != (status == "interrupted") {
			t.Fatalf("%s: %+v %v", status, s, err)
		}
	}
	check("running")
	writer.Close() // No final checkpoint, as on process termination.
	check("interrupted")
	writer = open(true)
	defer writer.Close()
	check("interrupted")
	if err := writer.Prune(time.Now().Add(-7 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"sessions", "traffic_samples", "incidents"} {
		var n int
		if err := writer.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("retention %s: %d %v", table, n, err)
		}
	}
}

func TestTargetPersistenceAndV1Migration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	v1Schema := `
CREATE TABLE sessions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, interface TEXT NOT NULL,
 start_ns INTEGER NOT NULL, end_ns INTEGER NOT NULL, status TEXT NOT NULL,
 bytes INTEGER NOT NULL DEFAULT 0, packets INTEGER NOT NULL DEFAULT 0,
 parse_errors INTEGER NOT NULL DEFAULT 0, analysis_drops INTEGER NOT NULL DEFAULT 0,
 unplaced INTEGER NOT NULL DEFAULT 0, missing INTEGER NOT NULL DEFAULT 0,
 incomplete INTEGER NOT NULL DEFAULT 0, protocols TEXT NOT NULL DEFAULT '[]', options TEXT NOT NULL
);
CREATE TABLE traffic_samples(
 session_id INTEGER REFERENCES sessions ON DELETE CASCADE,
 start_ns INTEGER, duration_ns INTEGER NOT NULL, bytes INTEGER NOT NULL,
 download INTEGER NOT NULL, upload INTEGER NOT NULL, packets INTEGER NOT NULL,
 parse_errors INTEGER NOT NULL, analysis_drops INTEGER NOT NULL,
 PRIMARY KEY(session_id,start_ns)
) WITHOUT ROWID;
CREATE TABLE incidents(
 session_id INTEGER REFERENCES sessions ON DELETE CASCADE,
 sequence INTEGER, event TEXT NOT NULL, PRIMARY KEY(session_id,sequence)
) WITHOUT ROWID;
PRAGMA application_id=0x474e5731;
PRAGMA user_version=1;`
	start := time.Now().Add(-time.Hour).UTC()
	if _, err := raw.Exec(v1Schema); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO sessions(interface,start_ns,end_ns,status,options) VALUES('eth0',?,?,'complete','{}')`, start.UnixNano(), start.Add(time.Minute).UnixNano()); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	// Read-only open on v1 schema must succeed without mutating the DB.
	ro, err := Open(path, false)
	if err != nil {
		t.Fatalf("read-only v1 open: %v", err)
	}
	snap, err := ro.Load(1)
	ro.Close()
	if err != nil || snap.Interface != "eth0" || snap.Target != "" {
		t.Fatalf("v1 load: %+v %v", snap, err)
	}

	// Write open migrates v1 -> v2 and persists MITM target on new sessions.
	rw, err := Open(path, true)
	if err != nil {
		t.Fatalf("write open v1 migrate: %v", err)
	}
	m := Summary{Interface: "wlan0", Target: "192.168.1.50", Start: time.Now().UTC()}
	if err := rw.Start(&m); err != nil {
		t.Fatal(err)
	}
	m.End = m.Start.Add(5 * time.Second)
	m.Status = "complete"
	if err := rw.Save(m, analysis.Batch{}); err != nil {
		t.Fatal(err)
	}
	rw.Close()

	ro, err = Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	s1, err := ro.Load(1)
	if err != nil || s1.Target != "" {
		t.Fatalf("migrated passive session: %+v %v", s1, err)
	}
	s2, err := ro.Load(m.ID)
	if err != nil || s2.Target != "192.168.1.50" || s2.Interface != "wlan0" {
		t.Fatalf("mitm session: %+v %v", s2, err)
	}
}

func TestOpenRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "history.db")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(link, true); err == nil {
		s.Close()
		t.Fatal("Open(write=true) followed symlink")
	}
	if s, err := Open(link, false); err == nil {
		s.Close()
		t.Fatal("Open(write=false) followed symlink")
	}
	// Verify victim was untouched.
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "keep-me" {
		t.Fatalf("victim modified: %q err=%v", got, err)
	}

	// Symlink parent directory must also be rejected on write.
	realSub := filepath.Join(dir, "real-sub")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link-sub")
	if err := os.Symlink(realSub, linkDir); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(filepath.Join(linkDir, "history.db"), true); err == nil {
		s.Close()
		t.Fatal("Open(write=true) allowed symlink parent directory")
	}
}
