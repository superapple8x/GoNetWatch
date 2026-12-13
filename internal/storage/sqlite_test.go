package storage

import (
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
