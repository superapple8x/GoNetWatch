package storage

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
)

func TestDNSMigrationAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = raw.Exec(schema + `
 INSERT INTO sessions(interface,start_ns,end_ns,status,options) VALUES('legacy',1,2,'complete','{}');
 INSERT INTO traffic_samples VALUES(1,1,1,42,0,0,1,0,0);`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	for _, write := range []bool{false, true} {
		db, err := Open(path, write)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := db.Load(1)
		if err != nil || len(snap.Intervals) != 1 || snap.Intervals[0].DNS != nil || snap.Intervals[0].Bytes != 42 {
			t.Fatal(snap, err)
		}
		if !write {
			if db.version != 2 {
				t.Fatal(db.version)
			}
			db.Close()
			continue
		}
		defer db.Close()
		if db.version != 3 {
			t.Fatal(db.version)
		}
		m := Summary{Start: time.Now().Add(-24 * time.Hour)}
		if err = db.Start(&m); err != nil {
			t.Fatal(err)
		}
		m.Status = "complete"
		m.End = m.Start.Add(time.Second)
		row := analysis.Interval{Start: m.Start, DurationNS: 1e9, DNS: &analysis.DNSHistory{Queries: 2}}
		if err = db.Save(m, analysis.Batch{Rows: []analysis.Interval{row, row}}); err == nil {
			t.Fatal("duplicate should roll back")
		}
		if err = db.Save(m, analysis.Batch{Rows: []analysis.Interval{row}}); err != nil {
			t.Fatal(err)
		}
		count := 0
		err = db.History(m.ID, m.Start, func(v analysis.Interval) error {
			count++
			if v.DNS == nil || v.DNS.Queries != 2 {
				t.Fatal(v)
			}
			return nil
		})
		if err != nil || count != 1 {
			t.Fatal(count, err)
		}
		if err = db.Prune(time.Now()); err != nil {
			t.Fatal(err)
		}
		if err = db.db.QueryRow("SELECT count(*) FROM traffic_samples").Scan(&count); err != nil || count != 0 {
			t.Fatal(count, err)
		}
	}
}
