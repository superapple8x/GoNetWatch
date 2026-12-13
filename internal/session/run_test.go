package session

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/config"
	"gonetwatch/internal/models"
	"gonetwatch/internal/storage"
)

func startTest(t *testing.T) (*recorder, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test history.db")
	db, err := storage.Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Alerts.Source = 1
	s := analysis.NewWithConfig(opts.Detector())
	s.SetLocalIPs([]string{"local"})
	s.EnableHistory()
	r := &recorder{store: db, stats: s, meta: storage.Summary{Start: s.GetStartTime(), Interface: "test", Options: opts}}
	if err = db.Start(&r.meta); err != nil {
		t.Fatal(err)
	}
	return r, path
}

func TestReopenBeyondDashboardHistory(t *testing.T) {
	r, path := startTest(t)
	s := r.stats
	start := s.GetStartTime()
	s.RecordParseError()
	for i := range 2 {
		s.ProcessPacket(models.PacketData{Timestamp: start.Add(time.Duration(i) * time.Millisecond), Length: 200, SrcIP: "local", DstIP: "remote", Protocol: "TCP", Hostname: "private.test"})
	}
	// No dashboard ticks, including across a five-minute history rollover.
	for i := 5; i <= 305; i += 5 {
		r.flush(start.Add(time.Duration(i)*time.Second), false)
	}
	s.ProcessPacket(models.PacketData{Timestamp: start.Add(305 * time.Second), Length: 100, SrcIP: "remote", DstIP: "local", Protocol: "UDP"})
	s.ProcessPacket(models.PacketData{Timestamp: start.Add(305 * time.Second), Length: 50, SrcIP: "a", DstIP: "b", Protocol: "UDP"})
	s.Close()
	r.flush(start.Add(305*time.Second+250*time.Millisecond), true)
	if r.failure != nil {
		t.Fatal(r.failure)
	}
	if err := r.store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.Load(r.meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Incomplete || got.Status != "complete" || got.Bytes != 550 || got.Packets != 4 || len(got.Protocols) != 2 || len(got.Domains) != 0 || len(got.Intervals) != 306 {
		t.Fatalf("summary: %+v, rows=%d", got.Summary, len(got.Intervals))
	}
	first, last := got.Intervals[0], got.Intervals[305]
	if first.Upload != 400 || first.ParseErrors != 1 || got.Intervals[10].Packets != 0 || last.DurationNS != 250000000 || last.Download != 100 || last.Bytes != 150 {
		t.Fatalf("bad intervals: %+v %+v", first, last)
	}
	if len(got.Alerts) != 1 || got.Alerts[0].Threshold != 1 || got.Alerts[0].Recovered == nil || !got.Alerts[0].Recovered.Equal(start.Add(2*time.Second)) {
		t.Fatalf("incident: %+v", got.Alerts)
	}
}

func TestFailedTransactionAndLateFrame(t *testing.T) {
	r, path := startTest(t)
	defer r.store.Close()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TRIGGER fail BEFORE INSERT ON traffic_samples WHEN NEW.packets>0 BEGIN SELECT RAISE(ABORT,'disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	start := r.meta.Start
	r.stats.ProcessPacket(models.PacketData{Length: 500, Timestamp: start.Add(time.Second)})
	r.flush(start.Add(3*time.Second), false)
	if r.failure == nil || !r.stats.HistoryIncomplete.Load() {
		t.Fatal("silent write failure")
	}
	r.stats.ProcessPacket(models.PacketData{Length: 300, Timestamp: start})
	r.stats.Close()
	r.flush(start.Add(4*time.Second), true)
	s, err := r.store.Load(r.meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Bytes != 800 || len(s.Intervals) != 2 || s.UnplacedPackets != 1 || !s.Incomplete || s.MissingIntervals != 2 {
		t.Fatalf("partial transaction or lost accounting: %+v", s)
	}
}

func TestStalledRecorder(t *testing.T) {
	r, _ := startTest(t)
	defer r.store.Close()
	r.stats.ProcessPacket(models.PacketData{Length: 100, Timestamp: r.meta.Start.Add(130 * time.Second)})
	r.stats.Close()
	r.flush(r.meta.Start.Add(150*time.Second), true)
	if !r.meta.Incomplete || r.meta.MissingIntervals == 0 || r.meta.UnplacedPackets != 1 || r.meta.Bytes != 100 {
		t.Fatalf("stall recorded as idle: %+v", r.meta)
	}
}

func TestHeadless(t *testing.T) {
	for _, test := range []struct{ name, script, status string }{
		{"timeout", "exec /bin/sleep 30", "complete"},
		{"capture failure", "exit 2", "failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte("#!/bin/sh\n"+test.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			m := Monitor{Interface: "fixture", Options: config.Default(), Duration: 200 * time.Millisecond, DB: filepath.Join(dir, "history.db")}
			_, err := Run(context.Background(), m)
			if (err != nil) != (test.status == "failed") {
				t.Fatalf("capture result %v", err)
			}
			db, err := storage.Open(m.DB, false)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s, err := db.Load(1)
			if err != nil || s.Status != test.status || len(s.Intervals) != 1 {
				t.Fatalf("outcome %+v %v", s, err)
			}
		})
	}
}
