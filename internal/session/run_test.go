package session

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestMITMTargetDirection(t *testing.T) {
	got := localIPs(" 192.168.100.240 ")
	if len(got) != 1 || got[0] != "192.168.100.240" {
		t.Fatalf("localIPs(target) = %v", got)
	}

	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
ts=$(date +%s.%N)
printf '%s\t250\t198.51.100.20\t198.51.100.30\t80\t50000\t\t\t\t\t\taa:bb:cc:dd:ee:ff\t\t\t\t\tcc:cc:cc:cc:cc:cc\n' "$ts"
printf '%s\t1000\t198.51.100.10\t192.168.100.240\t443\t54321\t\t\t\t\t\taa:bb:cc:dd:ee:ff\t\t\t\t\tbb:bb:bb:bb:bb:bb\n' "$ts"
printf '%s\t400\t192.168.100.240\t198.51.100.10\t54321\t443\t\t\t\t\t\taa:bb:cc:dd:ee:ff\t\t\t\t\taa:bb:cc:dd:ee:ff\n' "$ts"
exec /bin/sleep 30
`
	if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	opts := config.Default()
	opts.Storage.Enabled = false
	var downTotal, upTotal int64
	var liveMetrics analysis.TrafficMetrics
	snap, err := Run(context.Background(), Monitor{
		Interface: "fixture",
		Target:    "192.168.100.240",
		Options:   opts,
		Export:    true,
		Display: func(ctx context.Context, stats *analysis.TrafficStats) (bool, error) {
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if stats.GetTotalPackets() >= 2 {
					downTotal, upTotal = stats.DirectionTotals()
					liveMetrics = stats.GetMetrics()
					if liveMetrics.DownloadBps > 0 && liveMetrics.UploadBps > 0 {
						return false, nil
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
			return false, fmt.Errorf("timed out waiting for target metrics: pkts=%d down=%d up=%d metrics=%+v", stats.GetTotalPackets(), downTotal, upTotal, liveMetrics)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Packets != 2 || snap.Bytes != 1400 {
		t.Fatalf("unrelated packet leaked into MITM totals: pkts=%d bytes=%d", snap.Packets, snap.Bytes)
	}
	for _, tk := range snap.Talkers {
		if tk.IP == "198.51.100.20" {
			t.Fatalf("unrelated peer leaked into MITM talkers: %+v", snap.Talkers)
		}
	}
	if downTotal != 1000 || upTotal != 400 {
		t.Fatalf("DirectionTotals = (%d, %d), want (1000, 400)", downTotal, upTotal)
	}
	if liveMetrics.DownloadBps <= 0 || liveMetrics.UploadBps <= 0 {
		t.Fatalf("expected non-zero target DownloadBps and UploadBps, got %+v", liveMetrics)
	}
	var snapDown, snapUp int64
	for _, iv := range snap.Intervals {
		snapDown += iv.Download
		snapUp += iv.Upload
	}
	if snapDown != 1000 || snapUp != 400 {
		t.Fatalf("snapshot interval totals = (%d, %d), want (1000, 400)", snapDown, snapUp)
	}
}

// Frames sourced by the target's MAC from rotating IPv6 addresses must be
// attributed to the target and count as liveness, while an unknown/host IPv6
// downlink frame must be ignored and never mark the target alive.
func TestMITMTargetIPv6Learning(t *testing.T) {
	const (
		targetMAC  = "aa:bb:cc:dd:ee:01"
		gatewayMAC = "11:22:33:44:55:66"
		target     = "192.168.100.240"
	)
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
ts=$(date +%s.%N)
printf '%s\t500\t\t\t443\t54321\t\t\t\t\t\taa:bb:cc:dd:ee:01\t\t\t2606:4700::1\t2001:db8::abcd\t11:22:33:44:55:66\n' "$ts"
sleep 0.4
printf '%s\t900\t\t\t54321\t443\t\t\t\t\t\t11:22:33:44:55:66\t\t\t2001:db8::abcd\t2606:4700::1\taa:bb:cc:dd:ee:01\n' "$ts"
printf '%s\t777\t\t\t443\t54321\t\t\t\t\t\t22:22:22:22:22:22\t\t\t2606:4700::2\t2001:db8::9999\t11:22:33:44:55:66\n' "$ts"
printf '%s\t1200\t\t\t443\t54321\t\t\t\t\t\taa:bb:cc:dd:ee:01\t\t\t2606:4700::1\t2001:db8::abcd\t11:22:33:44:55:66\n' "$ts"
printf '%s\t100\t\t\t\t\t5353\t5353\t\t\t\t33:33:00:00:00:fb\t\t\tfe80::1234\tff02::fb\taa:bb:cc:dd:ee:01\n' "$ts"
exec /bin/sleep 30
`
	if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var observed []string
	checkedEarly := false
	opts := config.Default()
	opts.Storage.Enabled = false
	var down, up int64
	snap, err := Run(context.Background(), Monitor{
		Interface: "fixture",
		Target:    target,
		TargetMAC: targetMAC,
		Options:   opts,
		ObserveTargetIPv6: func(ip string) {
			mu.Lock()
			observed = append(observed, ip)
			mu.Unlock()
		},
		Export: true,
		Display: func(ctx context.Context, stats *analysis.TrafficStats) (bool, error) {
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				total := stats.GetTotalPackets()
				if total == 0 && !checkedEarly {
					if _, ok := stats.GetLastSeen(target); ok {
						return false, fmt.Errorf("downlink-only IPv6 frame marked target alive")
					}
					checkedEarly = true
				}
				if total >= 3 {
					down, up = stats.DirectionTotals()
					if idle := stats.GetIdleDuration(target); idle > 5*time.Second {
						return false, fmt.Errorf("IPv6 traffic did not refresh target liveness: idle=%v", idle)
					}
					// Rates use completed 250ms buckets; keep polling until the
					// bucket holding the attributed frames is closed.
					m := stats.GetMetrics()
					if m.DownloadBps > 0 && m.UploadBps > 0 {
						return false, nil
					}
				}
				time.Sleep(25 * time.Millisecond)
			}
			return false, fmt.Errorf("timed out waiting for IPv6 target traffic: %d", stats.GetTotalPackets())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Packets != 3 || snap.Bytes != 2200 {
		t.Fatalf("host/unknown IPv6 downlink leaked into MITM totals: pkts=%d bytes=%d", snap.Packets, snap.Bytes)
	}
	if down != 1200 || up != 1000 {
		t.Fatalf("DirectionTotals = (%d, %d), want (1200, 1000)", down, up)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(observed) != 2 || observed[0] != "2001:db8::abcd" || observed[1] != "fe80::1234" {
		t.Fatalf("ObserveTargetIPv6 = %v", observed)
	}
	var snapDown, snapUp int64
	for _, iv := range snap.Intervals {
		snapDown += iv.Download
		snapUp += iv.Upload
	}
	if snapDown != 1200 || snapUp != 1000 {
		t.Fatalf("snapshot interval totals = (%d, %d), want (1200, 1000)", snapDown, snapUp)
	}
}

func TestMITMCaptureFilter(t *testing.T) {
	if got, want := mitmCaptureFilter("ee:ac:9c:6f:74:2b", "10.9.58.57", "aa:bb:cc:dd:ee:01", false),
		"not ether src ee:ac:9c:6f:74:2b and (host 10.9.58.57 or ether host aa:bb:cc:dd:ee:01)"; got != want {
		t.Fatalf("IPv4 filter = %q, want %q", got, want)
	}
	if got, want := mitmCaptureFilter("ee:ac:9c:6f:74:2b", "192.168.100.240", "aa:bb:cc:dd:ee:01", true),
		"not ether src ee:ac:9c:6f:74:2b and (host 192.168.100.240 or ether host aa:bb:cc:dd:ee:01 or (ip6 and ether dst ee:ac:9c:6f:74:2b))"; got != want {
		t.Fatalf("IPv6 filter = %q, want %q", got, want)
	}
	if got, want := mitmCaptureFilter("ee:ac:9c:6f:74:2b", "10.9.58.57", "", false),
		"not ether src ee:ac:9c:6f:74:2b and host 10.9.58.57"; got != want {
		t.Fatalf("IP-only filter = %q, want %q", got, want)
	}
}

func TestDisplaySuppressesLogs(t *testing.T) {
	var logBuf, slogBuf bytes.Buffer
	origSlog := slog.Default()
	origLog := log.Writer()
	slog.SetDefault(slog.New(slog.NewTextHandler(&slogBuf, nil)))
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		slog.SetDefault(origSlog)
		log.SetOutput(origLog)
	})

	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
ts=$(date +%s.%N)
printf '%s\t100\t192.0.2.1\t192.0.2.2\t443\t54321\t\t\t\t\t\taa:bb:cc:dd:ee:ff\t\t\t\t\tbb:bb:cc:dd:ee:ff\n' "$ts"
exec /bin/sleep 30
`
	if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	opts := config.Default()
	opts.Storage.Enabled = false
	_, err := Run(context.Background(), Monitor{
		Interface: "fixture",
		Options:   opts,
		Display: func(ctx context.Context, stats *analysis.TrafficStats) (bool, error) {
			deadline := time.Now().Add(3 * time.Second)
			for stats.GetTotalPackets() == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			log.Println("NDP: should not leak to terminal")
			slog.Warn("should not leak to terminal")
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if logBuf.Len() != 0 || slogBuf.Len() != 0 {
		t.Fatalf("logs leaked during Display: log=%q slog=%q", logBuf.String(), slogBuf.String())
	}

	log.Println("after-display")
	slog.Info("after-display")
	if !strings.Contains(logBuf.String(), "after-display") || !strings.Contains(slogBuf.String(), "after-display") {
		t.Fatalf("logs not restored after Run: log=%q slog=%q", logBuf.String(), slogBuf.String())
	}
}

func TestMITMTargetPersistedAndOnStart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "tshark"), []byte("#!/bin/sh\nexec /bin/sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var started bool
	var onStartCtx context.Context
	dbPath := filepath.Join(dir, "history.db")
	snap, err := Run(context.Background(), Monitor{
		Interface: "fixture",
		Target:    "192.168.100.240",
		Options:   config.Default(),
		Duration:  200 * time.Millisecond,
		DB:        dbPath,
		Export:    true,
		OnStart: func(ctx context.Context, stats *analysis.TrafficStats) {
			started = stats != nil
			onStartCtx = ctx
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !started || onStartCtx == nil || onStartCtx.Err() == nil {
		t.Fatalf("OnStart did not run or ctx not canceled: started=%v ctx=%v", started, onStartCtx)
	}
	if snap == nil || snap.Target != "192.168.100.240" {
		t.Fatalf("snapshot target missing: %+v", snap)
	}
	db, err := storage.Open(dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	loaded, err := db.Load(snap.ID)
	if err != nil || loaded.Target != "192.168.100.240" {
		t.Fatalf("stored target = %q, err = %v", loaded.Target, err)
	}
}
