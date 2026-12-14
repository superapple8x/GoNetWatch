package reporting

import (
	"encoding/csv"
	"encoding/json"
	"os"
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

func TestAsymmetricMITMReportAndPermissions(t *testing.T) {
	start := time.Unix(1700000000, 0).UTC()
	end := start.Add(10 * time.Second)
	s := storage.Snapshot{
		Summary: storage.Summary{
			ID:        12,
			Interface: "wlp147s0",
			Target:    "10.9.58.57",
			Start:     start,
			End:       end,
			Bytes:     16384,
			Packets:   40,
			Status:    "complete",
		},
		Intervals: []analysis.Interval{
			{Start: start, DurationNS: int64(time.Second), Bytes: 16384, Upload: 16384, Download: 0, Packets: 40},
		},
	}
	dir := t.TempDir()
	path, err := Save(s, "html", dir, "")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0644 {
		t.Fatalf("report permissions = %o, want 0644", mode)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	for _, want := range []string{"One-way MITM detected:", "16.0 KB", "10.9.58.57", "0 B of download"} {
		if !strings.Contains(html, want) {
			t.Errorf("asymmetric report missing %q", want)
		}
	}

	// Bidirectional traffic must not show the asymmetric warning.
	s.Intervals[0].Download = 1024
	path2, err := Save(s, "html", dir, "")
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw2), "One-way MITM detected:") {
		t.Error("unexpected asymmetric MITM warning on bidirectional report")
	}
}
