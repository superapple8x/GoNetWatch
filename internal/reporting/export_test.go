package reporting

import (
	"encoding/csv"
	"encoding/json"
	"os"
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

func TestSavedReportsAreReadable(t *testing.T) {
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
	if dirInfo.Mode().Perm()&0055 == 0 {
		t.Fatalf("report dir not readable/traversable by non-owner: %04o", dirInfo.Mode().Perm())
	}
	autoInfo, err := os.Stat(autoPath)
	if err != nil {
		t.Fatal(err)
	}
	if autoInfo.Mode().Perm() != 0644 {
		t.Fatalf("auto report mode = %04o, want 0644", autoInfo.Mode().Perm())
	}

	explicitPath := filepath.Join(reportDir, "custom.json")
	if _, err := Save(s, "json", reportDir, explicitPath); err != nil {
		t.Fatal(err)
	}
	explicitInfo, err := os.Stat(explicitPath)
	if err != nil {
		t.Fatal(err)
	}
	if explicitInfo.Mode().Perm() != 0644 {
		t.Fatalf("explicit report mode = %04o, want 0644", explicitInfo.Mode().Perm())
	}
}
