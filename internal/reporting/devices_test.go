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

func TestDeviceExportsHTMLJSONAndCSV(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	snap := storage.Snapshot{
		Summary: storage.Summary{
			ID:        7,
			Interface: "eth0",
			Status:    "complete",
			Start:     now.Add(-time.Minute),
			End:       now,
			Bytes:     8192,
			Packets:   40,
			Protocols: []analysis.ProtocolStat{{Protocol: "TCP", Count: 30}, {Protocol: "UDP", Count: 10}},
		},
		Intervals: []analysis.Interval{
			{Start: now.Add(-time.Minute), DurationNS: int64(time.Second), Bytes: 8192, Packets: 40},
		},
		DevicesMeta: &analysis.FingerprintMeta{Partial: true, Skipped: 2, IPOnly: false},
		Devices: []analysis.Device{
			{
				MAC:           "02:aa:bb:cc:dd:01",
				IP:            "10.0.0.44",
				Hostname:      "galaxy-a54",
				OSFamily:      "Android 14",
				BaseFamily:    "Android",
				Confidence:    85,
				JA4:           "t13d1516h2_8daaf6152771_e5627efa2ab1",
				RandomizedMAC: true,
				Bytes:         4096,
				Packets:       20,
				LastSeen:      now,
				Evidence:      []string{"DHCP", "stack", "JA4"},
			},
			{
				MAC:      "00:11:22:33:44:01",
				IP:       "10.0.0.1",
				IsRouter: true,
				Bytes:    4096,
				Packets:  20,
				LastSeen: now,
				Evidence: []string{"ARP/IP only"},
			},
		},
	}

	dir := t.TempDir()

	// 1. HTML report includes Observed devices, family summary, JA4, Evidence, flags, and partial notice.
	htmlPath := filepath.Join(dir, "report.html")
	if _, err := Save(snap, "html", dir, htmlPath); err != nil {
		t.Fatalf("save html: %v", err)
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	body := string(rawHTML)
	for _, want := range []string{"Observed devices", "Partial device inventory", "Android", "galaxy-a54", "85%", "DHCP, stack, JA4", "t13d1516h2_8daaf6152771_e5627efa2ab1", "randomized", "router"} {
		if !strings.Contains(body, want) {
			t.Fatalf("HTML report missing %q", want)
		}
	}

	// 2. JSON export includes Devices, DevicesMeta, and DeviceFamilies without mutating Intervals.
	jsonPath := filepath.Join(dir, "report.json")
	if _, err := Save(snap, "json", dir, jsonPath); err != nil {
		t.Fatalf("save json: %v", err)
	}
	rawJSON, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Devices        []analysis.Device         `json:"Devices"`
		DevicesMeta    *analysis.FingerprintMeta `json:"DevicesMeta"`
		DeviceFamilies map[string]int            `json:"DeviceFamilies"`
		Intervals      []analysis.Interval       `json:"Intervals"`
	}
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if len(parsed.Devices) != 2 || parsed.DevicesMeta == nil || !parsed.DevicesMeta.Partial || parsed.DeviceFamilies["Android"] != 1 || len(parsed.Intervals) != 1 {
		t.Fatalf("unexpected JSON payload: %+v", parsed)
	}

	// 3. CSV export preserves exact existing time-series schema unchanged.
	csvPath := filepath.Join(dir, "report.csv")
	if _, err := Save(snap, "csv", dir, csvPath); err != nil {
		t.Fatalf("save csv: %v", err)
	}
	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil || len(records) != 2 || len(records[0]) != 11 {
		t.Fatalf("CSV schema changed unexpectedly: rows=%d cols=%d err=%v", len(records), len(records[0]), err)
	}

	// 4. Disabled fingerprinting (nil DevicesMeta and empty Devices) omits HTML section.
	snapDisabled := snap
	snapDisabled.Devices = nil
	snapDisabled.DevicesMeta = nil
	htmlDisabled := filepath.Join(dir, "disabled.html")
	if _, err := Save(snapDisabled, "html", dir, htmlDisabled); err != nil {
		t.Fatal(err)
	}
	rawDisabled, err := os.ReadFile(htmlDisabled)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDisabled), "Observed devices") {
		t.Fatal("disabled fingerprinting should omit Observed devices section")
	}
}
