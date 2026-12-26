package storage

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"gonetwatch/internal/analysis"
)

func TestDevicesMigrationUpsertAndCascade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v3.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = raw.Exec(schema + `
ALTER TABLE traffic_samples ADD COLUMN dns TEXT;
PRAGMA user_version=3;
INSERT INTO sessions(interface,start_ns,end_ns,status,options) VALUES('eth0',100,200,'complete','{}');
INSERT INTO traffic_samples VALUES(1,100,100,50,0,0,1,0,0,NULL);`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	// 1. Read-only open on schema 3 must not migrate and returns nil Devices / DevicesMeta.
	ro, err := Open(path, false)
	if err != nil {
		t.Fatalf("read-only v3 open: %v", err)
	}
	snap3, err := ro.Load(1)
	if err != nil || ro.version != 3 || snap3.Devices != nil || snap3.DevicesMeta != nil {
		ro.Close()
		t.Fatalf("v3 read-only load: ver=%d snap=%+v err=%v", ro.version, snap3, err)
	}
	ro.Close()

	// 2. Write open migrates schema 3 -> 4 cleanly.
	db, err := Open(path, true)
	if err != nil {
		t.Fatalf("write open v3->v4: %v", err)
	}
	defer db.Close()
	if db.version != 4 {
		t.Fatalf("version = %d, want 4", db.version)
	}

	// 3. Incremental dirty upserts across two flushes + IP-only device (MAC == "").
	start := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Nanosecond)
	m := Summary{Interface: "eth0", Start: start}
	if err = db.Start(&m); err != nil {
		t.Fatal(err)
	}

	dev1 := analysis.Device{
		MAC:           "02:aa:bb:cc:dd:01",
		IP:            "10.0.0.44",
		IPs:           []string{"10.0.0.44"},
		Hostname:      "galaxy-a54",
		VendorClass:   "android-dhcp-14",
		OSFamily:      "Android 14",
		BaseFamily:    "Android",
		Class:         "phone",
		Confidence:    40,
		RandomizedMAC: true,
		MinTTL:        64,
		MaxTTL:        64,
		FirstSeen:     start,
		LastSeen:      start.Add(time.Second),
		Bytes:         320,
		Packets:       1,
		Evidence:      []string{"DHCP"},
	}
	m.End = start.Add(5 * time.Second)
	if err = db.Save(m, analysis.Batch{
		Devices:     []analysis.Device{dev1},
		DevicesMeta: &analysis.FingerprintMeta{Partial: false, Skipped: 0, IPOnly: false},
	}); err != nil {
		t.Fatalf("flush 1: %v", err)
	}

	// Second flush updates dev1 in-place and adds a router + an IP-only device.
	dev1.IPs = []string{"10.0.0.44", "fe80::44"}
	dev1.Confidence = 85
	dev1.Client = "Chrome"
	dev1.JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	dev1.JA3 = "3bfdb2fe0123456789abcdef01234567"
	dev1.Evidence = []string{"DHCP", "stack", "JA4"}
	dev1.LastSeen = start.Add(10 * time.Second)
	dev1.Bytes = 4096
	dev1.Packets = 12

	router := analysis.Device{
		MAC:       "00:11:22:33:44:01",
		IP:        "10.0.0.1",
		IPs:       []string{"10.0.0.1"},
		IsRouter:  true,
		Conflict:  true,
		FirstSeen: start,
		LastSeen:  start.Add(8 * time.Second),
		Bytes:     65536,
		Packets:   50,
		Evidence:  []string{"ARP/IP only"},
	}
	ipOnly := analysis.Device{
		IP:        "10.0.0.99",
		IPs:       []string{"10.0.0.99"},
		FirstSeen: start,
		LastSeen:  start.Add(6 * time.Second),
		Bytes:     512,
		Packets:   2,
	}

	m.Status = "complete"
	m.End = start.Add(15 * time.Second)
	if err = db.Save(m, analysis.Batch{
		Devices:     []analysis.Device{dev1, router, ipOnly},
		DevicesMeta: &analysis.FingerprintMeta{Partial: true, Skipped: 3, IPOnly: false},
	}); err != nil {
		t.Fatalf("flush 2: %v", err)
	}

	// 4. Load restores all fields and ordering (LastSeen DESC).
	loaded, err := db.Load(m.ID)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.DevicesMeta == nil || !loaded.DevicesMeta.Partial || loaded.DevicesMeta.Skipped != 3 || loaded.DevicesMeta.IPOnly {
		t.Fatalf("unexpected DevicesMeta: %+v", loaded.DevicesMeta)
	}
	if len(loaded.Devices) != 3 {
		t.Fatalf("got %d devices, want 3: %+v", len(loaded.Devices), loaded.Devices)
	}
	got1 := loaded.Devices[0]
	if got1.MAC != dev1.MAC || got1.OSFamily != "Android 14" || got1.Confidence != 85 ||
		got1.JA4 != dev1.JA4 || got1.JA3 != dev1.JA3 || got1.Client != "Chrome" ||
		!got1.RandomizedMAC || got1.IsRouter || !slices.Equal(got1.IPs, dev1.IPs) ||
		!slices.Equal(got1.Evidence, dev1.Evidence) || got1.Bytes != 4096 || got1.Packets != 12 {
		t.Fatalf("upserted dev1 mismatch: %+v", got1)
	}
	gotRouter := loaded.Devices[1]
	if !gotRouter.IsRouter || !gotRouter.Conflict {
		t.Fatalf("router flags lost: %+v", gotRouter)
	}
	gotIPOnly := loaded.Devices[2]
	if gotIPOnly.MAC != "" || gotIPOnly.IP != "10.0.0.99" {
		t.Fatalf("IP-only device mismatch: %+v", gotIPOnly)
	}

	// 5. Delete cascades to devices table.
	if err = db.Delete(m.ID); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	var count int
	if err = db.db.QueryRow("SELECT count(*) FROM devices WHERE session_id=?", m.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("devices did not cascade on Delete: count=%d err=%v", count, err)
	}
}

func TestKnownDeviceHintsByMAC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known.db")
	db, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Nanosecond)

	// Session 1: older valid hostname + OS family, plus an OS-only device.
	s1 := Summary{Interface: "eth0", Start: base}
	if err = db.Start(&s1); err != nil {
		t.Fatal(err)
	}
	s1.End = base.Add(time.Minute)
	s1.Status = "complete"
	if err = db.Save(s1, analysis.Batch{Devices: []analysis.Device{
		{MAC: "AA:BB:CC:DD:EE:01", IP: "10.0.0.10", Hostname: "old-laptop", OSFamily: "Linux", FirstSeen: base, LastSeen: base.Add(time.Second)},
		{MAC: "aa:bb:cc:dd:ee:02", IP: "10.0.0.11", Hostname: "pixel-8", OSFamily: "Android 14", FirstSeen: base, LastSeen: base.Add(time.Second)},
		{MAC: "aa:bb:cc:dd:ee:03", IP: "10.0.0.12", Hostname: "", OSFamily: "iOS / macOS", FirstSeen: base, LastSeen: base.Add(time.Second)},
		{MAC: "aa:bb:cc:dd:ee:04", IP: "10.0.0.13", Hostname: "*<00><00><00>", OSFamily: "Unknown", FirstSeen: base, LastSeen: base.Add(time.Second)},
	}}); err != nil {
		t.Fatal(err)
	}

	// Session 2: newer valid hostname for :01, and a bad NBSTAT echo for :02 that must NOT shadow "pixel-8".
	s2 := Summary{Interface: "eth0", Start: base.Add(10 * time.Minute)}
	if err = db.Start(&s2); err != nil {
		t.Fatal(err)
	}
	s2.End = base.Add(11 * time.Minute)
	s2.Status = "complete"
	if err = db.Save(s2, analysis.Batch{Devices: []analysis.Device{
		{MAC: "aa:bb:cc:dd:ee:01", IP: "10.0.0.20", Hostname: "new-laptop", OSFamily: "Windows 11", FirstSeen: s2.Start, LastSeen: s2.End},
		{MAC: "aa:bb:cc:dd:ee:02", IP: "10.0.0.21", Hostname: "*<00><00><00><00>", FirstSeen: s2.Start, LastSeen: s2.End},
	}}); err != nil {
		t.Fatal(err)
	}

	got, err := db.KnownDeviceHintsByMAC()
	if err != nil {
		t.Fatalf("KnownDeviceHintsByMAC: %v", err)
	}
	if got["aa:bb:cc:dd:ee:01"] != (DeviceHint{Hostname: "new-laptop", OSFamily: "Windows 11"}) {
		t.Errorf("01 = %+v, want new-laptop / Windows 11", got["aa:bb:cc:dd:ee:01"])
	}
	if got["aa:bb:cc:dd:ee:02"] != (DeviceHint{Hostname: "pixel-8", OSFamily: "Android 14"}) {
		t.Errorf("02 = %+v, want pixel-8 / Android 14 (invalid NBSTAT must not shadow)", got["aa:bb:cc:dd:ee:02"])
	}
	if got["aa:bb:cc:dd:ee:03"] != (DeviceHint{Hostname: "", OSFamily: "iOS / macOS"}) {
		t.Errorf("03 = %+v, want OS-only hint iOS / macOS", got["aa:bb:cc:dd:ee:03"])
	}
	if _, ok := got["aa:bb:cc:dd:ee:04"]; ok {
		t.Errorf("04 unexpectedly present: %+v", got["aa:bb:cc:dd:ee:04"])
	}
}
