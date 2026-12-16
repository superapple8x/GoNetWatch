package session

import (
	"bytes"
	"os"
	"testing"
	"time"

	"gonetwatch/internal/models"
	"gonetwatch/internal/storage"
)

func TestDNSHistoryReopen(t *testing.T) {
	r, path := startTest(t)
	s := r.stats
	s.EnableDNS()
	s.EnableDNSHistory()
	start := s.GetStartTime()
	const name = "must-stay-private.example"
	q := models.PacketData{Timestamp: start.Add(990 * time.Millisecond), Protocol: "UDP", SrcPort: 40000, DstPort: 53, SrcIP: "local", DstIP: "remote", Length: 80, DNS: &models.DNSMessage{Name: name, Type: 1, Class: 1}}
	s.ProcessPacket(q)
	reply := q
	reply.Timestamp = start.Add(1010 * time.Millisecond)
	reply.SrcIP, reply.DstIP = reply.DstIP, reply.SrcIP
	reply.SrcPort, reply.DstPort = reply.DstPort, reply.SrcPort
	reply.DNS = &models.DNSMessage{Name: name, Type: 1, Class: 1, Response: true, Code: 3}
	s.ProcessPacket(reply)
	q.Timestamp = start.Add(2100 * time.Millisecond)
	s.ProcessPacket(q)
	s.ProcessPacket(models.PacketData{Timestamp: start.Add(3200 * time.Millisecond), DNSInvalid: true})
	s.Close()
	r.flush(start.Add(4*time.Second), false)
	r.flush(start.Add(7500*time.Millisecond), true)
	if r.failure != nil {
		t.Fatal(r.failure)
	}
	if err := r.store.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(name)) {
		t.Fatal("expected aggregate-only database", err)
	}
	db, err := storage.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	snap, err := db.Load(r.meta.ID)
	if err != nil || len(snap.Intervals) != 8 {
		t.Fatal(err, len(snap.Intervals))
	}
	rows := snap.Intervals
	for _, v := range rows {
		if v.DNS == nil {
			t.Fatal("missing passive sample")
		}
	}
	if q, r := rows[0].DNS.Distribution, rows[1].DNS.Distribution; q == nil || r == nil || q.Types[1] != 1 || r.Codes[3] != 1 || r.Latency[1] != 1 {
		t.Fatal("missing DNS distribution after database reopen", q, r)
	}
	if rows[0].DNS.Queries != 1 || rows[0].DNS.Responses != 0 || rows[1].DNS.Responses != 1 || rows[1].DNS.Errors != 1 || rows[1].DNS.Samples != 1 || rows[1].DNS.RTT != 20*time.Millisecond || rows[2].DNS.Queries != 1 || rows[3].DNS.Skipped != 1 || !rows[3].DNS.Partial || rows[4].DNS.Queries != 0 || rows[7].DNS.Unanswered != 1 || rows[7].DurationNS != 500000000 {
		t.Fatal("wrong history measurements", rows)
	}
}

func TestDNSIncidentRecoverySurvivesReopen(t *testing.T) {
	r, path := startTest(t)
	s := r.stats
	s.EnableDNS()
	s.EnableDNSHistory()
	start := s.GetStartTime()
	for i := range 3 {
		s.ProcessPacket(models.PacketData{Timestamp: start, Protocol: "UDP", SrcPort: 53, DstPort: 40000, DNS: &models.DNSMessage{Name: "private.example", Response: true, Code: 2, ID: uint16(i)}})
	}
	s.ProcessPacket(models.PacketData{Timestamp: start.Add(11 * time.Second), Protocol: "UDP", SrcPort: 53, DstPort: 40000, DNS: &models.DNSMessage{Name: "private.example", Response: true}})
	s.CloseAt(start.Add(13 * time.Second))
	r.flush(start.Add(13*time.Second), true)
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
	snap, err := db.Load(r.meta.ID)
	if err != nil || len(snap.Alerts) != 1 {
		t.Fatal(err, snap.Alerts)
	}
	a := snap.Alerts[0]
	if a.Type != "DNS_SERVFAIL_SPIKE" || a.Recovered == nil || !a.Recovered.After(a.Timestamp) || bytes.Contains([]byte(a.Message), []byte("private.example")) {
		t.Fatal(a)
	}
}
