package analysis

import (
	"gonetwatch/internal/models"
	"testing"
	"time"
)

func TestHistoryDirectionGapsAndWrap(t *testing.T) {
	s := NewTrafficStats()
	defer s.Close()
	s.SetLocalIPs([]string{"local", "otherLocal"})
	start := s.GetStartTime()
	send := func(i int, src, dst string, n int) {
		s.ProcessPacket(models.PacketData{Timestamp: start.Add(time.Duration(i) * rateInterval), SrcIP: src, DstIP: dst, Length: n})
	}
	send(0, "local", "peer", 100)
	send(2, "peer", "local", 200)
	send(2, "peer", "other", 400)
	send(3, "local", "otherLocal", 800)
	m := s.metricsAt(start.Add(time.Second))
	if m.DownloadBps != 1600 || m.UploadBps != 800 || m.GlobalBps != 12000 || len(m.History) != 4 || m.History[1] != (Sample{}) {
		t.Fatalf("direction or idle interval: %+v", m)
	}
	send(HistorySize+1, "peer", "local", 10)
	send(0, "peer", "local", 300)
	newer := s.metricsAt(start.Add(time.Duration(HistorySize+2) * rateInterval))
	if len(newer.History) != HistorySize || newer.History[HistorySize-1].Download != 320 || m.History[0].Upload != 3200 {
		t.Fatal("wrap or late data corrupted the history snapshot")
	}
}

func TestAdaptivePacketRate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DoSThreshold = 5
	ad := NewAnomalyDetector(cfg)
	send := func(sec, n int) {
		for range n {
			ad.ProcessPacket(models.PacketData{SrcIP: "test", Timestamp: time.Unix(int64(sec), 0)})
		}
	}
	for i := range 30 {
		send(i, 10)
	}
	send(30, 12)
	if got := ad.GetAllAlerts(); len(got) != 1 {
		t.Fatalf("initial episode should be deduplicated: %v", got)
	}
	send(31, 30)
	send(32, 40)
	if got := ad.GetAllAlerts(); len(got) != 2 || got[1].Timestamp.Unix() != 31 {
		t.Fatalf("adaptive spike: %v", got)
	}
	send(40, 6)
	if len(ad.GetAllAlerts()) != 3 {
		t.Fatal("idle gap did not restart learning")
	}
}
