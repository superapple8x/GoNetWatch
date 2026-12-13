package analysis

import (
	"strconv"
	"testing"
	"time"

	"gonetwatch/internal/models"
)

func TestBoundedHighCardinality(t *testing.T) {
	s := NewTrafficStats()
	s.EnableHistory()
	start := s.GetStartTime()
	for i := range maxKeys + 2000 {
		name := strconv.Itoa(i)
		s.ProcessPacket(models.PacketData{Timestamp: start, Length: 1, SrcIP: name, Hostname: name, DstPort: 80})
	}
	s.Close()
	b := s.Drain(start.Add(time.Minute), true)
	d := s.anomalyDetector
	if len(s.ipBytes) > maxKeys || len(s.lastSeen) > maxKeys || len(s.allDomains) > maxKeys || len(d.rates) > maxKeys || len(d.unsecureAlerts) > maxKeys || len(d.allAlerts) > 4096 || len(b.Changes) > maxKeys {
		t.Fatal("live state exceeded budget")
	}
	_, drops := s.LossCounts()
	var observed int64
	for _, row := range b.Rows {
		observed += row.AnalysisDrops
	}
	if b.Rows[0].Bytes != maxKeys+2000 || observed != int64(drops) || int64(len(b.Changes))+int64(drops) < maxKeys {
		t.Fatalf("lost aggregate counters: %+v, %d drops", b.Rows[0], drops)
	}
}
