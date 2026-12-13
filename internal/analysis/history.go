package analysis

import (
	"gonetwatch/internal/models"
	"time"
)

const SamplesPerSecond = int(time.Second / rateInterval)
const HistorySize = 300 * SamplesPerSecond

// Sample holds rates for one completed capture interval, not a UI refresh.
type Sample struct {
	Total, Download, Upload, PPS float64
}

type historyBucket struct {
	index int64
	Sample
}

// SetLocalIPs defines the host boundary before processing the first frame.
func (s *TrafficStats) SetLocalIPs(ips []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localIPs = make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip != "" {
			s.localIPs[ip] = true
		}
	}
}

func (s *TrafficStats) recordHistory(index int64, pkt models.PacketData) {
	b := &s.history[index%int64(len(s.history))]
	if b.index > index {
		return
	}
	if b.index != index {
		*b = historyBucket{index: index}
	}
	rate := float64(pkt.Length) * 8 * float64(SamplesPerSecond)
	b.Total += rate
	b.PPS += float64(SamplesPerSecond)
	// Loopback, transit and unattributed traffic count only in the total.
	src, dst := s.localIPs[pkt.SrcIP], s.localIPs[pkt.DstIP]
	if src && !dst {
		b.Upload += rate
	} else if dst && !src {
		b.Download += rate
	}
}

// Caller holds mu. Copy only scalar aggregates; no per-host history is retained.
func (s *TrafficStats) historyAt(end int64) []Sample {
	start := max(0, end-int64(HistorySize))
	out := make([]Sample, end-start)
	for i := range out {
		index := start + int64(i)
		b := &s.history[index%int64(len(s.history))]
		if b.index == index {
			out[i] = b.Sample
		}
	}
	return out
}
