package analysis

import (
	"time"

	"gonetwatch/internal/models"
)

const maxKeys = 16384
const bufferSeconds = 120

// Interval keeps integer counters so reports can aggregate without rounding rates.
type Interval struct {
	Start                            time.Time
	DurationNS                       int64
	Bytes, Download, Upload, Packets int64
	ParseErrors, AnalysisDrops       int64
}

type intervalBuffer struct {
	download, upload int64
	next             int64
	rows             map[int64]Interval
	unplaced         int64
}

// EnableHistory must run before capture starts.
func (s *TrafficStats) EnableHistory() {
	s.recorder = &intervalBuffer{rows: make(map[int64]Interval)}
	s.anomalyDetector.changes = make(map[int64]Alert)
}

func (s *TrafficStats) bucket(t time.Time) (int64, bool) {
	d := t.Sub(s.startTime)
	i := int64(d / time.Second)
	if d < 0 || i < s.recorder.next || i >= s.recorder.next+bufferSeconds {
		s.HistoryIncomplete.Store(true)
		return 0, false
	}
	return i, true
}

func (s *TrafficStats) recordInterval(p models.PacketData) {
	n := int64(p.Length)
	src, dst := s.localIPs[p.SrcIP], s.localIPs[p.DstIP]
	if src && !dst {
		s.recorder.upload += n
	}
	if dst && !src {
		s.recorder.download += n
	}
	i, ok := s.bucket(p.Timestamp)
	if !ok {
		s.recorder.unplaced++
		return
	}
	r := s.recorder.rows[i]
	r.Bytes += n
	r.Packets++
	if src && !dst {
		r.Upload += n
	}
	if dst && !src {
		r.Download += n
	}
	s.recorder.rows[i] = r
}

func (s *TrafficStats) DirectionTotals() (int64, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recorder == nil {
		return 0, 0
	}
	return s.recorder.download, s.recorder.upload
}

func (s *TrafficStats) recordLoss(parse bool) {
	if s.recorder == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.bucket(time.Now())
	if !ok {
		return
	}
	r := s.recorder.rows[i]
	if parse {
		r.ParseErrors++
	} else {
		r.AnalysisDrops++
	}
	s.recorder.rows[i] = r
}

type Batch struct {
	Rows     []Interval
	Changes  map[int64]Alert
	Unplaced int64
}

// Drain releases the capture lock before any I/O. Allow one second for late
// frames except at shutdown. Never synthesize idle rows across a writer stall.
func (s *TrafficStats) Drain(end time.Time, final bool) Batch {
	var b Batch
	s.mu.Lock()
	rec := s.recorder
	elapsed := end.Sub(s.startTime)
	limit := int64(elapsed/time.Second) - 1
	if final {
		limit = int64((elapsed + time.Second - 1) / time.Second)
	}
	for i := rec.next; i < limit && i < rec.next+bufferSeconds; i++ {
		r := rec.rows[i]
		r.Start = s.startTime.Add(time.Duration(i) * time.Second).UTC()
		r.DurationNS = int64(min(time.Second, end.Sub(r.Start)))
		b.Rows = append(b.Rows, r)
		delete(rec.rows, i)
	}
	if limit > rec.next+bufferSeconds {
		s.HistoryIncomplete.Store(true)
	}
	rec.next = max(rec.next, limit)
	if final {
		for _, r := range rec.rows {
			rec.unplaced += r.Packets
			s.HistoryIncomplete.Store(true)
		}
	}
	b.Unplaced = rec.unplaced
	s.mu.Unlock()

	ad := s.anomalyDetector
	ad.mu.Lock()
	if final {
		ad.expire(end)
	} else if len(s.analysisChan) == 0 {
		ad.expire(end.Add(-time.Second))
	}
	b.Changes = ad.changes
	ad.changes = make(map[int64]Alert)
	if ad.overflow {
		s.HistoryIncomplete.Store(true)
	}
	ad.mu.Unlock()
	return b
}
