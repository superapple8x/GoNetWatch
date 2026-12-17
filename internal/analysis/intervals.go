package analysis

import (
	"time"

	"gonetwatch/internal/models"
)

const maxKeys = 16384
const bufferSeconds = 120

// Interval keeps integer counters so reports can aggregate without rounding rates.
type Interval struct {
	DNS                              *DNSHistory `json:",omitempty"`
	Start                            time.Time
	DurationNS                       int64
	Bytes, Download, Upload, Packets int64
	ParseErrors, AnalysisDrops       int64
}

type intervalSlot struct {
	index int64
	row   Interval
}

type intervalBuffer struct {
	download, upload int64
	next             int64
	slots            [bufferSeconds]intervalSlot
	unplaced         int64
}

// EnableHistory must run before capture starts.
func (s *TrafficStats) EnableHistory() {
	rec := &intervalBuffer{}
	for k := range rec.slots {
		rec.slots[k].index = -1
	}
	s.recorder = rec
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

func (s *TrafficStats) recordInterval(p models.PacketData, dir trafficDir) {
	n := int64(p.Length)
	if dir == dirUpload {
		s.recorder.upload += n
	} else if dir == dirDownload {
		s.recorder.download += n
	}
	i, ok := s.bucket(p.Timestamp)
	if !ok {
		s.recorder.unplaced++
		return
	}
	slot := &s.recorder.slots[i%bufferSeconds]
	if slot.index != i {
		slot.index = i
		slot.row = Interval{}
	}
	slot.row.Bytes += n
	slot.row.Packets++
	if dir == dirUpload {
		slot.row.Upload += n
	} else if dir == dirDownload {
		slot.row.Download += n
	}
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
	slot := &s.recorder.slots[i%bufferSeconds]
	if slot.index != i {
		slot.index = i
		slot.row = Interval{}
	}
	if parse {
		slot.row.ParseErrors++
	} else {
		slot.row.AnalysisDrops++
	}
}

type Batch struct {
	Rows        []Interval
	Changes     map[int64]Alert
	Devices     []Device
	DevicesMeta *FingerprintMeta
	Unplaced    int64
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
	drainEnd := min(limit, rec.next+bufferSeconds)
	if count := drainEnd - rec.next; count > 0 {
		b.Rows = make([]Interval, 0, count)
	}
	for i := rec.next; i < drainEnd; i++ {
		slot := &rec.slots[i%bufferSeconds]
		var r Interval
		if slot.index == i {
			r = slot.row
			slot.index = -1
		}
		r.Start = s.startTime.Add(time.Duration(i) * time.Second).UTC()
		r.DurationNS = int64(min(time.Second, end.Sub(r.Start)))
		b.Rows = append(b.Rows, r)
	}
	if limit > rec.next+bufferSeconds {
		s.HistoryIncomplete.Store(true)
	}
	rec.next = max(rec.next, limit)
	if final {
		for k := range rec.slots {
			if rec.slots[k].index >= 0 {
				rec.unplaced += rec.slots[k].row.Packets
				rec.slots[k].index = -1
				s.HistoryIncomplete.Store(true)
			}
		}
	}
	b.Unplaced = rec.unplaced
	next := rec.next
	s.mu.Unlock()
	if s.dns != nil && s.dns.history != nil && s.dns.drainHistory(b.Rows, next, end, final) {
		s.HistoryIncomplete.Store(true)
	}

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
	if s.fp != nil {
		devs, meta := s.drainDirtyDevices(end, final)
		b.Devices = devs
		b.DevicesMeta = &meta
	}
	return b
}
