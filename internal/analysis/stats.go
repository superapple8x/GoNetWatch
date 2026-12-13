package analysis

import (
	"gonetwatch/internal/models"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// IPStat holds stats for a single IP.
type IPStat struct {
	IP    string
	Bytes int
}

// ProtocolStat holds stats for a single protocol.
type ProtocolStat struct {
	Protocol string
	Count    int64
}

// PortStat holds stats for a single port.
type PortStat struct {
	Port  int
	Bytes int
}

// DomainEntry represents a captured domain name with metadata.
type DomainEntry struct {
	Hostname  string
	Timestamp time.Time
	Source    string // "SNI", "DNS", or "HTTP"
}

// TrafficStats tracks network statistics.
type TrafficStats struct {
	recorder          *intervalBuffer
	HistoryIncomplete atomic.Bool
	mu                sync.Mutex // Protects basic stats
	totalBytes        int64
	totalPackets      int64
	startTime         time.Time
	windows           [5]rateWindow // four completed quarters plus the open quarter
	history           [HistorySize + 1]historyBucket
	localIPs          map[string]bool
	parseErrors       atomic.Uint64
	analysisDrops     atomic.Uint64
	workerDone        chan struct{}
	ipBytes           map[string]int
	protocolCounts    map[string]int64
	portBytes         map[int]int

	// Target liveness: last time each IP sourced traffic.
	// Guarded by mu. Used for passive offline detection. Deliberately
	// source-only; see ProcessPacket.
	lastSeen map[string]time.Time

	// Phase 5: Deep Inspection (Async Pipeline)
	analysisChan    chan models.PacketData
	domainMu        sync.Mutex // Protects domain logging
	domainLog       []DomainEntry
	maxDomainLog    int
	allDomains      map[string]DomainEntry // Full history for session report
	anomalyDetector *AnomalyDetector
}

// TrafficMetrics holds calculated rates for a time window.
type TrafficMetrics struct {
	DownloadBps, UploadBps float64
	History                []Sample
	GlobalBps              float64
	GlobalPps              float64
	IPBps                  map[string]float64 // Total BPS (Rx+Tx) per IP
	DurationSec            float64
}

// NewTrafficStats creates a new TrafficStats instance.
func NewTrafficStats() *TrafficStats {
	return NewWithConfig(DefaultConfig())
}

func NewWithConfig(cfg Config) *TrafficStats {
	now := time.Now()
	s := &TrafficStats{
		startTime:       now,
		ipBytes:         make(map[string]int),
		protocolCounts:  make(map[string]int64),
		portBytes:       make(map[int]int),
		lastSeen:        make(map[string]time.Time),
		workerDone:      make(chan struct{}),
		analysisChan:    make(chan models.PacketData, 2048), // Buffer for analysis
		domainLog:       make([]DomainEntry, 0),
		maxDomainLog:    50, // Keep last 50 domain entries for UI
		allDomains:      make(map[string]DomainEntry),
		anomalyDetector: NewAnomalyDetector(cfg),
	}

	// Start background analysis worker
	go s.analysisWorker()

	return s
}

// ProcessPacket updates stats with a new packet.
// This is the "Fast Path" - keep it lightweight!
func (s *TrafficStats) ProcessPacket(pkt models.PacketData) {
	s.mu.Lock()

	now := time.Now()
	s.totalBytes += int64(pkt.Length)
	s.totalPackets++
	if pkt.Timestamp.IsZero() {
		pkt.Timestamp = now
	}
	s.recordRate(pkt)
	if s.recorder != nil {
		s.recordInterval(pkt)
	}

	// Update target-liveness tracking.
	// Sourced traffic ONLY (SrcIP). Traffic merely addressed TO an IP
	// (DstIP) must not count: with MITM active the poisoned gateway keeps
	// delivering downlink/retransmit packets for a dead target to us, and
	// "who-has-X?" ARP requests arrive as DstIP==X. Counting those would
	// keep a disconnected target looking alive forever (and reset the
	// supervisor's consecutive-failure counter via intermittent trickle).
	if pkt.SrcIP != "" && (len(s.lastSeen) < maxKeys || !s.lastSeen[pkt.SrcIP].IsZero()) {
		s.lastSeen[pkt.SrcIP] = now
	}

	// Update Top Talkers (Source IP)
	if pkt.SrcIP != "" && (len(s.ipBytes) < maxKeys || s.ipBytes[pkt.SrcIP] != 0) {
		s.ipBytes[pkt.SrcIP] += pkt.Length
	}

	// Update Protocol Distribution
	// Use a default if protocol is empty (though tshark usually provides it)
	proto := pkt.Protocol
	if proto == "" {
		proto = "Unknown"
	}
	s.protocolCounts[proto]++

	// Update Port Stats
	if pkt.SrcPort > 0 {
		s.portBytes[pkt.SrcPort] += pkt.Length
	}
	if pkt.DstPort > 0 {
		s.portBytes[pkt.DstPort] += pkt.Length
	}
	s.mu.Unlock()

	// Send to analysis worker (Non-blocking drop if full)
	select {
	case s.analysisChan <- pkt:
	default:
		s.analysisDrops.Add(1)
		s.recordLoss(false)
	}
}

// Close drains accepted analysis work. Call once after the producer stops.
func (s *TrafficStats) Close() {
	close(s.analysisChan)
	<-s.workerDone
}

func (s *TrafficStats) RecordParseError() { s.parseErrors.Add(1); s.recordLoss(true) }

func (s *TrafficStats) LossCounts() (parseErrors, analysisDrops uint64) {
	return s.parseErrors.Load(), s.analysisDrops.Load()
}

// analysisWorker processes packets for Deep Inspection and Anomaly Detection.
func (s *TrafficStats) analysisWorker() {
	defer close(s.workerDone)
	for pkt := range s.analysisChan {
		// 1. Domain Logging
		if pkt.Hostname != "" {
			s.domainMu.Lock()
			// Determine source type based on which field was populated
			source := "HTTP"
			if pkt.DstPort == 443 || pkt.DstPort == 853 {
				source = "SNI" // HTTPS or DNS over TLS
			} else if pkt.DstPort == 53 || pkt.Protocol == "UDP" {
				source = "DNS" // DNS query
			}

			entry := DomainEntry{
				Hostname:  pkt.Hostname,
				Timestamp: pkt.Timestamp,
				Source:    source,
			}
			s.domainLog = append(s.domainLog, entry)

			// Keep circular buffer (last N entries) for UI
			if len(s.domainLog) > s.maxDomainLog {
				s.domainLog = s.domainLog[len(s.domainLog)-s.maxDomainLog:]
			}

			// Keep first observations within the live report budget.
			if _, exists := s.allDomains[pkt.Hostname]; !exists && len(s.allDomains) < maxKeys {
				s.allDomains[pkt.Hostname] = entry
			}
			s.domainMu.Unlock()
		}

		// 2. Anomaly Detection
		// AnomalyDetector has its own internal locking, so this is safe.
		s.anomalyDetector.ProcessPacket(pkt)
	}
}

const rateInterval = 250 * time.Millisecond

type rateWindow struct {
	index          int64
	bytes, packets int64
	ipBytes        map[string]int64
}

// Caller holds mu. A late frame can fill a recent bucket but never evict a newer one.
func (s *TrafficStats) recordRate(pkt models.PacketData) {
	elapsed := pkt.Timestamp.Sub(s.startTime)
	if elapsed < 0 {
		return
	}
	index := int64(elapsed / rateInterval)
	s.recordHistory(index, pkt)
	w := &s.windows[index%int64(len(s.windows))]
	if w.index > index {
		return
	}
	if w.index != index || w.ipBytes == nil {
		*w = rateWindow{index: index, ipBytes: make(map[string]int64)}
	}
	w.bytes += int64(pkt.Length)
	w.packets++
	if pkt.SrcIP != "" && (len(w.ipBytes) < maxKeys || w.ipBytes[pkt.SrcIP] != 0) {
		w.ipBytes[pkt.SrcIP] += int64(pkt.Length)
	}
	if pkt.DstIP != "" && pkt.DstIP != pkt.SrcIP && (len(w.ipBytes) < maxKeys || w.ipBytes[pkt.DstIP] != 0) {
		w.ipBytes[pkt.DstIP] += int64(pkt.Length)
	}
}

// GetMetrics snapshots the last second of complete capture-time buckets.
// Reads never reset counters, and idle intervals contribute zero.
func (s *TrafficStats) GetMetrics() TrafficMetrics {
	return s.metricsAt(time.Now())
}

func (s *TrafficStats) metricsAt(now time.Time) TrafficMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()

	end := int64(now.Sub(s.startTime) / rateInterval)
	metrics := TrafficMetrics{IPBps: make(map[string]float64)}
	if end <= 0 {
		return metrics
	}
	count := min(end, int64(len(s.windows)-1))
	duration := (time.Duration(count) * rateInterval).Seconds()
	metrics.DurationSec = duration
	metrics.History = s.historyAt(end)
	for _, sample := range metrics.History[len(metrics.History)-int(count):] {
		metrics.DownloadBps += sample.Download / float64(count)
		metrics.UploadBps += sample.Upload / float64(count)
	}
	for _, w := range s.windows {
		if w.index < end-count || w.index >= end {
			continue
		}
		metrics.GlobalBps += float64(w.bytes) * 8 / duration
		metrics.GlobalPps += float64(w.packets) / duration
		for ip, bytes := range w.ipBytes {
			metrics.IPBps[ip] += float64(bytes) * 8 / duration
		}
	}

	// Prune liveness entries unseen for over an hour so the map stays
	// bounded by the active address space. (Only affects ~idle-since-start
	// reporting for hosts quiet longer than the cutoff.)
	for ip, t := range s.lastSeen {
		if now.Sub(t) > time.Hour {
			delete(s.lastSeen, ip)
		}
	}

	return metrics
}

// GetRates (Deprecated) returns global rates. kept for backward compatibility if needed,
// but GetMetrics is preferred.
func (s *TrafficStats) GetRates() (float64, float64) {
	m := s.GetMetrics()
	return m.GlobalBps, m.GlobalPps
}

// GetBandwidth returns the current bandwidth in bits per second.
// Deprecated: Use GetMetrics instead.
func (s *TrafficStats) GetBandwidth() float64 {
	m := s.GetMetrics()
	return m.GlobalBps
}

// GetTopTalkers returns the top N IPs by volume.
func (s *TrafficStats) GetTopTalkers(limit int) []IPStat {
	s.mu.Lock()

	// Convert map to slice
	stats := make([]IPStat, 0, len(s.ipBytes))
	for ip, bytes := range s.ipBytes {
		stats = append(stats, IPStat{IP: ip, Bytes: bytes})
	}
	s.mu.Unlock()

	// Sort descending by bytes
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Bytes == stats[j].Bytes {
			return stats[i].IP < stats[j].IP
		}
		return stats[i].Bytes > stats[j].Bytes
	})

	// Limit results
	if len(stats) > limit {
		return stats[:limit]
	}
	return stats
}

// GetProtocolStats returns the protocol distribution.
func (s *TrafficStats) GetProtocolStats() []ProtocolStat {
	s.mu.Lock()
	defer s.mu.Unlock()

	stats := make([]ProtocolStat, 0, len(s.protocolCounts))
	for proto, count := range s.protocolCounts {
		stats = append(stats, ProtocolStat{Protocol: proto, Count: count})
	}

	// Sort descending by count
	sort.Slice(stats, func(i, j int) bool {
		return stats[i].Count > stats[j].Count
	})

	return stats
}

// GetTopPorts returns the top N ports by volume.
func (s *TrafficStats) GetTopPorts(limit int) []PortStat {
	s.mu.Lock()

	stats := make([]PortStat, 0, len(s.portBytes))
	for port, bytes := range s.portBytes {
		stats = append(stats, PortStat{Port: port, Bytes: bytes})
	}
	s.mu.Unlock()

	// Sort descending by bytes
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Bytes == stats[j].Bytes {
			return stats[i].Port < stats[j].Port
		}
		return stats[i].Bytes > stats[j].Bytes
	})

	// Limit results
	if len(stats) > limit {
		return stats[:limit]
	}
	return stats
}

// GetDomainLog returns the recent domain log entries (Phase 5).
func (s *TrafficStats) GetDomainLog() []DomainEntry {
	s.domainMu.Lock()
	defer s.domainMu.Unlock()

	// Return a copy to avoid race conditions
	result := make([]DomainEntry, len(s.domainLog))
	copy(result, s.domainLog)
	return result
}

// GetAlerts returns recent security alerts (Phase 5).
// Target-liveness episodes are excluded; they have dedicated UI. Use
// GetAllAlerts for the full history including liveness.
func (s *TrafficStats) GetAlerts() []Alert {
	// Anomaly detector has its own mutex, no need to lock here
	return s.anomalyDetector.GetRecentSecurityAlerts(20)
}

// ReportTargetOffline records a target-offline alert (deduped per episode).
func (s *TrafficStats) ReportTargetOffline(ip string, idle time.Duration) {
	s.anomalyDetector.ReportTargetOffline(ip, idle)
}

// ReportTargetBack records a target-reconnected alert.
func (s *TrafficStats) ReportTargetBack(ip string) {
	s.anomalyDetector.ReportTargetBack(ip)
}

// GetAllDomains returns all unique domains visited during the session.
func (s *TrafficStats) GetAllDomains() []DomainEntry {
	s.domainMu.Lock()
	defer s.domainMu.Unlock()

	domains := make([]DomainEntry, 0, len(s.allDomains))
	for _, entry := range s.allDomains {
		domains = append(domains, entry)
	}
	// Sort by timestamp
	sort.Slice(domains, func(i, j int) bool {
		return domains[i].Timestamp.Before(domains[j].Timestamp)
	})
	return domains
}

// GetTotalDataTransferred returns the total bytes processed.
func (s *TrafficStats) GetTotalDataTransferred() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalBytes
}

// GetTotalPackets returns the total packets processed.
func (s *TrafficStats) GetTotalPackets() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalPackets
}

// GetStartTime returns when the stats engine was created.
func (s *TrafficStats) GetStartTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startTime
}

// GetLastSeen returns the last time the given IP sourced a packet.
// The second return value is false when the IP has never sourced traffic.
func (s *TrafficStats) GetLastSeen(ip string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.lastSeen[ip]
	return t, ok
}

// GetIdleDuration returns how long ago the given IP last sourced traffic.
// An IP that never sourced traffic is treated as idle since engine start,
// so callers get a growing duration instead of zero.
func (s *TrafficStats) GetIdleDuration(ip string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.lastSeen[ip]; ok {
		return time.Since(t)
	}
	return time.Since(s.startTime)
}

// GetAllAlerts returns all alerts generated during the session.
func (s *TrafficStats) GetAllAlerts() []Alert {
	return s.anomalyDetector.GetAllAlerts()
}
