package analysis

import (
	"gonetwatch/internal/models"
	"sort"
	"strings"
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

type analysisItem struct {
	pkt      models.PacketData
	srcLocal bool
}

// TrafficStats tracks network statistics.
type TrafficStats struct {
	recorder          *intervalBuffer
	HistoryIncomplete atomic.Bool
	mu                sync.Mutex // Protects basic stats
	totalBytes        atomic.Int64
	totalPackets      atomic.Int64
	startTime         time.Time
	lastPrune         time.Time
	windows           [5]rateWindow // four completed quarters plus the open quarter
	history           [HistorySize + 1]historyBucket
	localIPs          map[string]bool
	localIPOrder      []string // insertion order for bounded eviction
	localTarget       string   // canonical liveness IP when localIPs describes one host
	trafficTargetOnly bool     // restrict all traffic stats/alerts to MITM target
	targetMAC         string   // lowercase target MAC for L2/non-IP target frames
	dnsTargetOnly     bool     // restrict DNS/domain analytics to localIPs (MITM target)
	parseErrors       atomic.Uint64
	analysisDrops     atomic.Uint64
	workerDone        chan struct{}
	ipBytes           map[string]int
	dstBytes          map[string]int // per-IP destination bytes; download direction for the MITM target
	tcpCount          int64
	udpCount          int64
	otherCount        int64
	unknownCount      int64
	extraProtocols    map[string]int64
	portBytes         [65536]int

	// Target liveness: last time each IP sourced traffic.
	// Guarded by mu. Used for passive offline detection. Deliberately
	// source-only; see ProcessPacket.
	lastSeen map[string]time.Time

	// Phase 5: Deep Inspection (Async Pipeline)
	analysisChan    chan analysisItem
	dns             *dnsAnalyzer
	fp              *fingerprintAnalyzer
	domainMu        sync.Mutex // Protects domain logging
	domainLog       []DomainEntry
	domainHead      int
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
	const maxDomains = 50
	s := &TrafficStats{
		startTime:       now,
		ipBytes:         make(map[string]int, 128),
		dstBytes:        make(map[string]int, 128),
		lastSeen:        make(map[string]time.Time, 128),
		workerDone:      make(chan struct{}),
		analysisChan:    make(chan analysisItem, 2048), // Buffer for analysis
		domainLog:       make([]DomainEntry, 0, maxDomains),
		maxDomainLog:    maxDomains, // Keep last 50 domain entries for UI
		allDomains:      make(map[string]DomainEntry),
		anomalyDetector: NewAnomalyDetector(cfg),
	}

	// Start background analysis worker
	go s.analysisWorker()

	return s
}

// ScopeTrafficToTarget restricts all traffic counters, talkers, ports,
// protocols, intervals, and alerts to packets involving the MITM target
// (matching localIPs or targetMAC). Call before capture starts.
func (s *TrafficStats) ScopeTrafficToTarget(targetMAC string) {
	s.mu.Lock()
	s.trafficTargetOnly = true
	s.targetMAC = strings.ToLower(strings.TrimSpace(targetMAC))
	s.mu.Unlock()
}

func (s *TrafficStats) isTargetPacketLocked(pkt models.PacketData, dir trafficDir, srcLocal bool) bool {
	if dir != dirNone || srcLocal {
		return true
	}
	if s.targetMAC != "" && pkt.SrcMAC == s.targetMAC {
		return true
	}
	return false
}

// ProcessPacket updates stats with a new packet.
// This is the "Fast Path" - keep it lightweight!
func (s *TrafficStats) ProcessPacket(pkt models.PacketData) {
	s.mu.Lock()

	dir, srcLocal := s.directionLocked(pkt.SrcIP, pkt.DstIP)
	if s.trafficTargetOnly && !s.isTargetPacketLocked(pkt, dir, srcLocal) {
		s.mu.Unlock()
		return
	}

	now := time.Now()
	s.totalBytes.Add(int64(pkt.Length))
	s.totalPackets.Add(1)
	if pkt.Timestamp.IsZero() {
		pkt.Timestamp = now
	}
	s.recordRate(pkt, dir)
	if s.recorder != nil {
		s.recordInterval(pkt, dir)
	}
	if s.dnsTargetOnly && dir == dirNone && !srcLocal {
		pkt.DNS = nil
		pkt.DNSInvalid = false
		pkt.SNI = ""
		pkt.HTTPHost = ""
		pkt.Hostname = ""
	}

	// Update target-liveness tracking.
	// Sourced traffic ONLY (SrcIP). Traffic merely addressed TO an IP
	// (DstIP) must not count: with MITM active the poisoned gateway keeps
	// delivering downlink/retransmit packets for a dead target to us, and
	// "who-has-X?" ARP requests arrive as DstIP==X. Counting those would
	// keep a disconnected target looking alive forever (and reset the
	// supervisor's consecutive-failure counter via intermittent trickle).
	if pkt.SrcIP != "" {
		if len(s.lastSeen) < maxKeys || !s.lastSeen[pkt.SrcIP].IsZero() {
			s.lastSeen[pkt.SrcIP] = now
		}
		// In MITM mode localIPs starts as the target's IPv4 address and grows
		// with its rotating IPv6 addresses. Any of them sourcing traffic proves
		// the same host is alive, so refresh the canonical target timestamp the
		// supervisor polls (otherwise an IPv6-only stream looks idle).
		if s.localTarget != "" && pkt.SrcIP != s.localTarget && srcLocal {
			s.lastSeen[s.localTarget] = now
		}
	}

	// Update Top Talkers (Source IP)
	if pkt.SrcIP != "" && (len(s.ipBytes) < maxKeys || s.ipBytes[pkt.SrcIP] != 0) {
		s.ipBytes[pkt.SrcIP] += pkt.Length
	}

	// Per-IP destination bytes: the download direction for the MITM target.
	// Same bound as ipBytes; DstIP==SrcIP is skipped so a packet never
	// counts toward both directions of the same IP.
	if pkt.DstIP != "" && pkt.DstIP != pkt.SrcIP && (len(s.dstBytes) < maxKeys || s.dstBytes[pkt.DstIP] != 0) {
		s.dstBytes[pkt.DstIP] += pkt.Length
	}

	// Update Protocol Distribution without map hashing on standard protocols.
	switch pkt.Protocol {
	case "TCP":
		s.tcpCount++
	case "UDP":
		s.udpCount++
	case "OTHER":
		s.otherCount++
	case "":
		s.unknownCount++
	default:
		if s.extraProtocols == nil {
			s.extraProtocols = make(map[string]int64, 4)
		}
		s.extraProtocols[pkt.Protocol]++
	}

	// Update Port Stats (direct array index, zero hashing).
	if pkt.SrcPort > 0 && pkt.SrcPort < len(s.portBytes) {
		s.portBytes[pkt.SrcPort] += pkt.Length
	}
	if pkt.DstPort > 0 && pkt.DstPort < len(s.portBytes) {
		s.portBytes[pkt.DstPort] += pkt.Length
	}
	s.mu.Unlock()

	// Send to analysis worker (Non-blocking drop if full)
	select {
	case s.analysisChan <- analysisItem{pkt: pkt, srcLocal: srcLocal}:
	default:
		s.analysisDrops.Add(1)
		if s.dns != nil {
			s.dns.recordLoss(pkt.Timestamp.Unix())
		}
		if s.fp != nil {
			s.fp.recordLoss()
		}
		s.recordLoss(false)
	}
}

// Close drains accepted analysis work. Call once after the producer stops.
func (s *TrafficStats) Close() { s.CloseAt(time.Now()) }

// CloseAt checks the last completed DNS second after draining accepted work.
func (s *TrafficStats) CloseAt(end time.Time) {
	close(s.analysisChan)
	<-s.workerDone
	if s.dns != nil {
		s.checkDNSUntil(end.Truncate(time.Second))
		s.dns.finish()
	}
}

func (s *TrafficStats) RecordParseError() {
	s.parseErrors.Add(1)
	if s.dns != nil {
		s.dns.recordLoss(time.Now().Unix())
	}
	if s.fp != nil {
		s.fp.recordLoss()
	}
	s.recordLoss(true)
}

func (s *TrafficStats) LossCounts() (parseErrors, analysisDrops uint64) {
	return s.parseErrors.Load(), s.analysisDrops.Load()
}

func (s *TrafficStats) recordDomain(pkt models.PacketData) {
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
	s.appendDomain(entry)
}

func (s *TrafficStats) appendDomain(entry DomainEntry) {
	s.domainMu.Lock()
	s.appendDomainLocked(entry)
	s.domainMu.Unlock()
}

func (s *TrafficStats) appendDomains(entries []DomainEntry) {
	if len(entries) == 0 {
		return
	}
	s.domainMu.Lock()
	for _, entry := range entries {
		s.appendDomainLocked(entry)
	}
	s.domainMu.Unlock()
}

func (s *TrafficStats) appendDomainLocked(entry DomainEntry) {
	if len(s.domainLog) < s.maxDomainLog {
		s.domainLog = append(s.domainLog, entry)
	} else if s.maxDomainLog > 0 {
		s.domainLog[s.domainHead] = entry
		s.domainHead = (s.domainHead + 1) % s.maxDomainLog
	}

	// Keep first observations within the live report budget.
	if _, exists := s.allDomains[entry.Hostname]; !exists && len(s.allDomains) < maxKeys {
		s.allDomains[entry.Hostname] = entry
	}
}

// analysisWorker processes packets for Deep Inspection and Anomaly Detection.
// Under load it drains up to 64 queued packets per lock acquisition across
// DNS, fingerprinting, and anomaly detection.
func (s *TrafficStats) analysisWorker() {
	defer close(s.workerDone)
	var items [64]analysisItem
	var pkts [64]models.PacketData
	for item := range s.analysisChan {
		items[0] = item
		pkts[0] = item.pkt
		n := 1
		for n < len(items) {
			select {
			case next, ok := <-s.analysisChan:
				if !ok {
					s.processAnalysisBatch(items[:n], pkts[:n])
					return
				}
				items[n] = next
				pkts[n] = next.pkt
				n++
			default:
				goto flush
			}
		}
	flush:
		s.processAnalysisBatch(items[:n], pkts[:n])
	}
}

func (s *TrafficStats) processAnalysisBatch(items []analysisItem, pkts []models.PacketData) {
	s.analyzeNamesBatch(pkts)
	s.analyzeFingerprintBatch(items)
	s.anomalyDetector.ProcessBatch(pkts)
}

const rateInterval = 250 * time.Millisecond

type rateWindow struct {
	index          int64
	bytes, packets int64
	ipBytes        map[string]int64
}

// Caller holds mu. A late frame can fill a recent bucket but never evict a newer one.
func (s *TrafficStats) recordRate(pkt models.PacketData, dir trafficDir) {
	elapsed := pkt.Timestamp.Sub(s.startTime)
	if elapsed < 0 {
		return
	}
	index := int64(elapsed / rateInterval)
	s.recordHistory(index, pkt, dir)
	w := &s.windows[index%int64(len(s.windows))]
	if w.index > index {
		return
	}
	if w.index != index || w.ipBytes == nil {
		if w.ipBytes == nil {
			w.ipBytes = make(map[string]int64, 64)
		} else {
			clear(w.ipBytes)
		}
		w.index = index
		w.bytes = 0
		w.packets = 0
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

// GetOverviewMetrics snapshots global rates and history without allocating or
// populating the per-IP IPBps map.
func (s *TrafficStats) GetOverviewMetrics() TrafficMetrics {
	return s.metricsAtOpts(time.Now(), true, false)
}

// GetIPBps snapshots per-IP bandwidth rates over the last second without
// copying the full 5-minute history ring.
func (s *TrafficStats) GetIPBps() map[string]float64 {
	return s.metricsAtOpts(time.Now(), false, true).IPBps
}

// GetIPBpsSingle returns the last-second bandwidth rate for a single IP without
// allocating a map or copying history.
func (s *TrafficStats) GetIPBpsSingle(ip string) float64 {
	if ip == "" {
		return 0
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	end := int64(now.Sub(s.startTime) / rateInterval)
	if end <= 0 {
		return 0
	}
	count := min(end, int64(len(s.windows)-1))
	duration := (time.Duration(count) * rateInterval).Seconds()
	var bps float64
	for i := range s.windows {
		w := &s.windows[i]
		if w.index < end-count || w.index >= end {
			continue
		}
		if b := w.ipBytes[ip]; b > 0 {
			bps += float64(b) * 8 / duration
		}
	}
	return bps
}

func (s *TrafficStats) metricsAt(now time.Time) TrafficMetrics {
	return s.metricsAtOpts(now, true, true)
}

func (s *TrafficStats) metricsAtOpts(now time.Time, includeHistory, includeIPs bool) TrafficMetrics {
	s.mu.Lock()
	defer s.mu.Unlock()

	end := int64(now.Sub(s.startTime) / rateInterval)
	if end <= 0 {
		var m TrafficMetrics
		if includeIPs {
			m.IPBps = make(map[string]float64)
		}
		return m
	}
	count := min(end, int64(len(s.windows)-1))
	duration := (time.Duration(count) * rateInterval).Seconds()
	metrics := TrafficMetrics{DurationSec: duration}
	if includeHistory {
		metrics.History = s.historyAt(end)
		for _, sample := range metrics.History[len(metrics.History)-int(count):] {
			metrics.DownloadBps += sample.Download / float64(count)
			metrics.UploadBps += sample.Upload / float64(count)
		}
	}
	if includeIPs {
		var ipHint int
		for i := range s.windows {
			w := &s.windows[i]
			if w.index >= end-count && w.index < end {
				ipHint += len(w.ipBytes)
			}
		}
		metrics.IPBps = make(map[string]float64, min(ipHint, maxKeys))
	}
	for i := range s.windows {
		w := &s.windows[i]
		if w.index < end-count || w.index >= end {
			continue
		}
		metrics.GlobalBps += float64(w.bytes) * 8 / duration
		metrics.GlobalPps += float64(w.packets) / duration
		if includeIPs {
			for ip, bytes := range w.ipBytes {
				metrics.IPBps[ip] += float64(bytes) * 8 / duration
			}
		}
	}

	// Prune liveness entries unseen for over an hour on a 1-minute cooldown so
	// frequent UI refreshes don't scan the full address table under mu.
	if s.lastPrune.IsZero() || now.Sub(s.lastPrune) >= time.Minute {
		for ip, t := range s.lastSeen {
			if now.Sub(t) > time.Hour {
				delete(s.lastSeen, ip)
			}
		}
		s.lastPrune = now
	}

	return metrics
}

func ipBetter(a, b IPStat) bool {
	if a.Bytes == b.Bytes {
		return a.IP < b.IP
	}
	return a.Bytes > b.Bytes
}

func portBetter(a, b PortStat) bool {
	if a.Bytes == b.Bytes {
		return a.Port < b.Port
	}
	return a.Bytes > b.Bytes
}

// topKPush maintains a min-heap (worst of the top K at index 0) under better.
func topKPush[T any](h []T, limit int, item T, better func(a, b T) bool) []T {
	if len(h) < limit {
		h = append(h, item)
		// Sift up: keep worst element at root (better(child, parent) => parent stays above).
		i := len(h) - 1
		for i > 0 {
			p := (i - 1) / 2
			if !better(h[p], h[i]) {
				break
			}
			h[p], h[i] = h[i], h[p]
			i = p
		}
		return h
	}
	if !better(item, h[0]) {
		return h
	}
	h[0] = item
	// Sift down: swap with the worse child.
	i, n := 0, len(h)
	for {
		l := 2*i + 1
		if l >= n {
			break
		}
		worst := l
		if r := l + 1; r < n && better(h[worst], h[r]) {
			worst = r
		}
		if !better(h[i], h[worst]) {
			break
		}
		h[i], h[worst] = h[worst], h[i]
		i = worst
	}
	return h
}

// GetTopTalkers returns the top N IPs by volume.
func (s *TrafficStats) GetTopTalkers(limit int) []IPStat {
	if limit <= 0 {
		return nil
	}
	s.mu.Lock()
	capHint := min(limit, len(s.ipBytes))
	top := make([]IPStat, 0, capHint)
	for ip, bytes := range s.ipBytes {
		top = topKPush(top, limit, IPStat{IP: ip, Bytes: bytes}, ipBetter)
	}
	s.mu.Unlock()

	sort.Slice(top, func(i, j int) bool {
		return ipBetter(top[i], top[j])
	})
	return top
}

// GetProtocolStats returns the protocol distribution.
func (s *TrafficStats) GetProtocolStats() []ProtocolStat {
	s.mu.Lock()
	stats := make([]ProtocolStat, 0, 4+len(s.extraProtocols))
	if s.tcpCount > 0 {
		stats = append(stats, ProtocolStat{Protocol: "TCP", Count: s.tcpCount})
	}
	if s.udpCount > 0 {
		stats = append(stats, ProtocolStat{Protocol: "UDP", Count: s.udpCount})
	}
	if s.otherCount > 0 {
		stats = append(stats, ProtocolStat{Protocol: "OTHER", Count: s.otherCount})
	}
	if s.unknownCount > 0 {
		stats = append(stats, ProtocolStat{Protocol: "Unknown", Count: s.unknownCount})
	}
	for proto, count := range s.extraProtocols {
		stats = append(stats, ProtocolStat{Protocol: proto, Count: count})
	}
	s.mu.Unlock()

	// Sort descending by count
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Count == stats[j].Count {
			return stats[i].Protocol < stats[j].Protocol
		}
		return stats[i].Count > stats[j].Count
	})

	return stats
}

// GetTopPorts returns the top N ports by volume.
func (s *TrafficStats) GetTopPorts(limit int) []PortStat {
	if limit <= 0 {
		return nil
	}
	top := make([]PortStat, 0, limit)
	s.mu.Lock()
	for port := 1; port < len(s.portBytes); port++ {
		if bytes := s.portBytes[port]; bytes > 0 {
			top = topKPush(top, limit, PortStat{Port: port, Bytes: bytes}, portBetter)
		}
	}
	s.mu.Unlock()

	sort.Slice(top, func(i, j int) bool {
		return portBetter(top[i], top[j])
	})
	return top
}

// GetDomainLog returns the recent domain log entries (Phase 5).
func (s *TrafficStats) GetDomainLog() []DomainEntry {
	s.domainMu.Lock()
	defer s.domainMu.Unlock()

	n := len(s.domainLog)
	result := make([]DomainEntry, n)
	if n == 0 {
		return result
	}
	if s.domainHead == 0 {
		copy(result, s.domainLog)
	} else {
		k := copy(result, s.domainLog[s.domainHead:])
		copy(result[k:], s.domainLog[:s.domainHead])
	}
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

// ReportAsymmetricPath records a one-way MITM path warning (deduped per episode).
func (s *TrafficStats) ReportAsymmetricPath(ip string, srcBytes, dstBytes int64) {
	s.anomalyDetector.ReportAsymmetricPath(ip, srcBytes, dstBytes)
}

// ReportAsymmetricResolved re-arms the asymmetric-path warning for ip.
func (s *TrafficStats) ReportAsymmetricResolved(ip string) {
	s.anomalyDetector.ReportAsymmetricResolved(ip)
}

// GetAllDomains returns all unique domains visited during the session.
func (s *TrafficStats) GetAllDomains() []DomainEntry {
	s.domainMu.Lock()
	domains := make([]DomainEntry, 0, len(s.allDomains))
	for _, entry := range s.allDomains {
		domains = append(domains, entry)
	}
	s.domainMu.Unlock()

	// Sort by timestamp
	sort.Slice(domains, func(i, j int) bool {
		return domains[i].Timestamp.Before(domains[j].Timestamp)
	})
	return domains
}

// GetTotalDataTransferred returns the total bytes processed.
func (s *TrafficStats) GetTotalDataTransferred() int64 {
	return s.totalBytes.Load()
}

// GetTotalPackets returns the total packets processed.
func (s *TrafficStats) GetTotalPackets() int64 {
	return s.totalPackets.Load()
}

// GetStartTime returns when the stats engine was created.
func (s *TrafficStats) GetStartTime() time.Time {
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

// DirectionBytes returns the total bytes sourced by ip (src) and the total
// bytes addressed to ip (dst). Under MITM, dst is the target's download
// and src its upload; a one-way poison shows dst growing while src stalls.
func (s *TrafficStats) DirectionBytes(ip string) (src, dst int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(s.ipBytes[ip]), int64(s.dstBytes[ip])
}

// GetAllAlerts returns all alerts generated during the session.
func (s *TrafficStats) GetAllAlerts() []Alert {
	return s.anomalyDetector.GetAllAlerts()
}
