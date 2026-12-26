package analysis

import (
	"fmt"
	"gonetwatch/internal/models"
	"math"
	"strings"
	"sync"
	"time"
)

// AnomalyType represents the type of anomaly detected.
type AnomalyType string

const (
	AnomalyBroadcastStorm AnomalyType = "BROADCAST_STORM"
	AnomalyUnsecure       AnomalyType = "UNSECURE_PROTOCOL"
	AnomalyDoS            AnomalyType = "POSSIBLE_DOS"
	AnomalyTargetOffline  AnomalyType = "TARGET_OFFLINE"
	AnomalyTargetBack     AnomalyType = "TARGET_RECONNECTED"
	AnomalyAsymmetricPath AnomalyType = "MITM_ASYMMETRIC_PATH"
)

// Config holds configuration for the anomaly detector.
type Config struct {
	DNS                DNSAlertConfig
	Devices            DeviceAlertConfig
	Fixed              bool
	Baseline           int
	BroadcastThreshold int           // Broadcasts per second
	DoSThreshold       int           // Packets per second per IP
	UnsecureCooldown   time.Duration // Cooldown for unsecure protocol alerts
	CleanupInterval    time.Duration // Interval for memory cleanup
	DataRetention      time.Duration // How long to keep tracking data
}

// DefaultConfig returns the default configuration.
func DefaultConfig() Config {
	return Config{
		DNS:                DefaultDNSAlerts(),
		Devices:            DefaultDeviceAlerts(),
		Baseline:           30,
		BroadcastThreshold: 50,
		DoSThreshold:       500,
		UnsecureCooldown:   10 * time.Second,
		CleanupInterval:    1 * time.Minute,
		DataRetention:      5 * time.Minute,
	}
}

// Alert represents a detected security anomaly.
type Alert struct {
	ID                  int64
	Severity            string
	Observed, Threshold int
	Baseline            float64
	Recovered           *time.Time `json:",omitempty"`
	Type                AnomalyType
	Source              string // IP or source identifier
	Message             string // Human-readable description
	Timestamp           time.Time
}

type unsecureKey struct {
	srcIP string
	port  int
}

const maxAllAlerts = 4096

// AnomalyDetector monitors network traffic for suspicious patterns.
type AnomalyDetector struct {
	dnsCooldown    map[AnomalyType]time.Time
	deviceCooldown map[deviceAlertKey]time.Time
	sequence       int64
	open           map[string]Alert
	changes        map[int64]Alert
	overflow       bool
	mu             sync.Mutex

	config Config

	// Broadcast Storm Detection
	broadcastCount  int
	broadcastWindow time.Time

	// Unsecure Protocol Detection (throttling)
	unsecureAlerts map[unsecureKey]time.Time

	// DoS Detection (per-IP packet rate)
	rates map[string]*sourceRate

	// Alert History (circular buffer for UI)
	alerts     []Alert
	alertsHead int
	maxAlerts  int

	// Full Alert History for Report (circular buffer, cap maxAllAlerts)
	allAlerts     []Alert
	allAlertsHead int

	// Target liveness alerts (set once per offline episode, no spam).
	targetOffline map[string]bool

	// One-way MITM path warnings (set once per episode, no spam).
	asymmetricPath map[string]bool

	lastCleanup time.Time
}

// NewAnomalyDetector creates a new anomaly detection engine.
func NewAnomalyDetector(cfg Config) *AnomalyDetector {
	if cfg.Baseline < 2 {
		cfg.Baseline = 30
	}
	const uiAlerts = 20
	return &AnomalyDetector{
		open:           make(map[string]Alert),
		config:         cfg,
		unsecureAlerts: make(map[unsecureKey]time.Time),
		rates:          make(map[string]*sourceRate),
		alerts:         make([]Alert, 0, uiAlerts),
		maxAlerts:      uiAlerts, // Keep last 20 alerts
		allAlerts:      make([]Alert, 0, 64),
		targetOffline:  make(map[string]bool),
		asymmetricPath: make(map[string]bool),
	}
}

// ProcessPacket analyzes a packet for anomalies.
func (ad *AnomalyDetector) ProcessPacket(pkt models.PacketData) {
	ad.mu.Lock()
	ad.processLocked(pkt)
	ad.mu.Unlock()
}

// ProcessBatch analyzes a batch of packets under a single lock acquisition.
func (ad *AnomalyDetector) ProcessBatch(batch []models.PacketData) {
	if len(batch) == 0 {
		return
	}
	ad.mu.Lock()
	for i := range batch {
		ad.processLocked(batch[i])
	}
	ad.mu.Unlock()
}

func (ad *AnomalyDetector) processLocked(pkt models.PacketData) {
	now := pkt.Timestamp
	if now.IsZero() {
		now = time.Now()
	}

	// Lazy cleanup
	if ad.lastCleanup.IsZero() || now.Sub(ad.lastCleanup) > ad.config.CleanupInterval {
		ad.cleanup(now)
		ad.lastCleanup = now
	}

	// Rule 1: Broadcast Storm Detection
	ad.detectBroadcastStorm(pkt, now)

	// Rule 2: Unsecure Protocol Detection
	ad.detectUnsecureProtocol(pkt, now)

	// Rule 3: DoS Pattern Detection
	ad.detectDoS(pkt, now)
}

// cleanup removes old entries to prevent memory leaks.
func (ad *AnomalyDetector) cleanup(now time.Time) {
	// Cleanup unsecure alerts
	for key, lastAlert := range ad.unsecureAlerts {
		if now.Sub(lastAlert) > ad.config.DataRetention {
			delete(ad.unsecureAlerts, key)
		}
	}

	// Cleanup DoS tracking
	for ip, rate := range ad.rates {
		if now.Sub(rate.start) > ad.config.DataRetention {
			ad.recover(ip, rate.start.Add(2*time.Second))
			delete(ad.rates, ip)
		}
	}
}

// detectBroadcastStorm checks for excessive broadcast packets.
func (ad *AnomalyDetector) detectBroadcastStorm(pkt models.PacketData, now time.Time) {
	// Check if destination MAC is broadcast address
	if pkt.IsBroadcast {
		// Reset counter if window expired
		if now.Sub(ad.broadcastWindow) >= time.Second {
			if now.Sub(ad.broadcastWindow) >= 2*time.Second || ad.broadcastCount <= ad.config.BroadcastThreshold {
				ad.recover("Network", recoveryTime(ad.broadcastWindow, ad.broadcastCount, ad.config.BroadcastThreshold))
			}
			ad.broadcastCount = 0
			ad.broadcastWindow = now
		}

		ad.broadcastCount++

		// Trigger alert if threshold exceeded
		if ad.broadcastCount == ad.config.BroadcastThreshold+1 && ad.open["Network"].ID == 0 {
			alert := Alert{
				Observed: ad.broadcastCount, Threshold: ad.config.BroadcastThreshold,
				Type:      AnomalyBroadcastStorm,
				Source:    "Network",
				Message:   fmt.Sprintf("Broadcast storm detected: %d broadcasts in 1 second", ad.broadcastCount),
				Timestamp: now,
			}
			ad.addAlert(alert)
		}
	}
}

// detectUnsecureProtocol checks for plaintext protocol usage.
func (ad *AnomalyDetector) detectUnsecureProtocol(pkt models.PacketData, now time.Time) {
	var protocolName string
	switch pkt.DstPort {
	case 80:
		protocolName = "HTTP"
	case 21:
		protocolName = "FTP"
	case 23:
		protocolName = "Telnet"
	default:
		return
	}

	// Throttle alerts: max 1 per IP/port combination per cooldown period
	key := unsecureKey{srcIP: pkt.SrcIP, port: pkt.DstPort}
	lastAlert, exists := ad.unsecureAlerts[key]
	if !exists && len(ad.unsecureAlerts) >= maxKeys {
		return
	}

	if !exists || now.Sub(lastAlert) > ad.config.UnsecureCooldown {
		alert := Alert{
			Type:      AnomalyUnsecure,
			Source:    pkt.SrcIP,
			Message:   fmt.Sprintf("Plaintext %s traffic on port %d from %s", protocolName, pkt.DstPort, pkt.SrcIP),
			Timestamp: now,
		}
		ad.addAlert(alert)
		ad.unsecureAlerts[key] = now
	}
}

type sourceRate struct {
	start                 time.Time
	count, samples, limit int
	mean, variance        float64
	alerted               bool
}

// Learn from consecutive, completed seconds. A quiet gap restarts training.
// After warm-up, exclude spikes so they cannot raise their own threshold.
func (r *sourceRate) advance(now time.Time, cfg Config) {
	floor := cfg.DoSThreshold
	if r.start.IsZero() || now.Sub(r.start) >= 2*time.Second {
		*r = sourceRate{start: now, limit: floor}
		return
	}
	if r.samples < cfg.Baseline || r.count <= r.limit {
		delta := float64(r.count) - r.mean
		alpha := 1 / float64(min(cfg.Baseline, r.samples+1))
		r.mean += alpha * delta
		r.variance = (1 - alpha) * (r.variance + alpha*delta*delta)
		r.samples++
	}
	if !cfg.Fixed && r.samples >= cfg.Baseline {
		r.limit = max(floor, int(math.Ceil(r.mean+max(4*math.Sqrt(r.variance), r.mean*0.5))))
	}
	r.alerted = r.alerted && r.count > r.limit
	r.start = r.start.Add(time.Second)
	r.count = 0
}

func (ad *AnomalyDetector) detectDoS(pkt models.PacketData, now time.Time) {
	if pkt.SrcIP == "" {
		return
	}

	r := ad.rates[pkt.SrcIP]
	if r == nil {
		if len(ad.rates) >= maxKeys {
			return
		}
		r = &sourceRate{}
		ad.rates[pkt.SrcIP] = r
	}
	if r.start.IsZero() || now.Sub(r.start) >= time.Second {
		recovery := recoveryTime(r.start, r.count, r.limit)
		r.advance(now, ad.config)
		if !r.alerted {
			ad.recover(pkt.SrcIP, minTime(r.start, recovery))
		}
	}
	if now.Before(r.start) {
		return
	}
	r.count++
	if r.count > r.limit && !r.alerted {
		message := fmt.Sprintf("%s: %d packets in 1s (limit %d)", pkt.SrcIP, r.count, r.limit)
		if !ad.config.Fixed && r.samples >= ad.config.Baseline {
			message += fmt.Sprintf(" · baseline %.0f pps", r.mean)
		}
		alert := Alert{
			Observed: r.count, Threshold: r.limit, Baseline: r.mean,
			Type:      AnomalyDoS,
			Source:    pkt.SrcIP,
			Message:   message,
			Timestamp: now,
		}
		ad.addAlert(alert)
		r.alerted = true
	}
}

// ReportTargetOffline records a TARGET_OFFLINE alert once per episode.
// Repeated calls for the same IP are no-ops until ReportTargetBack.
func (ad *AnomalyDetector) ReportTargetOffline(ip string, idle time.Duration) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	if ad.targetOffline[ip] {
		return
	}
	ad.targetOffline[ip] = true
	ad.addAlert(Alert{
		Type:      AnomalyTargetOffline,
		Source:    ip,
		Message:   fmt.Sprintf("Target %s offline: no traffic for %ds, spoofing paused", ip, int(idle.Seconds())),
		Timestamp: time.Now(),
	})
}

// ReportTargetBack records a TARGET_RECONNECTED alert and clears the
// offline flag so a future outage alerts again. No-op if not offline.
func (ad *AnomalyDetector) ReportTargetBack(ip string) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	if !ad.targetOffline[ip] {
		return
	}
	delete(ad.targetOffline, ip)
	ad.recover("target:"+ip, time.Now())
	ad.addAlert(Alert{
		Type:      AnomalyTargetBack,
		Source:    ip,
		Message:   fmt.Sprintf("Target %s reconnected, spoofing resumed", ip),
		Timestamp: time.Now(),
	})
}

// ReportAsymmetricPath records a MITM_ASYMMETRIC_PATH warning once per
// episode: download to the target is active (dstBytes) while its upload
// (srcBytes) is a mere trickle, so the ARP poison is likely one-way.
// Repeated calls for the same IP are no-ops until ReportAsymmetricResolved.
func (ad *AnomalyDetector) ReportAsymmetricPath(ip string, srcBytes, dstBytes int64) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	if ad.asymmetricPath[ip] {
		return
	}
	ad.asymmetricPath[ip] = true
	ad.addAlert(Alert{
		Type:   AnomalyAsymmetricPath,
		Source: ip,
		Message: fmt.Sprintf("Target %s: download active (%d bytes in) but no upload (%d bytes out) — ARP poison may be one-way; check target ARP cache and send_redirects",
			ip, dstBytes, srcBytes),
		Timestamp: time.Now(),
	})
}

// ReportAsymmetricResolved clears the asymmetric-path flag so a future
// episode alerts again and marks the open warning recovered. No-op if no
// episode is open for ip.
func (ad *AnomalyDetector) ReportAsymmetricResolved(ip string) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	if !ad.asymmetricPath[ip] {
		return
	}
	delete(ad.asymmetricPath, ip)
	ad.recover("asymmetric:"+ip, time.Now())
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "warning":
		return "Warning"
	case "info":
		return "Info"
	default:
		return ""
	}
}

// addAlert adds an alert to the history (circular buffer).
func (ad *AnomalyDetector) addAlert(alert Alert) {
	ad.sequence++
	alert.ID = ad.sequence
	explicit := normalizeSeverity(alert.Severity)
	switch alert.Type {
	case AnomalyDNSLatency, AnomalyDNSFailure, AnomalyDNSTimeout, AnomalyDNSServfail, AnomalyDNSVolume:
		alert.Severity = "Warning"
		ad.open[string(alert.Type)] = alert
	case AnomalyDoS, AnomalyBroadcastStorm:
		alert.Severity = "Critical"
		ad.open[alert.Source] = alert
	case AnomalyTargetOffline:
		alert.Severity = "Warning"
		ad.open["target:"+alert.Source] = alert
	case AnomalyAsymmetricPath:
		alert.Severity = "Warning"
		ad.open["asymmetric:"+alert.Source] = alert
	case AnomalyUnsecure, AnomalyDeviceStackChanged:
		alert.Severity = "Warning"
	case AnomalyDeviceIdentityConflict:
		if explicit != "" {
			alert.Severity = explicit
		} else {
			alert.Severity = "Warning"
		}
	case AnomalyDeviceNew:
		alert.Severity = "Info"
	default:
		if explicit != "" {
			alert.Severity = explicit
		} else {
			alert.Severity = "Info"
		}
	}
	ad.changed(alert)
	// Add to circular buffer for UI
	if len(ad.alerts) < ad.maxAlerts {
		ad.alerts = append(ad.alerts, alert)
	} else if ad.maxAlerts > 0 {
		ad.alerts[ad.alertsHead] = alert
		ad.alertsHead = (ad.alertsHead + 1) % ad.maxAlerts
	}

	// Add to bounded circular history for report
	if len(ad.allAlerts) < maxAllAlerts {
		ad.allAlerts = append(ad.allAlerts, alert)
	} else {
		ad.allAlerts[ad.allAlertsHead] = alert
		ad.allAlertsHead = (ad.allAlertsHead + 1) % maxAllAlerts
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func recoveryTime(start time.Time, count, limit int) time.Time {
	if count <= limit {
		return start.Add(time.Second)
	}
	return start.Add(2 * time.Second)
}

func (ad *AnomalyDetector) changed(a Alert) {
	if ad.changes == nil {
		return
	}
	if len(ad.changes) >= maxKeys && ad.changes[a.ID].ID == 0 {
		ad.overflow = true
		return
	}
	ad.changes[a.ID] = a
}

func updateRingAlert(buf []Alert, head int, sequence int64, a Alert) {
	n := len(buf)
	age := int(sequence - a.ID)
	if age < 0 || age >= n {
		return
	}
	idx := (head + n - 1 - age) % n
	if buf[idx].ID == a.ID {
		buf[idx] = a
	}
}

func (ad *AnomalyDetector) recover(key string, at time.Time) {
	a, ok := ad.open[key]
	if !ok {
		return
	}
	delete(ad.open, key)
	a.Recovered = &at
	ad.changed(a)
	updateRingAlert(ad.alerts, ad.alertsHead, ad.sequence, a)
	updateRingAlert(ad.allAlerts, ad.allAlertsHead, ad.sequence, a)
}

// A complete quiet window ends an episode even if no more packets arrive.
func (ad *AnomalyDetector) expire(now time.Time) {
	for key, a := range ad.open {
		end := recoveryTime(ad.broadcastWindow, ad.broadcastCount, ad.config.BroadcastThreshold)
		switch a.Type {
		case AnomalyDoS:
			r := ad.rates[key]
			if r == nil {
				continue
			}
			end = recoveryTime(r.start, r.count, r.limit)
		case AnomalyBroadcastStorm:
		default:
			continue
		}
		if !now.Before(end) {
			if a.Type == AnomalyDoS {
				ad.rates[key].alerted = false
			}
			ad.recover(key, end)
		}
	}
}

// GetRecentAlerts returns the most recent alerts (thread-safe).
func (ad *AnomalyDetector) GetRecentAlerts(limit int) []Alert {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	return ad.recentAlertsLocked(limit, false)
}

// GetRecentSecurityAlerts returns recent alerts excluding target-liveness
// episodes (TARGET_OFFLINE/TARGET_RECONNECTED), which have dedicated UI.
// This keeps one flap from evicting DoS/broadcast/unsecure alerts.
func (ad *AnomalyDetector) GetRecentSecurityAlerts(limit int) []Alert {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	return ad.recentAlertsLocked(limit, true)
}

func (ad *AnomalyDetector) recentAlertsLocked(limit int, excludeLiveness bool) []Alert {
	n := len(ad.alerts)
	if n == 0 || limit <= 0 {
		return []Alert{}
	}

	// Walk newest-first across the ring buffer, collecting non-excluded alerts.
	collected := make([]Alert, 0, min(limit, n))
	for offset := 0; offset < n && len(collected) < limit; offset++ {
		idx := (ad.alertsHead + n - 1 - offset) % n
		a := ad.alerts[idx]
		if excludeLiveness && (a.Type == AnomalyTargetOffline || a.Type == AnomalyTargetBack) {
			continue
		}
		collected = append(collected, a)
	}

	// Restore chronological order (newest last, as before).
	for i, j := 0, len(collected)-1; i < j; i, j = i+1, j-1 {
		collected[i], collected[j] = collected[j], collected[i]
	}

	return collected
}

// GetAllAlerts returns all alerts generated during the session.
func (ad *AnomalyDetector) GetAllAlerts() []Alert {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	n := len(ad.allAlerts)
	result := make([]Alert, n)
	if n == 0 {
		return result
	}
	if ad.allAlertsHead == 0 {
		copy(result, ad.allAlerts)
	} else {
		k := copy(result, ad.allAlerts[ad.allAlertsHead:])
		copy(result[k:], ad.allAlerts[:ad.allAlertsHead])
	}
	return result
}
