package analysis

import (
	"fmt"
	"gonetwatch/internal/models"
	"math"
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
)

// Config holds configuration for the anomaly detector.
type Config struct {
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

// AnomalyDetector monitors network traffic for suspicious patterns.
type AnomalyDetector struct {
	sequence int64
	open     map[string]Alert
	changes  map[int64]Alert
	overflow bool
	mu       sync.Mutex

	config Config

	// Broadcast Storm Detection
	broadcastCount  int
	broadcastWindow time.Time

	// Unsecure Protocol Detection (throttling)
	unsecureAlerts map[string]time.Time // key: "IP:port" -> last alert time

	// DoS Detection (per-IP packet rate)
	rates map[string]*sourceRate

	// Alert History (circular buffer for UI)
	alerts    []Alert
	maxAlerts int

	// Full Alert History for Report
	allAlerts []Alert

	// Target liveness alerts (set once per offline episode, no spam).
	targetOffline map[string]bool

	lastCleanup time.Time
}

// NewAnomalyDetector creates a new anomaly detection engine.
func NewAnomalyDetector(cfg Config) *AnomalyDetector {
	if cfg.Baseline < 2 {
		cfg.Baseline = 30
	}
	return &AnomalyDetector{
		open:           make(map[string]Alert),
		config:         cfg,
		unsecureAlerts: make(map[string]time.Time),
		rates:          make(map[string]*sourceRate),
		alerts:         make([]Alert, 0),
		maxAlerts:      20, // Keep last 20 alerts
		allAlerts:      make([]Alert, 0),
		targetOffline:  make(map[string]bool),
	}
}

// ProcessPacket analyzes a packet for anomalies.
func (ad *AnomalyDetector) ProcessPacket(pkt models.PacketData) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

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
	if pkt.EthDst == "ff:ff:ff:ff:ff:ff" {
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
	unsecurePorts := map[int]string{
		80: "HTTP",
		21: "FTP",
		23: "Telnet",
	}

	if protocolName, isUnsecure := unsecurePorts[pkt.DstPort]; isUnsecure {
		// Throttle alerts: max 1 per IP/port combination per cooldown period
		key := fmt.Sprintf("%s:%d", pkt.SrcIP, pkt.DstPort)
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

// addAlert adds an alert to the history (circular buffer).
func (ad *AnomalyDetector) addAlert(alert Alert) {
	ad.sequence++
	alert.ID = ad.sequence
	switch alert.Type {
	case AnomalyDoS, AnomalyBroadcastStorm:
		alert.Severity = "Critical"
		ad.open[alert.Source] = alert
	case AnomalyTargetOffline:
		alert.Severity = "Warning"
		ad.open["target:"+alert.Source] = alert
	case AnomalyUnsecure:
		alert.Severity = "Warning"
	default:
		alert.Severity = "Info"
	}
	ad.changed(alert)
	// Add to circular buffer for UI
	ad.alerts = append(ad.alerts, alert)
	if len(ad.alerts) > ad.maxAlerts {
		ad.alerts = ad.alerts[len(ad.alerts)-ad.maxAlerts:]
	}

	// Add to full history for report
	ad.allAlerts = append(ad.allAlerts, alert)
	if len(ad.allAlerts) > 4096 {
		ad.allAlerts = ad.allAlerts[1:]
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

func (ad *AnomalyDetector) recover(key string, at time.Time) {
	a, ok := ad.open[key]
	if !ok {
		return
	}
	delete(ad.open, key)
	a.Recovered = &at
	ad.changed(a)
	for _, list := range [][]Alert{ad.alerts, ad.allAlerts} {
		if i := len(list) - 1 - int(ad.sequence-a.ID); i >= 0 && list[i].ID == a.ID {
			list[i] = a
		}
	}
}

// A complete quiet window ends an episode even if no more packets arrive.
func (ad *AnomalyDetector) expire(now time.Time) {
	for key, a := range ad.open {
		end := recoveryTime(ad.broadcastWindow, ad.broadcastCount, ad.config.BroadcastThreshold)
		switch a.Type {
		case AnomalyDoS:
			r := ad.rates[key]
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

	return ad.recentAlertsLocked(limit, nil)
}

// GetRecentSecurityAlerts returns recent alerts excluding target-liveness
// episodes (TARGET_OFFLINE/TARGET_RECONNECTED), which have dedicated UI.
// This keeps one flap from evicting DoS/broadcast/unsecure alerts.
func (ad *AnomalyDetector) GetRecentSecurityAlerts(limit int) []Alert {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	exclude := map[AnomalyType]bool{AnomalyTargetOffline: true, AnomalyTargetBack: true}
	return ad.recentAlertsLocked(limit, exclude)
}

func (ad *AnomalyDetector) recentAlertsLocked(limit int, exclude map[AnomalyType]bool) []Alert {
	if len(ad.alerts) == 0 {
		return []Alert{}
	}

	// Walk newest-first, collecting non-excluded alerts.
	collected := make([]Alert, 0, limit)
	for i := len(ad.alerts) - 1; i >= 0 && len(collected) < limit; i-- {
		if exclude[ad.alerts[i].Type] {
			continue
		}
		collected = append(collected, ad.alerts[i])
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

	result := make([]Alert, len(ad.allAlerts))
	copy(result, ad.allAlerts)
	return result
}
