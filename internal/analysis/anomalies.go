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
	BroadcastThreshold int           // Broadcasts per second
	DoSThreshold       int           // Packets per second per IP
	UnsecureCooldown   time.Duration // Cooldown for unsecure protocol alerts
	CleanupInterval    time.Duration // Interval for memory cleanup
	DataRetention      time.Duration // How long to keep tracking data
}

// DefaultConfig returns the default configuration.
func DefaultConfig() Config {
	return Config{
		BroadcastThreshold: 50,
		DoSThreshold:       500,
		UnsecureCooldown:   10 * time.Second,
		CleanupInterval:    1 * time.Minute,
		DataRetention:      5 * time.Minute,
	}
}

// Alert represents a detected security anomaly.
type Alert struct {
	Type      AnomalyType
	Source    string // IP or source identifier
	Message   string // Human-readable description
	Timestamp time.Time
}

// AnomalyDetector monitors network traffic for suspicious patterns.
type AnomalyDetector struct {
	mu sync.Mutex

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
	return &AnomalyDetector{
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
			ad.broadcastCount = 0
			ad.broadcastWindow = now
		}

		ad.broadcastCount++

		// Trigger alert if threshold exceeded
		if ad.broadcastCount > ad.config.BroadcastThreshold {
			alert := Alert{
				Type:      AnomalyBroadcastStorm,
				Source:    "Network",
				Message:   fmt.Sprintf("Broadcast storm detected: %d broadcasts in 1 second", ad.broadcastCount),
				Timestamp: now,
			}
			ad.addAlert(alert)
			// Reset to avoid spam
			ad.broadcastCount = 0
			ad.broadcastWindow = now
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
func (r *sourceRate) advance(now time.Time, floor int) {
	if r.start.IsZero() || now.Sub(r.start) >= 2*time.Second {
		*r = sourceRate{start: now, limit: floor}
		return
	}
	if r.samples < 30 || r.count <= r.limit {
		delta := float64(r.count) - r.mean
		alpha := 1 / float64(min(30, r.samples+1))
		r.mean += alpha * delta
		r.variance = (1 - alpha) * (r.variance + alpha*delta*delta)
		r.samples++
	}
	if r.samples >= 30 {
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
		r = &sourceRate{}
		ad.rates[pkt.SrcIP] = r
	}
	if r.start.IsZero() || now.Sub(r.start) >= time.Second {
		r.advance(now, ad.config.DoSThreshold)
	}
	if now.Before(r.start) {
		return
	}
	r.count++
	if r.count > r.limit && !r.alerted {
		message := fmt.Sprintf("%s: %d packets in 1s (limit %d)", pkt.SrcIP, r.count, r.limit)
		if r.samples >= 30 {
			message += fmt.Sprintf(" · baseline %.0f pps", r.mean)
		}
		alert := Alert{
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
	ad.addAlert(Alert{
		Type:      AnomalyTargetBack,
		Source:    ip,
		Message:   fmt.Sprintf("Target %s reconnected, spoofing resumed", ip),
		Timestamp: time.Now(),
	})
}

// addAlert adds an alert to the history (circular buffer).
func (ad *AnomalyDetector) addAlert(alert Alert) {
	// Add to circular buffer for UI
	ad.alerts = append(ad.alerts, alert)
	if len(ad.alerts) > ad.maxAlerts {
		ad.alerts = ad.alerts[len(ad.alerts)-ad.maxAlerts:]
	}

	// Add to full history for report
	ad.allAlerts = append(ad.allAlerts, alert)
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
