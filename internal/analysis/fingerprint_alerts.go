package analysis

import (
	"fmt"
	"time"
)

const (
	AnomalyDeviceNew              AnomalyType = "DEVICE_NEW"
	AnomalyDeviceIdentityConflict AnomalyType = "DEVICE_IDENTITY_CONFLICT"
	AnomalyDeviceStackChanged     AnomalyType = "DEVICE_STACK_CHANGED"
)

// DeviceAlertConfig controls passive device fingerprinting alert warm-up and cooldowns.
type DeviceAlertConfig struct {
	Enabled              bool `json:"enabled"`
	WarmupSeconds        int  `json:"warmup_seconds"`
	NewCooldownSeconds   int  `json:"new_cooldown_seconds"`
	ConflictCooldownSecs int  `json:"conflict_cooldown_seconds"`
	StackCooldownSeconds int  `json:"stack_cooldown_seconds"`
}

func DefaultDeviceAlerts() DeviceAlertConfig {
	return DeviceAlertConfig{
		Enabled:              true,
		WarmupSeconds:        60,
		NewCooldownSeconds:   3600,
		ConflictCooldownSecs: 600,
		StackCooldownSeconds: 600,
	}
}

type deviceAlertKey struct {
	kind   AnomalyType
	source string
}

func (ad *AnomalyDetector) reportDeviceAlert(kind AnomalyType, source, key, severity, msg string, at time.Time, cooldown time.Duration) {
	ad.mu.Lock()
	defer ad.mu.Unlock()

	if at.IsZero() {
		at = time.Now()
	}
	if cooldown > 0 {
		if ad.deviceCooldown == nil {
			ad.deviceCooldown = make(map[deviceAlertKey]time.Time)
		}
		ck := deviceAlertKey{kind: kind, source: key}
		if until, ok := ad.deviceCooldown[ck]; ok && at.Before(until) {
			return
		}
		if len(ad.deviceCooldown) >= maxKeys {
			for k, u := range ad.deviceCooldown {
				if !at.Before(u) {
					delete(ad.deviceCooldown, k)
				}
			}
		}
		if len(ad.deviceCooldown) < maxKeys {
			ad.deviceCooldown[ck] = at.Add(cooldown)
		}
	}
	ad.addAlert(Alert{
		Type:      kind,
		Severity:  severity,
		Source:    source,
		Message:   msg,
		Timestamp: at,
	})
}

// ReportTargetIdentityConflict records a MITM target MAC-mismatch alert.
func (s *TrafficStats) ReportTargetIdentityConflict(ip, expectedMAC, observedMAC string) {
	s.anomalyDetector.reportDeviceAlert(
		AnomalyDeviceIdentityConflict,
		ip,
		"mitm:"+ip+":"+observedMAC,
		"critical",
		fmt.Sprintf("MITM target %s identity mismatch: expected MAC %s, observed %s (spoofing paused)", ip, expectedMAC, observedMAC),
		time.Now(),
		10*time.Minute,
	)
}
