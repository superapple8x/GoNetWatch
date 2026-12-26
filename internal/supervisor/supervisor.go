// Package supervisor watches MITM target liveness and pauses/resumes
// ARP spoofing accordingly.
//
// Detection is two-stage to avoid flagging quiet-but-connected hosts:
//  1. SUSPECT: no packet sourced by the target for TargetTimeout (passive,
//     via TrafficStats last-seen tracking; downlink/DstIP explicitly ignored).
//  2. OFFLINE: active ARP probes also fail MinProbeFailures times in a row.
//     Only then is spoofing paused and a TARGET_OFFLINE alert raised.
//
// Recovery is either passive (target traffic reappears) or active (a
// periodic probe succeeds, refreshing a possibly changed TargetMAC).
package supervisor

import (
	"context"
	"errors"
	"log"
	"net"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/spoofer"
)

const (
	// DefaultTargetTimeout is the silence duration before probing the target.
	DefaultTargetTimeout = 15 * time.Second
	// DefaultProbeInterval is the minimum gap between active ARP probes.
	DefaultProbeInterval = 5 * time.Second
	// DefaultProbeTimeout is the per-probe ARP wait timeout.
	DefaultProbeTimeout = 2 * time.Second
	// DefaultTickInterval is how often liveness is evaluated.
	DefaultTickInterval = time.Second
	// DefaultMinProbeFailures is how many consecutive probe failures are
	// required before pausing. More than one so a transient local error
	// (pcap open/write failure) alone cannot pause spoofing.
	DefaultMinProbeFailures = 2
	// DefaultAsymmetricWindow is the tumbling window over which the target's
	// direction byte counters are compared for one-way poison detection.
	DefaultAsymmetricWindow = 15 * time.Second
	// DefaultMinDownloadBytes is the minimum download growth within one
	// window that counts as an active download.
	DefaultMinDownloadBytes = 4096
	// DefaultMaxUploadTrickle is the maximum upload growth within one window
	// still treated as "no upload": a one-way poisoned target still answers
	// ARP probes and the spoofer's requests with small (~42-84 byte) replies.
	DefaultMaxUploadTrickle = 1024
)

// ProbeFunc resolves the target MAC, returning an error when the target
// does not answer. It is a field so tests can inject a fake.
type ProbeFunc func(ip, iface string, timeout time.Duration) (net.HardwareAddr, error)

// Config controls the liveness supervisor.
type Config struct {
	// TargetTimeout is the silence duration before probing the target.
	TargetTimeout time.Duration
	// ProbeInterval is the minimum gap between active ARP probes.
	ProbeInterval time.Duration
	// ProbeTimeout is the per-probe ARP wait timeout.
	ProbeTimeout time.Duration
	// TickInterval is how often liveness is evaluated. Defaults to 1s.
	TickInterval time.Duration
	// MinProbeFailures is the consecutive failures required to pause.
	MinProbeFailures int
	// AsymmetricWindow is the tumbling window over which the target's
	// download/upload byte growth is compared. Defaults to 15s.
	AsymmetricWindow time.Duration
	// MinDownloadBytes is the minimum download growth within one window
	// that counts as an active download. Defaults to 4096.
	MinDownloadBytes int64
	// MaxUploadTrickle is the maximum upload growth within one window still
	// treated as "no upload" (ARP replies etc. still trickle out).
	// Defaults to 1024.
	MaxUploadTrickle int64
	// Probe resolves the target MAC. When nil, Run uses a lazily-opened reusable
	// spoofer.ARPResolver for the duration of suspect/offline episodes.
	Probe ProbeFunc
	// OnMismatch is invoked once when a different MAC claims the target IP
	// (passively via observed traffic or actively via ARP probe), pausing MITM.
	OnMismatch func(expectedMAC, observedMAC string)
}

// DefaultConfig returns sane defaults.
func DefaultConfig() Config {
	return Config{
		TargetTimeout:    DefaultTargetTimeout,
		ProbeInterval:    DefaultProbeInterval,
		ProbeTimeout:     DefaultProbeTimeout,
		TickInterval:     DefaultTickInterval,
		MinProbeFailures: DefaultMinProbeFailures,
		AsymmetricWindow: DefaultAsymmetricWindow,
		MinDownloadBytes: DefaultMinDownloadBytes,
		MaxUploadTrickle: DefaultMaxUploadTrickle,
	}
}

// Run monitors target liveness until ctx is done. Probe failures are
// treated as "target still away"; Run never returns an error.
// Run a single supervisor per target: pause/heal/alert each fire once per
// offline episode only under that assumption.
func Run(ctx context.Context, iface, target string, engine *spoofer.Engine, stats *analysis.TrafficStats, cfg Config) {
	if target == "" || engine == nil || stats == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Supervisor panic for %s: %v — pausing spoofer", target, r)
			engine.Pause()
			engine.HealGateway()
		}
	}()
	if cfg.TargetTimeout <= 0 {
		cfg.TargetTimeout = DefaultTargetTimeout
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = DefaultProbeInterval
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = DefaultProbeTimeout
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = DefaultTickInterval
	}
	if cfg.MinProbeFailures <= 0 {
		cfg.MinProbeFailures = DefaultMinProbeFailures
	}
	if cfg.AsymmetricWindow <= 0 {
		cfg.AsymmetricWindow = DefaultAsymmetricWindow
	}
	if cfg.MinDownloadBytes <= 0 {
		cfg.MinDownloadBytes = DefaultMinDownloadBytes
	}
	if cfg.MaxUploadTrickle <= 0 {
		cfg.MaxUploadTrickle = DefaultMaxUploadTrickle
	}

	// Lazily open a reusable ARPResolver only when probing is actually needed
	// (target suspect/offline), and close it once the target is healthy again so
	// idle/healthy runs keep zero extra pcap descriptors open.
	var resolver *spoofer.ARPResolver
	closeResolver := func() {
		if resolver != nil {
			resolver.Close()
			resolver = nil
		}
	}
	defer closeResolver()

	ticker := time.NewTicker(cfg.TickInterval)
	defer ticker.Stop()

	var lastProbe time.Time
	failures := 0
	identityMismatch := false
	expectedMAC := strings.ToLower(engine.GetTargetMAC().String())

	// Asymmetric-path detection: tumbling-window baseline of the target's
	// direction byte counters (see the tick loop below).
	var asymBaseline time.Time
	var asymSrc, asymDst int64

	tripMismatch := func(observed string) {
		if identityMismatch {
			return
		}
		identityMismatch = true
		closeResolver()
		engine.Pause()
		engine.HealGateway()
		stats.ReportTargetIdentityConflict(target, expectedMAC, observed)
		log.Printf("Target %s identity mismatch: expected MAC %s, observed %s — spoofing paused", target, expectedMAC, observed)
		if cfg.OnMismatch != nil {
			cfg.OnMismatch(expectedMAC, observed)
		}
	}

	probe := func() (net.HardwareAddr, error) {
		lastProbe = time.Now()
		if cfg.Probe != nil {
			return cfg.Probe(target, iface, cfg.ProbeTimeout)
		}
		if resolver == nil {
			r, err := spoofer.NewARPResolver(iface)
			if err != nil {
				return nil, err
			}
			resolver = r
		}
		mac, err := resolver.Resolve(target, cfg.ProbeTimeout)
		if err != nil {
			// On non-timeout I/O errors (e.g. interface reset), close so the next probe reopens.
			if !errors.Is(err, spoofer.ErrARPTimeout) {
				closeResolver()
			}
			return nil, err
		}
		return mac, nil
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if expectedMAC == "" {
				if m := engine.GetTargetMAC(); len(m) > 0 {
					expectedMAC = strings.ToLower(m.String())
				}
			}

			// Asymmetric MITM path check: sample the target's direction
			// counters at the top of every tick, before any early continue,
			// so a one-way poison is caught even while the target looks idle.
			// Evaluation only runs while spoofing is active; a paused engine
			// re-baselines so the pause itself never counts as growth.
			srcTotal, dstTotal := stats.DirectionBytes(target)
			if engine.IsPaused() {
				asymBaseline = time.Time{}
			} else if asymBaseline.IsZero() {
				asymBaseline, asymSrc, asymDst = time.Now(), srcTotal, dstTotal
			} else if time.Since(asymBaseline) >= cfg.AsymmetricWindow {
				srcGrowth, dstGrowth := srcTotal-asymSrc, dstTotal-asymDst
				asymBaseline, asymSrc, asymDst = time.Now(), srcTotal, dstTotal
				switch {
				case dstGrowth >= cfg.MinDownloadBytes && srcGrowth <= cfg.MaxUploadTrickle:
					// Download is flowing but the target barely uploads: the
					// ARP poison is likely one-way (the target ignores the
					// spoofed replies and sends straight to the real router).
					stats.ReportAsymmetricPath(target, srcTotal, dstTotal)
				case srcGrowth > cfg.MaxUploadTrickle:
					stats.ReportAsymmetricResolved(target)
				}
			}

			// Sticky identity guard: once another MAC claims the target IP,
			// stay paused rather than auto-resuming onto a stranger's device.
			if identityMismatch {
				continue
			}

			// Passive identity check on every tick (catches lease reassignment
			// even while the target IP is actively sending traffic).
			if expectedMAC != "" {
				if obsMAC, ok := stats.LatestMACForIP(target); ok && obsMAC != expectedMAC {
					tripMismatch(obsMAC)
					continue
				}
			}

			idle := stats.GetIdleDuration(target)

			if !engine.IsPaused() {
				// Online path: only probe once SUSPECT.
				if idle < cfg.TargetTimeout {
					failures = 0
					closeResolver()
					continue
				}
				if time.Since(lastProbe) < cfg.ProbeInterval {
					continue
				}
				if mac, err := probe(); err != nil {
					failures++
					log.Printf("Target %s silent for %ds, ARP probe failed (%d/%d): %v", target, int(idle.Seconds()), failures, cfg.MinProbeFailures, err)
					if failures < cfg.MinProbeFailures {
						continue
					}
					engine.Pause()
					// Restore the gateway's real mapping now: otherwise the
					// still-poisoned gateway keeps delivering the dead
					// target's downlink to us (DstIP==target), which would
					// otherwise look like continued activity.
					engine.HealGateway()
					stats.ReportTargetOffline(target, idle)
					// Probe promptly for recovery instead of waiting out
					// the interval consumed by the failed confirm probes.
					lastProbe = time.Time{}
				} else if expectedMAC != "" && len(mac) > 0 && strings.ToLower(mac.String()) != expectedMAC {
					tripMismatch(strings.ToLower(mac.String()))
				} else {
					failures = 0
					closeResolver()
				}
				continue
			}

			// Paused path: fast passive resume, throttled active resume.
			if idle < cfg.TargetTimeout {
				// Traffic reappeared; verify the answering MAC still matches
				// the original target instead of adopting a reassigned lease.
				if mac, err := probe(); err != nil {
					log.Printf("Target %s traffic reappeared but MAC check failed: %v", target, err)
				} else if len(mac) > 0 {
					gotMAC := strings.ToLower(mac.String())
					if expectedMAC != "" && gotMAC != expectedMAC {
						tripMismatch(gotMAC)
						continue
					}
					if expectedMAC == "" {
						engine.UpdateTargetMAC(mac)
						expectedMAC = gotMAC
					}
				}
				closeResolver()
				engine.Resume()
				stats.ReportTargetBack(target)
				failures = 0
				continue
			}
			if time.Since(lastProbe) < cfg.ProbeInterval {
				continue
			}
			mac, err := probe()
			if err != nil {
				continue
			}
			if len(mac) > 0 {
				gotMAC := strings.ToLower(mac.String())
				if expectedMAC != "" && gotMAC != expectedMAC {
					tripMismatch(gotMAC)
					continue
				}
				if expectedMAC == "" {
					engine.UpdateTargetMAC(mac)
					expectedMAC = gotMAC
				}
			}
			closeResolver()
			engine.Resume()
			stats.ReportTargetBack(target)
			failures = 0
		}
	}
}
