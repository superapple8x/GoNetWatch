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
	// Probe resolves the target MAC. When nil, Run uses a lazily-opened reusable
	// spoofer.ARPResolver for the duration of suspect/offline episodes.
	Probe ProbeFunc
}

// DefaultConfig returns sane defaults.
func DefaultConfig() Config {
	return Config{
		TargetTimeout:    DefaultTargetTimeout,
		ProbeInterval:    DefaultProbeInterval,
		ProbeTimeout:     DefaultProbeTimeout,
		TickInterval:     DefaultTickInterval,
		MinProbeFailures: DefaultMinProbeFailures,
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
				if _, err := probe(); err != nil {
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
				} else {
					failures = 0
					closeResolver()
				}
				continue
			}

			// Paused path: fast passive resume, throttled active resume.
			if idle < cfg.TargetTimeout {
				// Traffic is ground truth for "online". Refresh the MAC
				// opportunistically in case the target returned with a
				// new NIC; resume regardless of the probe outcome.
				if mac, err := probe(); err != nil {
					log.Printf("Target %s traffic reappeared but MAC refresh failed: %v", target, err)
				} else if mac != nil {
					engine.UpdateTargetMAC(mac)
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
			if mac != nil {
				engine.UpdateTargetMAC(mac)
			}
			closeResolver()
			engine.Resume()
			stats.ReportTargetBack(target)
			failures = 0
		}
	}
}
