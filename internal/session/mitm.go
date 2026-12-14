package session

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/spoofer"
	"gonetwatch/internal/supervisor"
)

// MITM owns an active ARP/NDP spoofer and kernel IP-forwarding state for a
// capture session. Call Close when the session finishes to restore ARP/NDP
// mappings and kernel forwarding settings in the proper order.
type MITM struct {
	Target  string
	Gateway string
	Engine  *spoofer.Engine
	forward *spoofer.ForwardingState
	cfg     supervisor.Config
	quiet   bool
}

// StartMITM initializes the spoofer, enables kernel IP forwarding, and starts
// ARP/NDP poisoning. Any partial setup is rolled back on error.
func StartMITM(iface, target, gateway string, cfg supervisor.Config, quiet bool) (*MITM, error) {
	if cfg.TargetTimeout <= 0 {
		cfg.TargetTimeout = supervisor.DefaultTargetTimeout
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = supervisor.DefaultProbeInterval
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = supervisor.DefaultProbeTimeout
	}
	if cfg.MinProbeFailures <= 0 {
		cfg.MinProbeFailures = supervisor.DefaultMinProbeFailures
	}
	if !quiet {
		fmt.Println("Starting MITM setup...")
	}
	engine, err := spoofer.NewEngine(target, gateway, iface)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize spoofer (MITM requires root): %w", err)
	}
	fw, err := spoofer.EnableForwarding(iface, engine.IPv6Active())
	if err != nil {
		return nil, fmt.Errorf("MITM requires root (run with sudo), and IP forwarding must be enabled: %w", err)
	}
	if err := engine.Start(); err != nil {
		fw.Restore()
		return nil, fmt.Errorf("failed to start spoofer: %w", err)
	}
	captureFilter := mitmCaptureFilter(engine.HostMAC.String(), target, engine.GetTargetMAC().String(), engine.IPv6Active())
	if quiet {
		slog.Info("mitm active", "interface", iface, "target", target, "gateway", gateway, "filter", captureFilter)
	} else {
		fmt.Printf("MITM Active. Filter: %s\n", captureFilter)
	}
	return &MITM{
		Target:  target,
		Gateway: gateway,
		Engine:  engine,
		forward: fw,
		cfg:     cfg,
		quiet:   quiet,
	}, nil
}

// mitmCaptureFilter builds a BPF filter that drops host-sourced frames (to
// avoid double-counting forwarded packets) and scopes capture to the target so
// unrelated LAN multicast/broadcast chatter and the monitoring host's own
// traffic do not pollute MITM sessions on busy public networks.
//
// When IPv6 NDP spoofing is active, unicast IPv6 frames delivered to HostMAC
// are also admitted because target IPv6 downlink carries the gateway's source
// MAC and a rotating target IPv6 address; session.Run then filters those by the
// target's learned IPv6 set.
func mitmCaptureFilter(hostMAC, targetIP, targetMAC string, ipv6 bool) string {
	hostMAC = strings.TrimSpace(hostMAC)
	targetIP = strings.TrimSpace(targetIP)
	targetMAC = strings.TrimSpace(targetMAC)
	base := fmt.Sprintf("not ether src %s", hostMAC)
	var scope []string
	if targetIP != "" {
		scope = append(scope, "host "+targetIP)
	}
	if targetMAC != "" {
		scope = append(scope, "ether host "+targetMAC)
	}
	if ipv6 && hostMAC != "" {
		scope = append(scope, fmt.Sprintf("(ip6 and ether dst %s)", hostMAC))
	}
	if len(scope) == 0 {
		return base
	}
	if len(scope) == 1 {
		return base + " and " + scope[0]
	}
	return base + " and (" + strings.Join(scope, " or ") + ")"
}

// Apply configures m to capture and supervise the MITM target.
func (s *MITM) Apply(m *Monitor) {
	if s == nil || s.Engine == nil {
		return
	}
	targetMAC := s.Engine.GetTargetMAC().String()
	m.Filter = mitmCaptureFilter(s.Engine.HostMAC.String(), s.Target, targetMAC, s.Engine.IPv6Active())
	m.Target = s.Target
	m.TargetMAC = targetMAC
	m.ObserveTargetIPv6 = func(ip string) { s.Engine.ObserveTargetIPv6(ip) }
	m.OnStart = func(ctx context.Context, stats *analysis.TrafficStats) {
		go supervisor.Run(ctx, m.Interface, s.Target, s.Engine, stats, s.cfg)
	}
}

// IsPaused reports whether target-liveness supervision has paused spoofing.
func (s *MITM) IsPaused() bool {
	return s != nil && s.Engine != nil && s.Engine.IsPaused()
}

// IPv6Status reports whether IPv6 NDP spoofing is active and how many target
// IPv6 addresses have been learned.
func (s *MITM) IPv6Status() (bool, int) {
	if s == nil || s.Engine == nil {
		return false, 0
	}
	return s.Engine.IPv6Active(), s.Engine.TargetIPv6Count()
}

// TargetTimeout returns the configured silence duration before liveness probes.
func (s *MITM) TargetTimeout() time.Duration {
	if s == nil || s.cfg.TargetTimeout <= 0 {
		return supervisor.DefaultTargetTimeout
	}
	return s.cfg.TargetTimeout
}

// Close stops spoofing first (sending corrective ARP/NDP packets while
// forwarding is still enabled) and then restores original kernel forwarding.
func (s *MITM) Close() {
	if s == nil {
		return
	}
	if s.Engine != nil {
		if !s.quiet {
			fmt.Println("Stopping Spoofer...")
		}
		s.Engine.Stop()
		s.Engine = nil
	}
	if s.forward != nil {
		if !s.quiet {
			fmt.Println("Restoring forwarding settings...")
		}
		s.forward.Restore()
		s.forward = nil
	}
}
