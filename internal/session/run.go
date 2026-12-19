// Package session runs the same capture and recording lifecycle with or without a UI.
package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/config"
	"gonetwatch/internal/models"
	"gonetwatch/internal/storage"
	"gonetwatch/internal/tshark"
)

type Monitor struct {
	// Started receives the committed session ID before Display starts.
	Started                       func(int64)
	Interface, Filter, Target, DB string
	Options                       config.Options
	Duration                      time.Duration
	Display                       func(context.Context, *analysis.TrafficStats) (bool, error)
	Export                        bool

	// TargetMAC (lowercase) enables IPv6 target-address learning in MITM mode.
	// Every on-link IPv6 source observed from this MAC that ObserveTargetIPv6
	// accepts is added to TrafficStats as a local IP so the gateway can be poisoned.
	TargetMAC         string
	ObserveTargetIPv6 func(ip string) bool

	// OnStart runs after capture state and session context are created,
	// before packet capture and Display begin (e.g. target liveness supervisor).
	OnStart func(context.Context, *analysis.TrafficStats)
}

func localIPs(target string) []string {
	if target = strings.TrimSpace(target); target != "" {
		if ip := net.ParseIP(target); ip != nil {
			target = ip.String()
		}
		return []string{target}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		slog.Warn("local traffic directions unavailable", "error", err)
	}
	var local []string
	for _, addr := range addrs {
		if ip, _, err := net.ParseCIDR(addr.String()); err == nil {
			local = append(local, ip.String())
		}
	}
	return local
}

func localSubnets(iface string) []netip.Prefix {
	var addrs []net.Addr
	if iface != "" && iface != "any" {
		if ifi, err := net.InterfaceByName(iface); err == nil {
			addrs, _ = ifi.Addrs()
		}
	}
	if len(addrs) == 0 {
		addrs, _ = net.InterfaceAddrs()
	}
	prefixes := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || p.Addr().IsLoopback() {
			continue
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes
}

func Run(parent context.Context, m Monitor) (*storage.Snapshot, error) {
	if m.Display != nil {
		// Suppress standard log/slog output while an interactive alt-screen TUI
		// owns the terminal; any raw write to stderr scrolls the screen and
		// breaks Bubble Tea's line-diff renderer.
		prevSlog := slog.Default()
		prevLog := log.Writer()
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
		log.SetOutput(io.Discard)
		defer func() {
			// Restore slog before log because slog.SetDefault also updates the
			// standard log package's default output writer.
			slog.SetDefault(prevSlog)
			log.SetOutput(prevLog)
		}()
	}
	var err error
	if err = m.Options.Validate(); err != nil {
		return nil, err
	}
	var store *storage.Store
	retention := time.Duration(m.Options.Storage.RetentionDays) * 24 * time.Hour
	if m.Options.Storage.Enabled {
		store, err = storage.Open(m.DB, true)
		if err != nil {
			return nil, err
		}
		defer store.Close()
		if err = store.Prune(time.Now().Add(-retention)); err != nil {
			return nil, err
		}
	}
	stats := analysis.NewWithConfig(m.Options.Detector())
	stats.EnableDNS()
	stats.EnableDNSHistory()
	stats.EnableFingerprints(localSubnets(m.Interface))
	capture := tshark.CaptureWithFingerprints
	stats.SetLocalIPs(localIPs(m.Target))
	if m.Target != "" {
		stats.ScopeTrafficToTarget(m.TargetMAC)
		stats.ScopeDNSToLocalIPs()
		stats.ScopeFingerprintsToTarget(m.TargetMAC)
	}
	stats.EnableHistory()
	r := recorder{store: store, stats: stats, meta: storage.Summary{Interface: m.Interface, Target: m.Target, Start: stats.GetStartTime().UTC(), Options: m.Options}}
	if store != nil {
		if err = store.Start(&r.meta); err != nil {
			stats.Close()
			return nil, err
		}
	}
	if m.Started != nil {
		m.Started(r.meta.ID)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if m.Duration > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, m.Duration)
		defer stop()
	}
	if m.Display == nil {
		if m.Target != "" {
			slog.Info("monitor started", "interface", m.Interface, "target", m.Target, "session", r.meta.ID)
		} else {
			slog.Info("monitor started", "interface", m.Interface, "session", r.meta.ID)
		}
	}
	if m.OnStart != nil {
		m.OnStart(ctx, stats)
	}
	type outcome struct {
		end    time.Time
		failed bool
	}
	finish := make(chan outcome)
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		ticker := time.NewTicker(time.Duration(m.Options.Storage.FlushSeconds) * time.Second)
		defer ticker.Stop()
		var dnsTick <-chan time.Time
		if m.Options.Alerts.DNS.Enabled {
			dnsTimer := time.NewTicker(time.Second)
			defer dnsTimer.Stop()
			dnsTick = dnsTimer.C
		}
		nextPrune := time.Now().Add(time.Hour)
		for {
			select {
			case result := <-finish:
				if result.failed {
					r.meta.Status = "failed"
				}
				r.flush(result.end, true)
				return
			case now := <-dnsTick:
				stats.CheckDNSAlerts(now)
			case now := <-ticker.C:
				r.flush(now, false)
				if store != nil && now.After(nextPrune) {
					if err := store.Prune(now.Add(-retention)); err != nil {
						r.fail(err)
					}
					nextPrune = now.Add(time.Hour)
				}
			}
		}
	}()
	accept := stats.ProcessPacket
	if targetMAC := strings.ToLower(strings.TrimSpace(m.TargetMAC)); targetMAC != "" {
		var onLinkV6 []netip.Prefix
		if m.ObserveTargetIPv6 == nil {
			for _, p := range localSubnets(m.Interface) {
				if p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().IsGlobalUnicast() && p.Bits() > 0 {
					onLinkV6 = append(onLinkV6, p)
				}
			}
		}
		learnedIP6 := make(map[string]struct{}, 16)
		accept = func(pkt models.PacketData) {
			// MAC, not IP, identifies the target: Android cycles privacy
			// addresses and may source DNS/QUIC from a different IPv6 than the
			// stream. Validate via ObserveTargetIPv6 (or interface on-link
			// prefixes) before adding to TrafficStats so an off-link spoofed
			// IPv6 cannot poison the gateway or pollute local traffic stats.
			if pkt.SrcMAC == targetMAC && strings.Contains(pkt.SrcIP, ":") {
				if _, seen := learnedIP6[pkt.SrcIP]; !seen {
					accepted := false
					if m.ObserveTargetIPv6 != nil {
						accepted = m.ObserveTargetIPv6(pkt.SrcIP)
					} else if addr, err := netip.ParseAddr(strings.TrimSpace(pkt.SrcIP)); err == nil && addr.Is6() && !addr.Is4In6() {
						addr = addr.WithZone("")
						if addr.IsLinkLocalUnicast() {
							accepted = true
						} else if addr.IsGlobalUnicast() {
							for _, p := range onLinkV6 {
								if p.Contains(addr) {
									accepted = true
									break
								}
							}
						}
					}
					if accepted {
						stats.AddLocalIP(pkt.SrcIP)
						learnedIP6[pkt.SrcIP] = struct{}{}
					}
				}
			}
			stats.ProcessPacket(pkt)
		}
	}
	done := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("capture panic: %v", r)
			}
			cancel()
			done <- err
		}()
		err = capture(ctx, m.Interface, m.Filter, accept, stats.RecordParseError)
	}()
	save := m.Export
	var uiErr error
	if m.Display != nil {
		requested, err := m.Display(ctx, stats)
		save = save || requested
		uiErr = err
		cancel()
	}
	captureErr := <-done
	end := time.Now()
	stats.CloseAt(end)
	err = errors.Join(uiErr, captureErr)
	finish <- outcome{end, err != nil}
	<-flushed
	if m.Display == nil {
		slog.Info("monitor stopped", "session", r.meta.ID, "packets", r.meta.Packets, "status", r.meta.Status, "incomplete", r.meta.Incomplete)
	}
	if err = errors.Join(err, r.failure); err != nil || !save {
		return nil, err
	}
	snap := storage.Snapshot{Summary: r.meta, Intervals: r.recent, Alerts: stats.GetAllAlerts()}
	if store != nil {
		snap, err = store.Load(r.meta.ID)
		if err != nil {
			return nil, err
		}
	} else {
		fp := stats.FingerprintSnapshot(end)
		if fp.Devices != nil {
			snap.Devices = fp.Devices
			snap.DevicesMeta = &analysis.FingerprintMeta{
				Partial: fp.Partial,
				Skipped: fp.Skipped,
				IPOnly:  fp.IPOnly,
			}
		}
	}
	if m.Display != nil {
		snap.Domains = stats.GetAllDomains()
		snap.Talkers = stats.GetTopTalkers(10)
		snap.Ports = stats.GetTopPorts(10)
	}
	return &snap, nil
}

type recorder struct {
	stats   *analysis.TrafficStats
	store   *storage.Store
	meta    storage.Summary
	written int64
	failure error
	recent  []analysis.Interval
}

func (r *recorder) fail(err error) {
	if r.failure == nil {
		r.failure = fmt.Errorf("history: %w", err)
		slog.Error("history incomplete; continuing capture", "error", err)
	}
	r.stats.HistoryIncomplete.Store(true)
}

func (r *recorder) flush(end time.Time, final bool) {
	b := r.stats.Drain(end, final)
	m := &r.meta
	m.End = end.UTC()
	m.Bytes = r.stats.GetTotalDataTransferred()
	m.Packets = r.stats.GetTotalPackets()
	m.ParseErrors, m.AnalysisDrops = r.stats.LossCounts()
	m.Protocols = r.stats.GetProtocolStats()
	m.UnplacedPackets = b.Unplaced
	m.Incomplete = r.stats.HistoryIncomplete.Load()
	// On a live checkpoint the most recent second and the partial interval
	// are still open. Only missing *closed* rows represent a recording gap.
	span := end.Sub(m.Start)
	expected := max(0, int64(span/time.Second)-1)
	if final {
		if m.Status != "failed" {
			m.Status = "complete"
		}
		expected = int64((span + time.Second - 1) / time.Second)
	}
	m.MissingIntervals = max(0, expected-r.written-int64(len(b.Rows)))
	m.Incomplete = m.Incomplete || m.MissingIntervals != 0
	if r.store == nil {
		r.recent = append(r.recent, b.Rows...)
		r.written += int64(len(b.Rows))
		if len(r.recent) > 300 {
			r.recent = r.recent[len(r.recent)-300:]
			m.MissingIntervals += r.written - 300
			m.Incomplete = true
		}
		return
	}
	if err := r.store.Save(*m, b); err != nil {
		r.fail(err)
		m.Incomplete = true
		if final {
			m.MissingIntervals += int64(len(b.Rows))
			// Preserve the session outcome even if the sample batch failed.
			if err := r.store.Save(*m, analysis.Batch{}); err != nil {
				slog.Error("cannot finalize session", "error", err)
			}
		}
		return
	}
	r.written += int64(len(b.Rows))
}
