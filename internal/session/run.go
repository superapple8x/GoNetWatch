// Package session runs the same capture and recording lifecycle with or without a UI.
package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"gonetwatch/internal/analysis"
	"gonetwatch/internal/config"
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

func Run(parent context.Context, m Monitor) (*storage.Snapshot, error) {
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
	stats.SetLocalIPs(localIPs(m.Target))
	stats.EnableHistory()
	r := recorder{store: store, stats: stats, meta: storage.Summary{Interface: m.Interface, Start: stats.GetStartTime().UTC(), Options: m.Options}}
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
		slog.Info("monitor started", "interface", m.Interface, "session", r.meta.ID)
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
		nextPrune := time.Now().Add(time.Hour)
		for {
			select {
			case result := <-finish:
				if result.failed {
					r.meta.Status = "failed"
				}
				r.flush(result.end, true)
				return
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
	done := make(chan error, 1)
	go func() {
		err := tshark.Capture(ctx, m.Interface, m.Filter, stats.ProcessPacket, stats.RecordParseError)
		cancel()
		done <- err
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
	stats.Close()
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
