package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gonetwatch/internal/analysis"
	"gonetwatch/internal/reporting"
	"gonetwatch/internal/session"
	"gonetwatch/internal/storage"
	"gonetwatch/internal/supervisor"
)

type mitmSession interface {
	Apply(*session.Monitor)
	IsPaused() bool
	IPv6Status() (bool, int)
	TargetTimeout() time.Duration
	Close()
}

// Hooks kept as variables so recording tests never need root, pcap or a TTY.
var (
	startMITMSession = func(iface, target, gateway string, cfg supervisor.Config, quiet bool) (mitmSession, error) {
		return session.StartMITM(iface, target, gateway, cfg, quiet)
	}
	runRecordingProgram = func(ctx context.Context, model recording) error {
		_, err := tea.NewProgram(model, tea.WithAltScreen(), tea.WithContext(ctx), tea.WithoutSignalHandler()).Run()
		return err
	}
)

func (a *launcher) startRecording() tea.Cmd {
	_, err := a.rec.length()
	if err == nil {
		err = a.live.settings.Options.Validate()
	}
	s := a.rec.settings(a.live.devices, a.live.settings)
	if err == nil && s.Interface == "" {
		err = errors.New("no capture interface available")
	}
	if err == nil {
		err = s.validate()
	}
	if err == nil && a.rec.export && a.rec.dir == "" {
		err = errors.New("choose an output directory")
	}
	if err != nil {
		a.message("", err)
		return nil
	}
	a.launch = true
	return tea.Quit
}

func (a *launcher) runRecording(ctx context.Context) {
	path, err := a.database()
	if err != nil {
		a.message("", err)
		return
	}
	duration, err := a.rec.length()
	if err != nil {
		a.message("", err)
		return
	}
	s := a.rec.settings(a.live.devices, a.live.settings)
	if err := s.validate(); err != nil {
		a.message("", err)
		return
	}
	var id int64
	m := session.Monitor{Options: s.Options, Interface: s.Interface, DB: path, Duration: duration, Export: a.rec.export}
	var mitm mitmSession
	var targetTimeout time.Duration
	if s.MITM {
		mitm, err = startMITMSession(s.Interface, s.Target, s.Gateway, supervisor.DefaultConfig(), false)
		if err != nil {
			a.message("", err)
			return
		}
		defer mitm.Close()
		mitm.Apply(&m)
		targetTimeout = mitm.TargetTimeout()
	}
	m.Started = func(sessionID int64) { id = sessionID }
	m.Display = func(ctx context.Context, stats *analysis.TrafficStats) (bool, error) {
		d := NewAnalysisModel(stats, s.Interface, m.Target, targetTimeout)
		d.ApplySettings(s)
		if mitm != nil {
			d.SetPauseChecker(mitm.IsPaused)
			d.SetIPv6Status(mitm.IPv6Status)
		}
		err := runRecordingProgram(ctx, recording{dash: d, id: id, duration: duration})
		if ctx.Err() != nil {
			return false, nil
		}
		return false, err
	}
	snap, err := session.Run(ctx, m)
	if err != nil {
		a.message("", err)
		return
	}
	a.message("Recording saved", nil)
	if snap != nil {
		a.completed = &snap.Summary
		out, err := reporting.Save(*snap, a.rec.format, a.rec.dir, "")
		a.message("Report saved: "+out, err)
		return
	}
	db, err := storage.Open(path, false)
	if err != nil {
		a.message("", err)
		return
	}
	defer db.Close()
	list, err := db.List(time.Unix(0, 0))
	if err != nil {
		a.message("", err)
		return
	}
	for i := range list {
		if list[i].ID == id {
			a.completed = &list[i]
			break
		}
	}
}

func (a *launcher) completionKey(k string) tea.Cmd {
	id := a.completed.ID
	a.message("", nil)
	switch k {
	case "1", "enter":
		a.completed = nil
		a.tab = historyPage
		a.history = browser{}
		return a.openReview(id)
	case "2", "e":
		a.completed = nil
		return a.exportSession(id)
	case "3", "esc":
		a.completed = nil
	case "4":
		a.completed = nil
		return a.switchTab(livePage)
	case "q":
		return tea.Quit
	}
	return nil
}

type recording struct {
	dash     AnalysisModel
	id       int64
	duration time.Duration
	show     bool
}

func (r recording) Init() tea.Cmd { return r.dash.Init() }
func (r recording) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if key, ok := msg.(tea.KeyMsg); ok {
		k := key.String()
		if k == "ctrl+c" {
			return r, tea.Quit
		}
		if !r.show {
			switch k {
			case "s", "q":
				return r, tea.Quit
			case "d":
				r.show = true
				r.dash.refresh()
			}
			return r, nil
		}
		if !r.dash.filtering && r.dash.overlay == "" && (k == "esc" || k == "q") {
			r.show = false
			return r, nil
		}
	}
	if _, ok := msg.(TickMsg); ok && !r.show {
		return r, r.dash.tickCmd()
	}
	next, cmd := r.dash.Update(msg)
	r.dash = next.(AnalysisModel)
	return r, cmd
}
func (r recording) View() string {
	if r.show {
		r.dash.recording = true
		return r.dash.View()
	}
	d := r.dash
	if d.width < 38 || d.height < 11 {
		return "Recording · s Stop and save"
	}
	s := d.stats
	w := min(76, d.width-6)
	elapsed := time.Since(s.GetStartTime())
	download, upload := s.DirectionTotals()
	parse, drops := s.LossCounts()
	iface := clean(d.interfaceName)
	asymmetric := false
	if d.mitmTarget != "" {
		timeout := d.targetTimeout
		if timeout <= 0 {
			timeout = supervisor.DefaultTargetTimeout
		}
		status := good.Render("online")
		if d.isPaused != nil && d.isPaused() {
			status = critical.Render("OFFLINE")
		} else if s.GetIdleDuration(d.mitmTarget) >= timeout {
			status = warning.Render("quiet")
		} else if analysis.IsAsymmetricMITM(upload, download) {
			asymmetric = true
			status = warning.Render("1-way (0 B down)")
		}
		iface += " · MITM " + clean(d.mitmTarget) + " (" + status + ")"
	}
	lines := []string{split(accent.Bold(true).Render(fmt.Sprintf("GoNetWatch · #%d", r.id)), good.Render("● RECORDING"), w), rule(w), split(iface, clock(elapsed), w)}
	if r.duration > 0 {
		p := min(1.0, float64(elapsed)/float64(r.duration))
		n := int(float64(w-9) * p)
		lines = append(lines, down.Render(strings.Repeat("━", n))+grid.Render(strings.Repeat("─", w-9-n))+fmt.Sprintf(" %6.1f%%", 100*p), "Remaining "+clock(max(0, r.duration-elapsed)))
	} else {
		lines = append(lines, "Until manually stopped")
	}
	health := "Recording history"
	if s.HistoryIncomplete.Load() {
		health = critical.Render("History incomplete")
	} else if asymmetric {
		health = warning.Render("One-way MITM: 0 B downlink (gateway ARP may be rejected)")
	}
	lines = append(lines, fmt.Sprintf("↓ %s   ↑ %s", humanBytes(download), humanBytes(upload)), fmt.Sprintf("%d packets · %s", s.GetTotalPackets(), humanBytes(s.GetTotalDataTransferred())), fmt.Sprintf("Parse errors %d · Drops %d", parse, drops), health)
	return frame(lines, "d Dashboard    s Stop and save", w, d.width, d.height)
}
