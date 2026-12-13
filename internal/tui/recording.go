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
)

func (a *launcher) startRecording() tea.Cmd {
	_, err := a.rec.length()
	if err == nil {
		err = a.live.settings.Options.Validate()
	}
	if a.live.devices[a.rec.iface].name == "" {
		err = errors.New("no capture interface available")
	}
	if a.rec.export && a.rec.dir == "" {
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
	s := a.live.settings
	s.Interface = a.live.devices[a.rec.iface].name
	s.MITM = false
	s.Storage.Enabled = true
	if a.rec.export {
		s.Reporting.Format, s.Reporting.Directory = a.rec.format, a.rec.dir
	}
	var id int64
	m := session.Monitor{Options: s.Options, Interface: s.Interface, DB: path, Duration: duration, Export: a.rec.export}
	m.Started = func(sessionID int64) { id = sessionID }
	m.Display = func(ctx context.Context, stats *analysis.TrafficStats) (bool, error) {
		d := NewAnalysisModel(stats, s.Interface, "", 0)
		d.ApplySettings(s)
		p := tea.NewProgram(recording{dash: d, id: id, duration: duration}, tea.WithAltScreen(), tea.WithContext(ctx), tea.WithoutSignalHandler())
		_, err := p.Run()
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
	lines := []string{split(accent.Bold(true).Render(fmt.Sprintf("GoNetWatch · #%d", r.id)), good.Render("● RECORDING"), w), rule(w), split(clean(d.interfaceName), clock(elapsed), w)}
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
	}
	lines = append(lines, fmt.Sprintf("↓ %s   ↑ %s", humanBytes(download), humanBytes(upload)), fmt.Sprintf("%d packets · %s", s.GetTotalPackets(), humanBytes(s.GetTotalDataTransferred())), fmt.Sprintf("Parse errors %d · Drops %d", parse, drops), health)
	return frame(lines, "d Dashboard    s Stop and save", w, d.width, d.height)
}
