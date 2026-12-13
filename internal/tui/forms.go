package tui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gonetwatch/internal/reporting"
	"gonetwatch/internal/storage"
)

var formats = []string{"html", "json", "csv"}
var durations = []string{"1m", "5m", "15m", "30m", "1h", "6h", "24h", "Custom", "Until stopped"}
var categories = []string{"Monitoring", "Dashboard", "Storage", "Alerts", "Reporting", "About"}

type recordForm struct {
	iface, duration     int
	custom, dir, format string
	export              bool
}

func (r recordForm) length() (time.Duration, error) {
	v := durations[r.duration]
	if v == "Until stopped" {
		return 0, nil
	}
	if v == "Custom" {
		v = r.custom
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, errors.New("enter a positive duration, e.g. 1h30m")
	}
	return d, nil
}

type exportForm struct {
	id                int64
	index             int
	format, dir, name string
}

func (e *exportForm) selectID(list []storage.Summary, id int64) {
	e.index, e.id = 0, 0
	if len(list) == 0 {
		return
	}
	for i, s := range list {
		if s.ID == id {
			e.index = i
			break
		}
	}
	e.id = list[e.index].ID
}

type choice struct {
	label, value string
	step         func(int)
	apply        func(string) error
}

func options[T comparable](label string, p *T, values []T) choice {
	return choice{label: label, value: fmt.Sprint(*p), step: func(d int) { *p = values[cycle(slices.Index(values, *p), d, len(values))] }}
}
func toggle(label string, p *bool) choice {
	return choice{label: label, value: yesNo(*p), step: func(int) { *p = !*p }}
}
func number(label string, p *int) choice {
	return choice{label: label, value: strconv.Itoa(*p), step: func(d int) { *p = max(1, *p+d) }, apply: func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return errors.New("enter a positive integer")
		}
		*p = n
		return nil
	}}
}
func input(label string, p *string) choice {
	return choice{label: label, value: *p, apply: func(v string) error { *p = v; return nil }}
}
func (a *launcher) form() []choice {
	devices := a.live.devices
	switch a.tab {
	case recordPage:
		r := &a.rec
		rows := []choice{
			{label: "Network interface", value: devices[r.iface].name, step: func(d int) { r.iface = cycle(r.iface, d, len(devices)) }},
			{label: "Duration", value: durations[r.duration], step: func(d int) { r.duration = cycle(r.duration, d, len(durations)) }},
		}
		if durations[r.duration] == "Custom" {
			rows = append(rows, input("Custom duration", &r.custom))
		}
		rows = append(rows, toggle("Export on finish", &r.export))
		if r.export {
			rows = append(rows, options("Export format", &r.format, formats), input("Output directory", &r.dir))
		}
		return rows
	case exportPage:
		e := &a.export
		list := a.history.all
		if len(list) == 0 {
			return nil
		}
		s := list[e.index]
		return []choice{
			{label: "Session", value: fmt.Sprintf("#%d · %s · %s", s.ID, s.Interface, s.Start.Local().Format("Jan 02 15:04")), step: func(d int) { e.index = cycle(e.index, d, len(list)); e.id = list[e.index].ID }},
			options("Format", &e.format, formats), input("Output directory", &e.dir), input("Filename", &e.name),
		}
	default:
		p := &a.prefs
		rows := []choice{{label: "Category", value: categories[a.category], step: func(d int) { a.category = cycle(a.category, d, len(categories)) }}}
		switch a.category {
		case 0:
			names := make([]string, len(devices))
			for i, d := range devices {
				names[i] = d.name
			}
			rows = append(rows, options("Default interface", &p.Interface, names), toggle("Save session history", &p.Storage.Enabled))
		case 1:
			rows = append(rows, options("Refresh (ms)", &p.RefreshMS, refreshOptions), toggle("Raw graph by default", &p.RawGraph))
		case 2:
			rows = append(rows, input("Database path", &p.Storage.Path), number("Retention (days)", &p.Storage.RetentionDays), number("Flush interval (s)", &p.Storage.FlushSeconds))
		case 3:
			rows = append(rows, toggle("Adaptive baseline", &p.Alerts.Adaptive), number("Source limit (pps)", &p.Alerts.Source), number("Broadcasts per sec", &p.Alerts.Broadcast), number("Baseline (s)", &p.Alerts.Baseline), number("Cooldown (s)", &p.Alerts.Cooldown))
		case 4:
			rows = append(rows, options("Report on exit", &p.Report, reportOptions), options("Default format", &p.Reporting.Format, formats), input("Output directory", &p.Reporting.Directory))
		}
		return rows
	}
}

func (a *launcher) formKey(k string) tea.Cmd {
	if a.tab == exportPage && k == "r" {
		return a.refreshList()
	}
	rows := a.form()
	if len(rows) == 0 {
		return nil
	}
	i := &a.fields[a.tab]
	*i = min(*i, len(rows)-1)
	c := rows[*i]
	switch k {
	case "down", "up":
		step := 1
		if k == "up" {
			step = -1
		}
		*i = cycle(*i, step, len(rows))
	case "left", "right", " ":
		if c.step != nil {
			d := 1
			if k == "left" {
				d = -1
			}
			c.step(d)
		}
	case "e", "enter":
		if c.apply != nil && (k == "e" || c.step == nil) {
			a.editor = &editor{c.label, c.value, c.apply}
			return nil
		}
		if k != "enter" {
			return nil
		}
		switch a.tab {
		case settingsPage:
			if *i == 0 && len(rows) > 1 {
				*i = 1
				return nil
			}
			return a.savePreferences(false)
		case recordPage:
			return a.startRecording()
		case exportPage:
			return a.startExport()
		}
	case "esc":
		*i = 0
	}
	return nil
}

func (a *launcher) startExport() tea.Cmd {
	e := a.export
	if e.id == 0 {
		return nil
	}
	path, err := a.database()
	if err != nil {
		a.message("", err)
		return nil
	}
	if e.dir == "" {
		a.message("", errors.New("choose an output directory"))
		return nil
	}
	if e.name != "" && (filepath.Base(e.name) != e.name || e.name == "." || e.name == "..") {
		a.message("", errors.New("filename must not include a directory"))
		return nil
	}
	a.busy = "Exporting…"
	return func() tea.Msg {
		db, err := storage.Open(path, false)
		if err != nil {
			return result{err: err}
		}
		s, err := db.Load(e.id)
		db.Close()
		if err != nil {
			return result{err: err}
		}
		out := ""
		if e.name != "" {
			if err = os.MkdirAll(e.dir, 0700); err != nil {
				return result{err: err}
			}
			name := e.name
			if !strings.HasSuffix(name, "."+e.format) {
				name += "." + e.format
			}
			out = filepath.Join(e.dir, name)
		}
		saved, err := reporting.Save(s, e.format, e.dir, out)
		return result{saved: saved, err: err}
	}
}
