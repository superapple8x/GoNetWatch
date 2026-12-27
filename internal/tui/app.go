package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gonetwatch/internal/discovery"
	"gonetwatch/internal/storage"
)

// isRoot is a hook so tests can verify root/non-root MITM hints deterministically.
var isRoot = func() bool { return os.Geteuid() == 0 }

const (
	livePage = iota
	recordPage
	historyPage
	exportPage
	settingsPage
)

// Each tab keeps its own selection and draft. Capture takes over the terminal
// only after the launcher has restored it; the same launcher resumes afterwards.
type launcher struct {
	width, height, tab      int
	path, override          string
	setupOnly, launch, help bool
	live                    liveConfig
	prefs                   Settings
	category                int
	fields                  [5]int
	mitm                    mitmState
	rec                     recordForm
	export                  exportForm
	history                 browser
	review                  *reviewModel
	dnsPin                  *dnsBaseline
	editor                  *editor
	notice, busy            string
	listRequest             int
	loadingList             bool
	failed                  bool
	completed               *storage.Summary
}

func newLauncher(devices []device, s Settings) *launcher {
	if len(devices) == 0 {
		devices = []device{{detail: "No capture interfaces available"}}
	}
	live := newLiveConfig(devices, s)
	a := &launcher{
		live:  live,
		prefs: live.settings,
		mitm:  mitmState{hostsByIface: make(map[string][]discovery.Host)},
	}
	a.rec.iface = live.index
	a.rec.mitm = s.MITM
	a.rec.duration = 3
	a.rec.custom = "30m"
	a.rec.format, a.export.format = s.Reporting.Format, s.Reporting.Format
	a.rec.dir, a.export.dir = s.Reporting.Directory, s.Reporting.Directory
	if s.MITM {
		a.autoFillGateway(live.settings.Interface)
	}
	return a
}

func Startup(ctx context.Context, setupOnly bool, db string, live func(Settings) error) error {
	path, err := settingsPath()
	if err != nil {
		return err
	}
	s, loadErr := loadSettings(path)
	devices, deviceErr := localDevices()
	a := newLauncher(devices, s)
	a.path, a.override, a.setupOnly = path, db, setupOnly
	if setupOnly {
		a.tab = settingsPage
	}
	a.message("", errors.Join(loadErr, deviceErr))
	for ctx.Err() == nil {
		a.launch = false
		_, err = tea.NewProgram(a, tea.WithAltScreen(), tea.WithContext(ctx), tea.WithoutSignalHandler()).Run()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil || !a.launch {
			return err
		}
		if a.tab == recordPage {
			a.runRecording(ctx)
		} else {
			settings := a.live.settings
			if db != "" {
				settings.Storage.Path = db
			}
			a.message("Monitoring stopped", live(settings))
		}
	}
	return nil
}

func (a *launcher) Init() tea.Cmd { return nil }

func (a *launcher) message(success string, err error) {
	a.failed = err != nil
	a.notice = success
	if err != nil {
		a.notice = err.Error()
	}
}

func (a *launcher) database() (string, error) {
	if a.override != "" {
		return a.override, nil
	}
	return a.live.settings.Database()
}

type result struct {
	request  int
	err      error
	list     []storage.Summary
	snapshot *storage.Snapshot
	saved    string
	deleted  int64
}

func (a *launcher) refreshList() tea.Cmd {
	path, err := a.database()
	if err != nil {
		a.message("", err)
		return nil
	}
	a.listRequest++
	request := a.listRequest
	a.loadingList = true
	a.busy = "Reading history…"
	return func() tea.Msg {
		db, err := storage.Open(path, false)
		if errors.Is(err, os.ErrNotExist) {
			return result{request: request}
		}
		if err != nil {
			return result{request: request, err: err}
		}
		defer db.Close()
		list, err := db.List(time.Unix(0, 0))
		return result{request: request, list: list, err: err}
	}
}

func (a *launcher) finish(r result) tea.Cmd {
	if r.request != 0 && a.listRequest != r.request {
		return nil
	}
	a.loadingList = false
	a.busy = ""
	switch {
	case r.err != nil:
		if r.request != 0 {
			a.history.all = nil
			a.history.filter()
			a.export.selectID(nil, 0)
		}
		a.message("", r.err)
	case r.snapshot != nil:
		a.review = newReview(r.snapshot)
		a.review.baseline = a.dnsPin
	case r.saved != "":
		a.message("Saved: "+r.saved, nil)
	case r.deleted != 0:
		if a.dnsPin != nil && a.dnsPin.id == r.deleted {
			a.dnsPin = nil
		}
		a.message(fmt.Sprintf("Deleted session #%d", r.deleted), nil)
		return a.refreshList()
	default:
		a.history.all = r.list
		a.history.filter()
		a.export.selectID(r.list, a.export.id)
	}
	return nil
}

func (a *launcher) switchTab(tab int) tea.Cmd {
	a.listRequest++
	a.loadingList = false
	a.busy = ""
	a.editor = nil
	a.mitm.cancelScan()
	a.mitm.picker = false
	a.mitm.pickerFiltering = false
	a.tab = (tab + 5) % 5
	a.help = false
	a.message("", nil)
	if a.tab == historyPage || a.tab == exportPage {
		return a.refreshList()
	}
	return nil
}

func (a *launcher) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = m.Width, m.Height
		if a.mitm.picker {
			a.mitm.clampPicker(a.live.settings.Target, a.live.settings.Gateway, m.Height)
		}
	case result:
		return a, a.finish(m)
	case scanDoneMsg:
		return a, a.finishScan(m)
	case nameUpdateMsg:
		return a, a.applyNameUpdate(m)
	case namesDoneMsg:
		return a, a.finishNames(m)
	case tea.KeyMsg:
		return a, a.key(m)
	}
	return a, nil
}

func (a *launcher) key(msg tea.KeyMsg) tea.Cmd {
	k := msg.String()
	if k == "ctrl+c" {
		a.mitm.cancelScan()
		return tea.Quit
	}
	if a.busy != "" {
		if !a.loadingList {
			return nil
		}
		switch k {
		case "tab", "shift+tab", "1", "2", "3", "4", "5", "q":
		default:
			return nil
		}
	}
	if a.editor != nil {
		return a.editKey(msg)
	}
	if a.help {
		a.help = false
		return nil
	}
	if a.mitm.picker || a.mitm.scanning {
		return a.pickerKey(msg)
	}
	if a.history.confirm != 0 {
		return a.confirmDelete(k)
	}
	if a.completed != nil {
		return a.completionKey(k)
	}
	if k == "?" {
		a.help = true
		return nil
	}
	if a.review != nil {
		return a.reviewKey(k)
	}
	if k == "q" || (a.setupOnly && k == "esc") {
		return tea.Quit
	}
	if a.width < 38 || a.height < 11 {
		return nil
	}
	a.message("", nil)
	if !a.setupOnly {
		switch k {
		case "tab":
			return a.switchTab(a.tab + 1)
		case "shift+tab":
			return a.switchTab(a.tab - 1)
		case "1", "2", "3", "4", "5":
			return a.switchTab(int(k[0] - '1'))
		}
	}
	if k == "ctrl+s" && (a.tab == settingsPage || a.tab == livePage) {
		return a.savePreferences(a.tab == livePage)
	}
	switch a.tab {
	case historyPage:
		return a.historyKey(k)
	default:
		return a.formKey(k)
	}
}

func (a *launcher) savePreferences(fromLive bool) tea.Cmd {
	s := a.prefs
	if fromLive {
		s = a.live.settings
	}
	err := s.Options.Validate()
	if err == nil && (s.Interface != "" || s.MITM) {
		err = s.validate()
	}
	if err == nil {
		err = saveSettings(a.path, s)
	}
	a.message("Preferences saved", err)
	if err != nil {
		return nil
	}
	if fromLive {
		a.prefs.Interface, a.prefs.MITM, a.prefs.Target, a.prefs.Gateway = s.Interface, s.MITM, s.Target, s.Gateway
		a.prefs.RefreshMS, a.prefs.Report, a.prefs.Storage.Enabled = s.RefreshMS, s.Report, s.Storage.Enabled
	} else {
		old := a.live.settings
		a.live = newLiveConfig(a.live.devices, s)
		if old.Interface != s.Interface {
			a.rec.iface = a.live.index
		}
		if old.Reporting.Format != s.Reporting.Format {
			a.export.format, a.rec.format = s.Reporting.Format, s.Reporting.Format
		}
		if old.Reporting.Directory != s.Reporting.Directory {
			a.export.dir, a.rec.dir = s.Reporting.Directory, s.Reporting.Directory
		}
	}
	if a.setupOnly {
		return tea.Quit
	}
	return nil
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}
func cycle(i, step, n int) int { return (i + step + n) % n }

type editor struct {
	label, value string
	apply        func(string) error
	inline       bool
	ip           bool
}

func (a *launcher) editKey(msg tea.KeyMsg) tea.Cmd {
	e := a.editor
	a.message("", nil)
	switch msg.String() {
	case "esc":
		a.editor = nil
	case "enter":
		if err := e.apply(strings.TrimSpace(e.value)); err != nil {
			a.message("", err)
		} else {
			a.editor = nil
			if (a.tab == livePage || a.tab == recordPage) && e.label == "Target IP" && a.live.settings.Gateway == "" {
				a.fields[a.tab] = 4 // Gateway IP
			}
		}
	case "ctrl+u":
		e.value = ""
	case "backspace":
		if v := []rune(e.value); len(v) > 0 {
			e.value = string(v[:len(v)-1])
		}
	default:
		if (msg.Type == tea.KeyRunes || msg.Type == tea.KeySpace) && len(e.value) < 4096 {
			e.value += clean(string(msg.Runes))
		}
	}
	return nil
}
