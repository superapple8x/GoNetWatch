package tui

import (
	"gonetwatch/internal/analysis"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type AnalysisModel struct {
	Settings                 Settings
	stats                    *analysis.TrafficStats
	metrics                  analysis.TrafficMetrics
	rejected, dropped        uint64
	totalBytes, totalPackets int64
	tab, graph, span, offset int
	frozen, sortName         bool
	activeOnly, otherPorts   bool
	raw, reverse, local      bool
	fullscreen, smooth       bool
	overlay                  string
	snapshot                 string
	elapsed                  time.Duration
	filtering                bool
	filter                   string
	topTalkers               []analysis.IPStat
	protocols                []analysis.ProtocolStat
	portStats                []analysis.PortStat
	interfaceName            string
	mitmTarget               string

	// Phase 5: Deep Inspection
	domainLog        []analysis.DomainEntry
	dns              analysis.DNSSnapshot
	frozenDNS        [len(spans)]analysis.DNSSnapshot
	dnsSpan, dnsSort int
	dnsCacheSec      int64
	dnsCacheSeq      uint64
	dnsCacheSpan     int
	dnsNames         []string
	alerts           []analysis.Alert

	// Passive device fingerprinting (Passive inventory / MITM target context).
	deviceSummary   analysis.FingerprintSummary
	devices         analysis.FingerprintSnapshot
	deviceOrder     []int
	deviceSort      int
	devicesRaw      bool
	targetDevice    analysis.Device
	hasTargetDevice bool

	// Target liveness (MITM mode). targetOnline reflects the spoof
	// state (not just raw silence): suspect-quiet shows as online until
	// the supervisor confirms offline and pauses. Display only — the
	// supervisor owns pause/resume.
	targetTimeout  time.Duration
	targetOnline   bool
	targetSuspect  bool
	targetMismatch bool
	targetIdle     time.Duration
	isPaused       func() bool
	isMismatch     func() bool

	// IPv6 MITM status (MITM mode only). Display-only snapshot of the spoof
	// engine's learned target addresses.
	ipv6Active bool
	ipv6Count  int
	ipv6Status func() (active bool, count int)

	// UI State
	width      int
	height     int
	quitting   bool
	recording  bool
	SaveReport bool
}

func NewAnalysisModel(stats *analysis.TrafficStats, iface string, mitmTarget string, targetTimeout time.Duration) AnalysisModel {
	return AnalysisModel{
		Settings:      DefaultSettings(),
		stats:         stats,
		interfaceName: iface,
		span:          1,
		dnsSpan:       1,
		smooth:        true,
		mitmTarget:    mitmTarget,
		targetTimeout: targetTimeout,
		targetOnline:  true,
	}
}

// SetPauseChecker wires the spoof-engine pause state into the display so
// the TUI reports OFFLINE only when spoofing is actually paused (the
// supervisor confirms with an ARP probe before pausing). Call before
// passing the model to tea.NewProgram. Nil is allowed (passive display).
func (m *AnalysisModel) SetPauseChecker(fn func() bool) {
	m.isPaused = fn
}

// SetIPv6Status wires the spoof engine's IPv6 NDP state into the Session
// overlay. Nil is allowed (passive display or IPv4-only builds).
func (m *AnalysisModel) SetIPv6Status(fn func() (active bool, count int)) {
	m.ipv6Status = fn
}

// SetMismatchChecker wires the MITM supervisor's sticky MAC-mismatch state
// into the header badge and Target Profile strip. Nil is allowed.
func (m *AnalysisModel) SetMismatchChecker(fn func() bool) {
	m.isMismatch = fn
}

func (m *AnalysisModel) ApplySettings(s Settings) {
	m.Settings = s
	m.smooth = !s.RawGraph
}

func (m AnalysisModel) Init() tea.Cmd {
	return m.tickCmd()
}

func (m AnalysisModel) tickCmd() tea.Cmd {
	return tea.Tick(time.Duration(m.Settings.RefreshMS)*time.Millisecond, func(t time.Time) tea.Msg {
		return TickMsg(t)
	})
}
