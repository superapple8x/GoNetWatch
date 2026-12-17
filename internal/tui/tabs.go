package tui

type tabKind uint8

const (
	tabOverview tabKind = iota
	tabDevices          // Passive mode tab 2 (Devices inventory; 'r' toggles Raw IPs)
	tabTraffic          // MITM mode tab 2 (Target remote IPs / talkers)
	tabProtocols
	tabDomains
	tabAlerts
)

type tabSpec struct {
	kind    tabKind
	label   string
	compact string
	hint    string
	short   string
}

var passiveTabs = [...]tabSpec{
	{tabOverview, "Overview", "Home", "g graph   w span   f expand", "g graph  f expand"},
	{tabDevices, "Devices", "Devs", "s sort   r raw IPs", "s sort  r raw"},
	{tabProtocols, "Protocols", "Proto", "o other ports", "o other ports"},
	{tabDomains, "Domains", "Names", "r raw   d reverse   l local", "r raw  d reverse"},
	{tabAlerts, "Alerts", "Alerts", "Enter details", "Enter details"},
}

var mitmTabs = [...]tabSpec{
	{tabOverview, "Overview", "Home", "g graph   w span   f expand", "g graph  f expand"},
	{tabTraffic, "Traffic", "IPs", "s sort   a active", "s sort  a active"},
	{tabProtocols, "Protocols", "Proto", "o other ports", "o other ports"},
	{tabDomains, "Domains", "Names", "r raw   d reverse   l local", "r raw  d reverse"},
	{tabAlerts, "Alerts", "Alerts", "Enter details", "Enter details"},
}

func (m AnalysisModel) isMITM() bool { return m.mitmTarget != "" }

func (m AnalysisModel) modeTabs() []tabSpec {
	if m.isMITM() {
		return mitmTabs[:]
	}
	return passiveTabs[:]
}

func (m AnalysisModel) currentTab() tabSpec {
	list := m.modeTabs()
	if m.tab < 0 || m.tab >= len(list) {
		return list[0]
	}
	return list[m.tab]
}

func (m AnalysisModel) hasDeviceInventory() bool {
	return m.deviceSummary.Enabled || m.devices.Devices != nil
}

func (m AnalysisModel) deviceCount() int {
	if m.deviceSummary.Enabled {
		return m.deviceSummary.Count
	}
	return len(m.devices.Devices)
}

func (m AnalysisModel) deviceFamilyCount() int {
	if m.deviceSummary.Enabled {
		return m.deviceSummary.Families
	}
	return len(m.devices.Families)
}

func (m AnalysisModel) deviceIPOnly() bool {
	if m.deviceSummary.Enabled {
		return m.deviceSummary.IPOnly
	}
	return m.devices.IPOnly
}

// showDevices reports whether tab 2 is displaying the MAC-keyed Devices inventory
// (Passive mode with fingerprinting enabled and not toggled to Raw IPs).
func (m AnalysisModel) showDevices() bool {
	return !m.isMITM() && m.currentTab().kind == tabDevices && m.hasDeviceInventory() && !m.devicesRaw
}

// showTraffic reports whether the current tab renders the IP-keyed Traffic talkers table.
func (m AnalysisModel) showTraffic() bool {
	k := m.currentTab().kind
	return k == tabTraffic || (k == tabDevices && !m.showDevices())
}
