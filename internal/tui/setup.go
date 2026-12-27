package tui

import (
	"bytes"
	"fmt"
	"net"
	"runtime"
	"slices"
	"time"

	"gonetwatch/internal/discovery"
)

type device struct {
	mac          string
	name, detail string
	rank         int
}

func localDevices() ([]device, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var devices []device
	for _, iface := range ifaces {
		d := device{name: iface.Name, detail: "Interface appears down", rank: 3, mac: iface.HardwareAddr.String()}
		if iface.Flags&net.FlagUp != 0 {
			d.detail, d.rank = "Up", 2
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				ip, _, err := net.ParseCIDR(addr.String())
				if err != nil {
					continue
				}
				d.detail = "Up · " + ip.String()
				if iface.Flags&net.FlagLoopback == 0 && ip.IsGlobalUnicast() {
					d.rank = 0
				}
				if ip.To4() != nil {
					break
				}
			}
		}
		devices = append(devices, d)
	}
	if runtime.GOOS == "linux" {
		devices = append(devices, device{name: "any", detail: "All interfaces", rank: 1})
	}
	if len(devices) == 0 {
		return nil, fmt.Errorf("no network interfaces found")
	}
	slices.SortStableFunc(devices, func(a, b device) int { return a.rank - b.rank })
	return devices, nil
}

const (
	scanTimeout = 25 * time.Second
)

// Hooks kept as variables so launcher tests never touch a real network.
var (
	scanNetwork    = discovery.Scan
	findGateway    = discovery.DefaultGateway
	watchHostNames = discovery.WatchNames
	watchHostOS    = discovery.WatchOSHints
)

type scanDoneMsg struct {
	id      int
	record  bool
	hosts   []discovery.Host
	gateway string
	err     error
}

type nameUpdateMsg struct {
	id    int
	iface string
	ip    string
	name  string
	hint  string
}

type namesDoneMsg struct {
	id    int
	iface string
}

type liveConfig struct {
	devices  []device
	settings Settings
	index    int
	missing  string
	remember bool
}

func newLiveConfig(devices []device, saved Settings) liveConfig {
	m := liveConfig{devices: devices, settings: saved, remember: true}
	for i, d := range devices {
		if d.name == saved.Interface {
			m.index = i
			return m
		}
	}
	if saved.Interface != "" {
		m.missing = saved.Interface
	}
	m.settings.Interface = devices[0].name
	return m
}

// mergeHosts combines existing and newly discovered hosts by IP so rescanning
// accumulates devices instead of dropping hosts that slept through one sweep.
// Newer MAC entries win when a host reappears with an updated NIC.
func mergeHosts(existing, fresh []discovery.Host) []discovery.Host {
	if len(existing) == 0 {
		return fresh
	}
	if len(fresh) == 0 {
		return existing
	}
	byIP := make(map[string]discovery.Host, len(existing)+len(fresh))
	for _, h := range existing {
		byIP[h.IP.String()] = h
	}
	for _, h := range fresh {
		key := h.IP.String()
		if prev, ok := byIP[key]; ok && bytes.Equal(prev.MAC, h.MAC) {
			if h.Name == "" && prev.Name != "" {
				h.Name = prev.Name
			}
			if h.Hint == "" && prev.Hint != "" {
				h.Hint = prev.Hint
			}
		}
		byIP[key] = h
	}
	out := make([]discovery.Host, 0, len(byIP))
	for _, h := range byIP {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b discovery.Host) int {
		return bytes.Compare(a.IP.To4(), b.IP.To4())
	})
	return out
}
