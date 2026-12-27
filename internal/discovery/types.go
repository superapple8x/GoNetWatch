package discovery

import (
	"net"
)

// Host represents a discovered network device
type Host struct {
	IP       net.IP
	MAC      net.HardwareAddr
	Name     string // Optional: Hostname if resolvable
	Hint     string // Optional: OS/device hint (e.g. last-seen OS family)
	Conflict bool   // True if multiple distinct MACs answered for this IP during discovery
}
