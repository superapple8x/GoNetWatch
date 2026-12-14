package discovery

import (
	"bufio"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// arpCachePath is a variable so tests can supply a fixture instead of reading /proc.
var arpCachePath = "/proc/net/arp"

// readARPCache returns completed IPv4 neighbor entries on iface from Linux's
// /proc/net/arp table. Non-Linux platforms or unreadable tables simply return nil.
func readARPCache(iface string) []Host {
	if runtime.GOOS != "linux" || iface == "" || iface == "any" {
		return nil
	}
	f, err := os.Open(arpCachePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseARPCache(f, iface)
}

// parseARPCache parses /proc/net/arp rows:
//
//	IP address  HW type  Flags  HW address         Mask  Device
//	192.168.1.1 0x1      0x2    aa:bb:cc:dd:ee:ff  *     wlp147s0
//
// Only completed entries (ATF_COM = 0x2) with a valid IPv4 and unicast MAC on
// iface are returned.
func parseARPCache(r io.Reader, iface string) []Host {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		return nil // header line
	}
	var hosts []Host
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 6 || f[5] != iface {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 { // ATF_COM
			continue
		}
		ip := net.ParseIP(f[0]).To4()
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		mac, err := net.ParseMAC(f[3])
		if err != nil || !isValidUnicastMAC(mac) {
			continue
		}
		hosts = append(hosts, Host{IP: ip, MAC: mac})
	}
	return hosts
}

func isValidUnicastMAC(mac []byte) bool {
	if len(mac) != 6 {
		return false
	}
	// Reject multicast/broadcast (LSB of first octet = 1).
	if mac[0]&1 != 0 {
		return false
	}
	for _, b := range mac {
		if b != 0 {
			return true
		}
	}
	return false
}
