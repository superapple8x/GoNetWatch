package discovery

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// DefaultGateway returns the IPv4 default gateway used on iface.
// Linux only; on other platforms callers should keep manual entry.
func DefaultGateway(iface string) (netip.Addr, error) {
	if runtime.GOOS != "linux" {
		return netip.Addr{}, errors.New("automatic gateway detection is only supported on Linux; enter the gateway manually")
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, fmt.Errorf("read routing table: %w", err)
	}
	defer f.Close()
	return parseRouteTable(f, iface)
}

// parseRouteTable reads /proc/net/route format. Gateway addresses are stored
// as little-endian hex, so 0101A8C0 becomes 192.168.1.1.
func parseRouteTable(r io.Reader, iface string) (netip.Addr, error) {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		return netip.Addr{}, errors.New("empty routing table")
	}
	best := netip.Addr{}
	bestMetric := uint64(math.MaxUint64)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 8 || f[1] != "00000000" {
			continue
		}
		if iface != "" && iface != "any" && f[0] != iface {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		raw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte{byte(raw), byte(raw >> 8), byte(raw >> 16), byte(raw >> 24)})
		if !addr.IsValid() || addr.IsUnspecified() {
			continue
		}
		metric, _ := strconv.ParseUint(f[6], 10, 64)
		if metric < bestMetric {
			best, bestMetric = addr, metric
		}
	}
	if err := scanner.Err(); err != nil {
		return netip.Addr{}, err
	}
	if !best.IsValid() {
		return netip.Addr{}, fmt.Errorf("no default gateway found for %s", iface)
	}
	return best, nil
}
