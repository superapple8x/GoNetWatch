package spoofer

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"

	"gonetwatch/internal/arpcap"
)

const (
	// Ethernet (14) + IPv6 (40) + ICMPv6 NA (24) + TLLA option (8).
	naFrameLen   = 86
	naPayloadLen = naFrameLen - 14 - 40

	icmpv6NeighborAdvertisement = 136
	icmpv6OptTargetLinkAddress  = 2

	naFlagRouter    = 0x80
	naFlagSolicited = 0x40
	naFlagOverride  = 0x20
)

var (
	// /proc/net/ipv6_route is a variable so tests can supply a fixture.
	ipv6RoutePath = "/proc/net/ipv6_route"
	ipv6AllNodes  = net.IP{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
)

var errNoIPv6Gateway = errors.New("no IPv6 default gateway")

// ipv6DefaultGateway returns the next hop of the default route on iface.
// The route is normally the router's link-local address (e.g. fe80::1).
func ipv6DefaultGateway(iface string) (net.IP, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("IPv6 gateway discovery is only supported on Linux")
	}
	f, err := os.Open(ipv6RoutePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseIPv6RouteTable(f, iface)
}

// parseIPv6RouteTable reads /proc/net/ipv6_route format:
//
//	dest plen src slen nexthop metric refcnt use flags iface
//
// Addresses are 32 hex digits; metric and flags are hex. The lowest-metric
// ::/0 route on iface whose next hop is a real address wins.
func parseIPv6RouteTable(r io.Reader, iface string) (net.IP, error) {
	scanner := bufio.NewScanner(r)
	var best net.IP
	bestMetric := uint64(math.MaxUint64)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 10 {
			continue
		}
		if !isZeroIPv6Hex(f[0]) || !isZeroIPv6Hex(f[2]) {
			continue
		}
		if plen, err := strconv.ParseUint(f[1], 16, 8); err != nil || plen != 0 {
			continue
		}
		if slen, err := strconv.ParseUint(f[3], 16, 8); err != nil || slen != 0 {
			continue
		}
		if iface != "" && iface != "any" && f[9] != iface {
			continue
		}
		flags, err := strconv.ParseUint(f[8], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		nexthop := parseIPv6Hex(f[4])
		if nexthop == nil || nexthop.IsUnspecified() {
			continue
		}
		metric, err := strconv.ParseUint(f[5], 16, 64)
		if err != nil {
			continue
		}
		if best == nil || metric < bestMetric {
			best, bestMetric = nexthop, metric
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if best == nil {
		return nil, fmt.Errorf("%w for %s", errNoIPv6Gateway, iface)
	}
	return best, nil
}

func isZeroIPv6Hex(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if c != '0' {
			return false
		}
	}
	return true
}

func parseIPv6Hex(s string) net.IP {
	if len(s) != 32 {
		return nil
	}
	ip := make(net.IP, net.IPv6len)
	for i := 0; i < net.IPv6len; i++ {
		hi, ok := hexNibble(s[i*2])
		if !ok {
			return nil
		}
		lo, ok := hexNibble(s[i*2+1])
		if !ok {
			return nil
		}
		ip[i] = hi<<4 | lo
	}
	return ip
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func pureIPv6(ip net.IP) net.IP {
	if ip == nil || ip.To4() != nil {
		return nil
	}
	v6 := ip.To16()
	if len(v6) != net.IPv6len || v6.IsUnspecified() {
		return nil
	}
	return v6
}

// buildNAFrame encodes an Ethernet + IPv6 + ICMPv6 Neighbor Advertisement
// (with a Target Link-Layer Address option) into a fixed 86-byte frame with
// zero heap allocations. ethSrc is the transmitter; tlla is the address the
// receiver should cache, which differs from ethSrc for corrective NAs so the
// host's own capture filter can exclude them.
func buildNAFrame(ethSrc, dstMAC, tlla net.HardwareAddr, srcIP, dstIP, targetIP net.IP, flags byte) ([naFrameLen]byte, error) {
	var frame [naFrameLen]byte
	src := pureIPv6(srcIP)
	dst := pureIPv6(dstIP)
	target := pureIPv6(targetIP)
	if len(ethSrc) != 6 || len(dstMAC) != 6 || len(tlla) != 6 || src == nil || dst == nil || target == nil {
		return frame, fmt.Errorf("invalid NDP address lengths or non-IPv6 address")
	}
	if !arpcap.IsValidUnicastMAC(ethSrc) || !arpcap.IsValidUnicastMAC(tlla) {
		return frame, fmt.Errorf("invalid non-unicast NDP MAC address")
	}
	if src.IsMulticast() || target.IsMulticast() {
		return frame, fmt.Errorf("invalid multicast NDP source or target address")
	}

	copy(frame[0:6], dstMAC)
	copy(frame[6:12], ethSrc)
	binary.BigEndian.PutUint16(frame[12:14], 0x86DD) // IPv6

	frame[14] = 0x60 // version 6
	binary.BigEndian.PutUint16(frame[18:20], naPayloadLen)
	frame[20] = 58 // ICMPv6
	frame[21] = 255
	copy(frame[22:38], src)
	copy(frame[38:54], dst)

	frame[54] = icmpv6NeighborAdvertisement
	frame[55] = 0 // code
	// Checksum at 56:58 is filled after the payload is complete.
	frame[58] = flags
	// 59:62 = reserved (zero)
	copy(frame[62:78], target)

	frame[78] = icmpv6OptTargetLinkAddress
	frame[79] = 1 // length in 8-byte units
	copy(frame[80:86], tlla)

	binary.BigEndian.PutUint16(frame[56:58], icmpv6Checksum(src, dst, frame[54:naFrameLen]))
	return frame, nil
}

// icmpv6Checksum implements the RFC 4443 pseudo-header checksum.
func icmpv6Checksum(src, dst net.IP, payload []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src)
	add(dst)
	sum += uint32(len(payload) >> 16)
	sum += uint32(len(payload) & 0xffff)
	sum += 58 // next header: ICMPv6
	add(payload)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
