package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gonetwatch/internal/models"

	"golang.org/x/sys/unix"
)

const (
	osProbeDialTimeout = 800 * time.Millisecond
	osICMPTimeout      = 800 * time.Millisecond
	maxOSVersionLen    = 16
)

var icmpProbeSeq atomic.Uint32

// Package-level hooks so unit tests can exercise OS hint streaming without
// touching the network.
var (
	ssdpOSWatchFn  = watchSSDPOS
	mdnsOSWatchFn  = watchMDNSOS
	tcpOSProbeFn   = probeTCPOS
	icmpTTLProbeFn = probeICMPTTLOS
)

// WatchOSHints continuously probes and listens for OS family hints for hosts
// that do not yet have a Hint, until ctx is cancelled or every host has been
// classified. It invokes onUpdate(ip, osHint) as soon as each host resolves,
// mirroring WatchNames.
func WatchOSHints(ctx context.Context, iface string, hosts []Host, onUpdate func(ip, osHint string)) {
	if len(hosts) == 0 || ctx.Err() != nil || onUpdate == nil {
		return
	}

	ips := make([]net.IP, 0, len(hosts))
	ipByStr := make(map[string]net.IP, len(hosts))
	for _, h := range hosts {
		if strings.TrimSpace(h.Hint) != "" {
			continue
		}
		ip4 := h.IP.To4()
		if ip4 == nil {
			continue
		}
		key := ip4.String()
		if _, dup := ipByStr[key]; dup {
			continue
		}
		ipCopy := make(net.IP, 4)
		copy(ipCopy, ip4)
		ips = append(ips, ipCopy)
		ipByStr[key] = ipCopy
	}
	if len(ips) == 0 {
		return
	}

	localIP := ifaceIPv4(iface)
	ssdpFn := ssdpOSWatchFn
	mdnsFn := mdnsOSWatchFn
	tcpFn := tcpOSProbeFn
	icmpFn := icmpTTLProbeFn

	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu       sync.Mutex
		resolved = make(map[string]struct{}, len(ips))
	)

	isResolved := func(ipStr string) bool {
		mu.Lock()
		_, ok := resolved[ipStr]
		mu.Unlock()
		return ok
	}

	emit := func(ipStr, raw string) bool {
		if ipByStr[ipStr] == nil {
			return false
		}
		hint := strings.TrimSpace(models.SanitizeText(raw))
		if hint == "" {
			return false
		}
		mu.Lock()
		if _, dup := resolved[ipStr]; dup {
			mu.Unlock()
			return false
		}
		resolved[ipStr] = struct{}{}
		allDone := len(resolved) == len(ips)
		mu.Unlock()

		onUpdate(ipStr, hint)
		if allDone {
			cancel()
		}
		return true
	}

	var wg sync.WaitGroup

	// 1. Continuous UPnP/SSDP SERVER: header discovery on iface.
	wg.Go(func() {
		ssdpFn(watchCtx, localIP, ips, isResolved, emit)
	})

	// 2. Continuous mDNS OS-service listener on iface.
	wg.Go(func() {
		mdnsFn(watchCtx, iface, localIP, ips, isResolved, emit)
	})

	// 3. Periodic per-host active OS probes (immediate, then every watchRetryInterval)
	// so sleeping Wi-Fi hosts are classified when they wake up.
	wg.Go(func() {
		for pass := 0; watchCtx.Err() == nil; pass++ {
			if pass > 0 {
				t := time.NewTimer(watchRetryInterval)
				select {
				case <-watchCtx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}

			var pending []net.IP
			for _, ip := range ips {
				if !isResolved(ip.String()) {
					pending = append(pending, ip)
				}
			}
			if len(pending) == 0 {
				return
			}

			workers := min(maxNameWorkers, len(pending))
			jobs := make(chan net.IP, len(pending))
			for _, ip := range pending {
				jobs <- ip
			}
			close(jobs)

			var passWG sync.WaitGroup
			for range workers {
				passWG.Go(func() {
					for ip := range jobs {
						if watchCtx.Err() != nil {
							return
						}
						ipStr := ip.String()
						if isResolved(ipStr) {
							continue
						}
						if hint := tcpFn(watchCtx, ip); hint != "" {
							emit(ipStr, hint)
							continue
						}
						if isResolved(ipStr) || watchCtx.Err() != nil {
							continue
						}
						if hint := icmpFn(watchCtx, ip); hint != "" {
							emit(ipStr, hint)
						}
					}
				})
			}
			passWG.Wait()
		}
	})

	wg.Wait()
}

// watchSSDPOS sends periodic SSDP M-SEARCH probes and extracts OS hints from
// the SERVER: header of UDP/1900 replies from wanted LAN hosts.
func watchSSDPOS(
	ctx context.Context,
	localIP net.IP,
	ips []net.IP,
	isResolved func(string) bool,
	emit func(ipStr, hint string) bool,
) {
	if len(ips) == 0 || ctx.Err() != nil {
		return
	}

	wantIPs := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		wantIPs[ip.String()] = struct{}{}
	}

	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return
	}
	defer conn.Close()
	setMulticastIface(conn, localIP)

	go func() {
		<-ctx.Done()
		_ = conn.SetReadDeadline(time.Now())
	}()

	var readWG sync.WaitGroup
	readWG.Go(func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if src == nil || src.IP == nil {
				continue
			}
			ip4 := src.IP.To4()
			if ip4 == nil {
				continue
			}
			ipStr := ip4.String()
			if _, wanted := wantIPs[ipStr]; !wanted || isResolved(ipStr) {
				continue
			}
			if srv := parseSSDPServer(buf[:n]); srv != "" {
				if hint := classifySSDPServerOS(srv); hint != "" {
					emit(ipStr, hint)
				}
			}
		}
	})

	dst := &net.UDPAddr{IP: net.ParseIP(ssdpMulticastIP), Port: ssdpPort}
	delays := []time.Duration{0, ssdpRetryDelay}
	for pass := 0; ctx.Err() == nil; pass++ {
		wait := watchRetryInterval
		if pass < len(delays) {
			wait = delays[pass]
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				goto done
			case <-t.C:
			}
		}
		if ctx.Err() != nil {
			break
		}
		_, _ = conn.WriteToUDP(ssdpMSearchRoot, dst)
		_, _ = conn.WriteToUDP(ssdpMSearchAll, dst)
	}

done:
	readWG.Wait()
}

// parseSSDPServer extracts the SERVER header value from an SSDP UDP reply.
func parseSSDPServer(pkt []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(pkt))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			break
		}
		if len(line) > len("server:") && strings.EqualFold(line[:len("server:")], "server:") {
			return strings.TrimSpace(line[len("server:"):])
		}
	}
	return ""
}

func sanitizeOSVersion(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	end := 0
	for end < len(raw) && end < maxOSVersionLen {
		c := raw[end]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			break
		}
		end++
	}
	return strings.Trim(raw[:end], "._-")
}

// classifySSDPServerOS maps an SSDP SERVER: header to a display OS family label,
// matching internal/analysis/fingerprint_sigs.go's SSDP classifier.
func classifySSDPServerOS(server string) string {
	s := strings.TrimSpace(models.SanitizeText(server))
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	switch {
	case strings.Contains(lower, "android"):
		if idx := strings.Index(lower, "android/"); idx >= 0 {
			if ver := sanitizeOSVersion(s[idx+len("android/"):]); ver != "" {
				return "Android " + ver
			}
		}
		return "Android"
	case strings.Contains(lower, "windows") || strings.Contains(lower, "winnt"):
		return "Windows"
	case strings.Contains(lower, "ios/") || strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad"):
		return "iOS"
	case strings.Contains(lower, "mac os") || strings.Contains(lower, "macos") || strings.Contains(lower, "os x"):
		return "macOS"
	case strings.Contains(lower, "darwin"):
		return "Apple"
	case strings.Contains(lower, "tizen") || strings.Contains(lower, "webos") ||
		strings.Contains(lower, "roku") || strings.Contains(lower, "sonos") ||
		strings.Contains(lower, "freertos") || strings.Contains(lower, "threadx") ||
		strings.Contains(lower, "vxworks") || strings.Contains(lower, "ecos") ||
		strings.Contains(lower, "lwip") || strings.Contains(lower, "esp32") ||
		strings.Contains(lower, "openwrt") || strings.Contains(lower, "dd-wrt") ||
		strings.Contains(lower, "mikrotik") || strings.Contains(lower, "chromecast") ||
		strings.Contains(lower, "playstation") || strings.Contains(lower, "xbox") ||
		strings.Contains(lower, "nintendo"):
		return "Embedded"
	case strings.Contains(lower, "freebsd") || strings.Contains(lower, "openbsd") || strings.Contains(lower, "netbsd"):
		return "BSD"
	case strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") ||
		strings.Contains(lower, "debian") || strings.Contains(lower, "fedora") ||
		strings.Contains(lower, "alpine") || strings.Contains(lower, "posix"):
		return "Linux"
	}
	return ""
}

var mdnsOSProbeServices = []string{
	"_companion-link._tcp.local",
	"_airplay._tcp.local",
	"_ipp._tcp.local",
	"_androidtvremote2._tcp.local",
	"_googlecast._tcp.local",
}

// watchMDNSOS listens for mDNS service announcements on iface and classifies
// OS-exclusive service names from wanted LAN IPs.
func watchMDNSOS(
	ctx context.Context,
	ifaceName string,
	localIP net.IP,
	ips []net.IP,
	isResolved func(string) bool,
	emit func(ipStr, hint string) bool,
) {
	if len(ips) == 0 || ctx.Err() != nil {
		return
	}
	wantIPs := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		wantIPs[ip.String()] = struct{}{}
	}

	sendConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return
	}
	defer sendConn.Close()
	setMulticastIface(sendConn, localIP)

	var mcastConn *net.UDPConn
	if ifaceName != "" && ifaceName != "any" {
		if ifi, err := net.InterfaceByName(ifaceName); err == nil {
			if mc, err := net.ListenMulticastUDP("udp4", ifi, &net.UDPAddr{
				IP:   net.ParseIP(mdnsMulticastIP),
				Port: mdnsPort,
			}); err == nil {
				mcastConn = mc
				defer mcastConn.Close()
			}
		}
	}

	go func() {
		<-ctx.Done()
		now := time.Now()
		_ = sendConn.SetReadDeadline(now)
		if mcastConn != nil {
			_ = mcastConn.SetReadDeadline(now)
		}
	}()

	readLoop := func(c *net.UDPConn) {
		buf := make([]byte, 2048)
		for {
			n, src, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if src == nil || src.IP == nil {
				continue
			}
			ip4 := src.IP.To4()
			if ip4 == nil {
				continue
			}
			ipStr := ip4.String()
			if _, wanted := wantIPs[ipStr]; !wanted || isResolved(ipStr) {
				continue
			}
			if hint := classifyMDNSPacketOS(buf[:n]); hint != "" {
				emit(ipStr, hint)
			}
		}
	}

	var wg sync.WaitGroup
	wg.Go(func() { readLoop(sendConn) })
	if mcastConn != nil {
		wg.Go(func() { readLoop(mcastConn) })
	}

	dst := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastIP), Port: mdnsPort}
	delays := []time.Duration{0, 2 * time.Second}
	for pass := 0; ctx.Err() == nil; pass++ {
		wait := watchRetryInterval
		if pass < len(delays) {
			wait = delays[pass]
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				goto done
			case <-t.C:
			}
		}
		for _, svc := range mdnsOSProbeServices {
			if ctx.Err() != nil {
				goto done
			}
			query := buildDNSPTRQuery(0, 0x0000, svc, true)
			_, _ = sendConn.WriteToUDP(query, dst)
		}
	}

done:
	wg.Wait()
}

// classifyMDNSPacketOS inspects DNS answer/additional RR names in an mDNS
// response packet for OS-exclusive service identifiers.
func classifyMDNSPacketOS(pkt []byte) string {
	if len(pkt) < 12 {
		return ""
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 { // ignore queries
		return ""
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	off := 12
	for range qdCount {
		_, next, ok := decodeDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return ""
		}
		off = next + 4
	}
	totalRR := anCount + nsCount + arCount
	for range totalRR {
		name, next, ok := decodeDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		if hint := classifyMDNSServiceOS(name); hint != "" {
			return hint
		}
		if rrType == 12 { // PTR target
			if target, _, ok := decodeDNSName(pkt, rdataOff); ok {
				if hint := classifyMDNSServiceOS(target); hint != "" {
					return hint
				}
			}
		}
		off = rdataOff + rdLen
	}
	return ""
}

func classifyMDNSServiceOS(raw string) string {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	switch {
	case strings.Contains(lower, "_ipp._tcp"),
		strings.Contains(lower, "_ipps._tcp"),
		strings.Contains(lower, "_printer._tcp"),
		strings.Contains(lower, "_pdl-datastream._tcp"),
		strings.Contains(lower, "_googlecast._tcp"):
		return "Embedded"
	case strings.Contains(lower, "_companion-link._tcp"),
		strings.Contains(lower, "_apple-mobdev2._tcp"),
		strings.Contains(lower, "_airplay._tcp"),
		strings.Contains(lower, "_raop._tcp"):
		return "Apple"
	case strings.Contains(lower, "_androidtvremote"):
		return "Android"
	}
	return ""
}

type tcpOSPort struct {
	port   int
	family string
}

// High-signal OS-exclusive TCP ports probed only for open (SYN-ACK) answers.
var tcpOSProbePorts = []tcpOSPort{
	{62078, "iOS"},     // Apple lockdownd
	{5555, "Android"},  // Android ADB
	{135, "Windows"},   // Windows MSRPC
	{3389, "Windows"},  // Windows RDP
	{548, "macOS"},     // Apple AFP
	{9100, "Embedded"}, // JetDirect raw print
	{8008, "Embedded"}, // Google Cast HTTP
	{8009, "Embedded"}, // Google Cast TLS
}

// probeTCPOS dials a small set of OS-exclusive TCP ports concurrently and
// returns the first OS family whose port accepts a connection.
func probeTCPOS(ctx context.Context, ip net.IP) string {
	ip4 := ip.To4()
	if ip4 == nil || ctx.Err() != nil {
		return ""
	}
	pctx, cancel := context.WithTimeout(ctx, osProbeDialTimeout)
	defer cancel()

	resCh := make(chan string, len(tcpOSProbePorts))
	var wg sync.WaitGroup
	for _, tp := range tcpOSProbePorts {
		wg.Go(func() {
			addr := net.JoinHostPort(ip4.String(), strconv.Itoa(tp.port))
			var d net.Dialer
			conn, err := d.DialContext(pctx, "tcp4", addr)
			if err != nil {
				return
			}
			conn.Close()
			select {
			case resCh <- tp.family:
				cancel()
			default:
			}
		})
	}
	wg.Wait()
	select {
	case family := <-resCh:
		return family
	default:
		return ""
	}
}

// probeICMPTTLOS sends an ICMPv4 Echo Request over a raw socket (requires root,
// which MITM mode already has) and inspects the IPv4 TTL of the Echo Reply.
// Only initial TTL 128 (65..128) is emitted as "Windows"; TTL 64 and 255 are
// intentionally ignored as ambiguous on LANs.
func probeICMPTTLOS(ctx context.Context, ip net.IP) string {
	ip4 := ip.To4()
	if ip4 == nil || ctx.Err() != nil {
		return ""
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)

	tv := unix.NsecToTimeval(osICMPTimeout.Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	seq := uint16(icmpProbeSeq.Add(1))
	id := uint16(0x474e) // "GN"
	var pkt [8]byte
	pkt[0] = 8 // ICMP Echo Request
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	cs := icmpChecksum(pkt[:])
	binary.BigEndian.PutUint16(pkt[2:4], cs)

	var dst unix.SockaddrInet4
	copy(dst.Addr[:], ip4)
	if err := unix.Sendto(fd, pkt[:], 0, &dst); err != nil {
		return ""
	}

	deadline := time.Now().Add(osICMPTimeout)
	buf := make([]byte, 128)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return ""
		}
		sa, ok := from.(*unix.SockaddrInet4)
		if !ok || !bytes.Equal(sa.Addr[:], ip4) {
			continue
		}
		if n < 28 { // min 20-byte IPv4 header + 8-byte ICMP header
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || n < ihl+8 {
			continue
		}
		if buf[ihl] != 0 || buf[ihl+1] != 0 { // ICMP Echo Reply
			continue
		}
		if binary.BigEndian.Uint16(buf[ihl+4:ihl+6]) != id || binary.BigEndian.Uint16(buf[ihl+6:ihl+8]) != seq {
			continue
		}
		ttl := buf[8]
		if ttl > 64 && ttl <= 128 {
			return "Windows"
		}
		return ""
	}
	return ""
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
