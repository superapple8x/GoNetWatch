package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gonetwatch/internal/models"

	"golang.org/x/sys/unix"
)

const (
	defaultNameTimeout = 1200 * time.Millisecond
	mdnsBatchTimeout   = 1800 * time.Millisecond
	mdnsRetryDelay     = 500 * time.Millisecond
	watchRetryInterval = 5 * time.Second
	maxNameWorkers     = 16
	maxHostNameLen     = 64
	mdnsMulticastIP    = "224.0.0.251"
	mdnsPort           = 5353
	llmnrMulticastIP   = "224.0.0.252"
	llmnrPort          = 5355
	nbnsPort           = 137
	dnsPort            = 53
)

var llmnrTxID atomic.Uint32

// Package-level hooks so unit tests can exercise resolution without touching the network.
var (
	gatewayPTRFn  = lookupGatewayPTR
	rdnsLookupFn  = lookupRDNS
	mdnsBatchFn   = lookupMDNSBatch
	mdnsWatchFn   = watchMDNS
	ssdpWatchFn   = watchSSDP
	llmnrLookupFn = lookupLLMNR
	nbnsLookupFn  = lookupNBNS
)

// ResolveNames best-effort resolves human-readable hostnames for the given hosts
// using direct gateway DNS PTR, system rDNS, interface-bound mDNS (unicast +
// multicast), LLMNR reverse PTR, and NBNS node-status queries concurrently.
// The returned map is keyed by IPv4 string and contains only sanitized, valid names.
func ResolveNames(ctx context.Context, iface, gateway string, hosts []Host) map[string]string {
	if len(hosts) == 0 || ctx.Err() != nil {
		return nil
	}

	// Deduplicate IPv4 targets.
	ips := make([]net.IP, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		ip4 := h.IP.To4()
		if ip4 == nil {
			continue
		}
		key := ip4.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		ipCopy := make(net.IP, 4)
		copy(ipCopy, ip4)
		ips = append(ips, ipCopy)
	}
	if len(ips) == 0 {
		return nil
	}

	gwIP := net.ParseIP(strings.TrimSpace(gateway)).To4()
	localIP := ifaceIPv4(iface)

	// Capture hooks once so goroutines never race with test cleanup.
	gwFn := gatewayPTRFn
	rdnsFn := rdnsLookupFn
	mdnsFn := mdnsBatchFn
	llmnrFn := llmnrLookupFn
	nbnsFn := nbnsLookupFn

	// Run batch mDNS concurrently with the per-host resolver pool.
	mdnsCh := make(chan map[string]string, 1)
	go func() {
		mctx, cancel := context.WithTimeout(ctx, mdnsBatchTimeout)
		defer cancel()
		mdnsCh <- mdnsFn(mctx, iface, localIP, ips)
	}()

	type hostSources struct {
		gw    string
		rdns  string
		llmnr string
		nbns  string
	}

	workers := min(maxNameWorkers, len(ips))
	jobs := make(chan net.IP, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	var (
		mu       sync.Mutex
		perHost  = make(map[string]hostSources, len(ips))
		wg       sync.WaitGroup
	)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				hctx, cancel := context.WithTimeout(ctx, defaultNameTimeout)

				gwCh := make(chan string, 1)
				rdnsCh := make(chan string, 1)
				llmnrCh := make(chan string, 1)
				nbnsCh := make(chan string, 1)

				go func() {
					if gwIP == nil {
						gwCh <- ""
						return
					}
					gwCh <- CleanHostName(gwFn(hctx, gwIP, ip), ip)
				}()
				go func() { rdnsCh <- CleanHostName(rdnsFn(hctx, ip), ip) }()
				go func() { llmnrCh <- CleanHostName(llmnrFn(hctx, localIP, ip), ip) }()
				go func() { nbnsCh <- CleanHostName(nbnsFn(hctx, ip), ip) }()

				var src hostSources
				if src.gw = <-gwCh; src.gw != "" {
					cancel()
				} else if src.rdns = <-rdnsCh; src.rdns != "" {
					cancel()
				} else if src.llmnr = <-llmnrCh; src.llmnr != "" {
					cancel()
				} else {
					src.nbns = <-nbnsCh
					cancel()
				}

				if src.gw != "" || src.rdns != "" || src.llmnr != "" || src.nbns != "" {
					mu.Lock()
					perHost[ip.String()] = src
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	mdnsNames := <-mdnsCh

	// Merge by priority: gateway PTR > system rDNS > mDNS > LLMNR > NBNS.
	results := make(map[string]string, len(ips))
	for _, ip := range ips {
		key := ip.String()
		src := perHost[key]
		name := src.gw
		if name == "" {
			name = src.rdns
		}
		if name == "" && mdnsNames != nil {
			name = CleanHostName(mdnsNames[key], ip)
		}
		if name == "" {
			name = src.llmnr
		}
		if name == "" {
			name = src.nbns
		}
		if name != "" {
			results[key] = name
		}
	}

	if len(results) == 0 {
		return nil
	}
	return results
}

// WatchNames continuously resolves hostnames for hosts until ctx is cancelled
// or every host has been named. It invokes onUpdate(ip, name) as soon as each
// host resolves, keeping a live mDNS multicast+unicast listener open and
// periodically re-probing still-unresolved hosts so sleeping Wi-Fi devices are
// caught when they wake up.
func WatchNames(ctx context.Context, iface, gateway string, hosts []Host, onUpdate func(ip, name string)) {
	if len(hosts) == 0 || ctx.Err() != nil || onUpdate == nil {
		return
	}

	ips := make([]net.IP, 0, len(hosts))
	ipByStr := make(map[string]net.IP, len(hosts))
	for _, h := range hosts {
		if h.Name != "" {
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

	gwIP := net.ParseIP(strings.TrimSpace(gateway)).To4()
	localIP := ifaceIPv4(iface)

	gwFn := gatewayPTRFn
	rdnsFn := rdnsLookupFn
	mdnsWFn := mdnsWatchFn
	ssdpWFn := ssdpWatchFn
	llmnrFn := llmnrLookupFn
	nbnsFn := nbnsLookupFn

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
		ip := ipByStr[ipStr]
		if ip == nil {
			return false
		}
		cleaned := CleanHostName(raw, ip)
		if cleaned == "" {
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

		onUpdate(ipStr, cleaned)
		if allDone {
			cancel()
		}
		return true
	}

	var wg sync.WaitGroup

	// 1. Continuous passive + periodic active mDNS listener on iface.
	wg.Add(1)
	go func() {
		defer wg.Done()
		mdnsWFn(watchCtx, iface, localIP, ips, isResolved, emit)
	}()

	// 2. Continuous UPnP/SSDP <friendlyName> discovery on iface.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ssdpWFn(watchCtx, localIP, ips, isResolved, emit)
	}()

	// 3. Active per-host probe sweeps (immediate, then every watchRetryInterval).
	wg.Add(1)
	go func() {
		defer wg.Done()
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

			var sweepWG sync.WaitGroup
			for range workers {
				sweepWG.Add(1)
				go func() {
					defer sweepWG.Done()
					for ip := range jobs {
						if watchCtx.Err() != nil || isResolved(ip.String()) {
							return
						}
						hctx, hcancel := context.WithTimeout(watchCtx, defaultNameTimeout)

						gwCh := make(chan string, 1)
						rdnsCh := make(chan string, 1)
						llmnrCh := make(chan string, 1)
						nbnsCh := make(chan string, 1)

						go func() {
							if gwIP == nil {
								gwCh <- ""
								return
							}
							gwCh <- CleanHostName(gwFn(hctx, gwIP, ip), ip)
						}()
						go func() { rdnsCh <- CleanHostName(rdnsFn(hctx, ip), ip) }()
						go func() { llmnrCh <- CleanHostName(llmnrFn(hctx, localIP, ip), ip) }()
						go func() { nbnsCh <- CleanHostName(nbnsFn(hctx, ip), ip) }()

						var name string
						if name = <-gwCh; name != "" {
							hcancel()
						} else if name = <-rdnsCh; name != "" {
							hcancel()
						} else if name = <-llmnrCh; name != "" {
							hcancel()
						} else {
							name = <-nbnsCh
							hcancel()
						}
						if name != "" {
							emit(ip.String(), name)
						}
					}
				}()
			}
			sweepWG.Wait()
		}
	}()

	wg.Wait()
}

// watchMDNS keeps mDNS unicast + multicast sockets open for the lifetime of ctx,
// streaming PTR and A record answers immediately via emit while periodically
// re-querying still-unresolved hosts.
func watchMDNS(
	ctx context.Context,
	ifaceName string,
	localIP net.IP,
	ips []net.IP,
	isResolved func(string) bool,
	emit func(ipStr, raw string) bool,
) {
	wantByQName := make(map[string]string, len(ips))
	wantIPs := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		ipStr := ip.String()
		wantByQName[strings.ToLower(reverseIPv4Name(ip))] = ipStr
		wantIPs[ipStr] = struct{}{}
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

	// Unblock readers immediately when ctx is cancelled.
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
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for ipStr, name := range parseMDNSAnswers(buf[:n], wantByQName, wantIPs) {
				emit(ipStr, name)
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readLoop(sendConn)
	}()
	if mcastConn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			readLoop(mcastConn)
		}()
	}

	dst := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastIP), Port: mdnsPort}
	delays := []time.Duration{0, 1 * time.Second, 2 * time.Second}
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
		for i, ip := range ips {
			if ctx.Err() != nil {
				goto done
			}
			if isResolved(ip.String()) {
				continue
			}
			query := buildDNSPTRQuery(0, 0x0000, reverseIPv4Name(ip), true)
			_, _ = sendConn.WriteToUDP(query, dst)
			if i < len(ips)-1 {
				t := time.NewTimer(5 * time.Millisecond)
				select {
				case <-ctx.Done():
					t.Stop()
					goto done
				case <-t.C:
				}
			}
		}
	}

done:
	wg.Wait()
}

// CleanHostName sanitizes and validates a raw hostname from any discovery or
// historical source, returning "" if the input is synthetic, malformed, or unsafe.
func CleanHostName(raw string, ip net.IP) string {
	s := strings.TrimSpace(models.SanitizeText(raw))
	s = strings.TrimSuffix(s, ".")
	// Strip mDNS ".local" boilerplate when a host label precedes it.
	if len(s) > len(".local") && strings.EqualFold(s[len(s)-len(".local"):], ".local") {
		s = strings.TrimSuffix(s[:len(s)-len(".local")], ".")
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxHostNameLen || strings.HasPrefix(s, ".") {
		return ""
	}
	lower := strings.ToLower(s)
	switch lower {
	case "_gateway", "_outbound", "localhost", "localhost.localdomain":
		return ""
	}
	if ip != nil && s == ip.String() {
		return ""
	}
	if strings.HasSuffix(lower, ".in-addr.arpa") || strings.Contains(s, "*") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '<' || c == '>' {
			return ""
		}
	}
	return s
}

func ifaceIPv4(ifaceName string) net.IP {
	if ifaceName == "" || ifaceName == "any" {
		return nil
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				out := make(net.IP, 4)
				copy(out, ip4)
				return out
			}
		}
	}
	return nil
}

// lookupGatewayPTR queries the local gateway directly on UDP/53 for a PTR record,
// bypassing /etc/resolv.conf when the host uses external DNS (e.g. 1.1.1.1/8.8.8.8).
func lookupGatewayPTR(ctx context.Context, gwIP, targetIP net.IP) string {
	ip4 := targetIP.To4()
	if gwIP == nil || ip4 == nil || ctx.Err() != nil {
		return ""
	}
	qname := reverseIPv4Name(ip4)
	txID := uint16(llmnrTxID.Add(1))
	query := buildDNSPTRQuery(txID, 0x0100, qname, false) // RD=1

	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: gwIP, Port: dnsPort})
	if err != nil {
		return ""
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultNameTimeout))
	}

	if _, err := conn.Write(query); err != nil {
		return ""
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	if n >= 2 && binary.BigEndian.Uint16(buf[0:2]) != txID {
		return ""
	}
	return parseDNSPTRResponse(buf[:n], qname)
}

func lookupRDNS(ctx context.Context, ip net.IP) string {
	names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	for _, n := range names {
		if cleaned := CleanHostName(n, ip); cleaned != "" {
			return cleaned
		}
	}
	return ""
}

func setMulticastIface(conn *net.UDPConn, localIP net.IP) {
	ip4 := localIP.To4()
	if conn == nil || ip4 == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var addr [4]byte
	copy(addr[:], ip4)
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInet4Addr(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, addr)
	})
}

// lookupMDNSBatch sends mDNS reverse PTR queries (with QU=1) over iface across
// two passes (to catch sleeping Wi-Fi devices across DTIM cycles) and listens on
// both the ephemeral unicast socket and a best-effort multicast listener
// (224.0.0.251:5353 on iface) so responders that ignore QU are caught too.
func lookupMDNSBatch(ctx context.Context, ifaceName string, localIP net.IP, ips []net.IP) map[string]string {
	if len(ips) == 0 || ctx.Err() != nil {
		return nil
	}

	wantByQName := make(map[string]string, len(ips))
	wantIPs := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		ipStr := ip.String()
		wantByQName[strings.ToLower(reverseIPv4Name(ip))] = ipStr
		wantIPs[ipStr] = struct{}{}
	}

	// Keep sendConn unbound (0.0.0.0:0) so replies from any local route arrive,
	// and steer outbound multicast to iface via IP_MULTICAST_IF.
	sendConn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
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

	deadline := time.Now().Add(mdnsBatchTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = sendConn.SetDeadline(deadline)
	if mcastConn != nil {
		_ = mcastConn.SetDeadline(deadline)
	}

	var (
		mu              sync.Mutex
		found           = make(map[string]string)
		doneCtx, cancel = context.WithCancel(ctx)
	)
	defer cancel()

	isFound := func(ipStr string) bool {
		mu.Lock()
		_, ok := found[ipStr]
		mu.Unlock()
		return ok
	}

	record := func(ipStr, name string) {
		ip := net.ParseIP(ipStr).To4()
		cleaned := CleanHostName(name, ip)
		if cleaned == "" {
			return
		}
		mu.Lock()
		if _, exists := found[ipStr]; !exists {
			found[ipStr] = cleaned
			if len(found) == len(wantIPs) {
				cancel()
			}
		}
		mu.Unlock()
	}

	readLoop := func(c *net.UDPConn) {
		buf := make([]byte, 2048)
		for {
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for ipStr, name := range parseMDNSAnswers(buf[:n], wantByQName, wantIPs) {
				record(ipStr, name)
			}
		}
	}

	// Unblock readers on cancellation.
	go func() {
		<-doneCtx.Done()
		now := time.Now()
		_ = sendConn.SetReadDeadline(now)
		if mcastConn != nil {
			_ = mcastConn.SetReadDeadline(now)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readLoop(sendConn)
	}()
	if mcastConn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			readLoop(mcastConn)
		}()
	}

	dst := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastIP), Port: mdnsPort}
	for pass := range 2 {
		if doneCtx.Err() != nil {
			break
		}
		if pass > 0 {
			t := time.NewTimer(mdnsRetryDelay)
			select {
			case <-doneCtx.Done():
				t.Stop()
				continue
			case <-t.C:
			}
		}
		for i, ip := range ips {
			if doneCtx.Err() != nil {
				break
			}
			if isFound(ip.String()) {
				continue
			}
			query := buildDNSPTRQuery(0, 0x0000, reverseIPv4Name(ip), true)
			_, _ = sendConn.WriteToUDP(query, dst)
			if i < len(ips)-1 {
				t := time.NewTimer(5 * time.Millisecond)
				select {
				case <-doneCtx.Done():
					t.Stop()
				case <-t.C:
				}
			}
		}
	}

	wg.Wait()
	if len(found) == 0 {
		return nil
	}
	return found
}

// lookupLLMNR sends an RFC 4795 LLMNR reverse PTR query to 224.0.0.252:5355
// steered via localIP and waits for a unicast response from the target host.
func lookupLLMNR(ctx context.Context, localIP, ip net.IP) string {
	ip4 := ip.To4()
	if ip4 == nil || ctx.Err() != nil {
		return ""
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return ""
	}
	defer conn.Close()
	setMulticastIface(conn, localIP)

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultNameTimeout))
	}

	qname := reverseIPv4Name(ip4)
	txID := uint16(llmnrTxID.Add(1))
	query := buildDNSPTRQuery(txID, 0x0000, qname, false)

	dst := &net.UDPAddr{IP: net.ParseIP(llmnrMulticastIP), Port: llmnrPort}
	if _, err := conn.WriteToUDP(query, dst); err != nil {
		return ""
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()

	buf := make([]byte, 1024)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return ""
		}
		if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != txID {
			continue
		}
		if name := parseDNSPTRResponse(buf[:n], qname); name != "" {
			return name
		}
	}
}

func reverseIPv4Name(ip4 net.IP) string {
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", ip4[3], ip4[2], ip4[1], ip4[0])
}

func buildDNSPTRQuery(txID, flags uint16, qname string, mdnsQU bool) []byte {
	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], flags)
	binary.BigEndian.PutUint16(pkt[4:6], 1) // QDCOUNT = 1
	for _, label := range strings.Split(qname, ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)       // root label
	pkt = append(pkt, 0x00, 0x0c) // QTYPE = PTR (12)
	if mdnsQU {
		pkt = append(pkt, 0x80, 0x01) // QCLASS = IN | QU
	} else {
		pkt = append(pkt, 0x00, 0x01) // QCLASS = IN
	}
	return pkt
}

func parseDNSPTRResponse(pkt []byte, wantQName string) string {
	if len(pkt) < 12 {
		return ""
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 { // must be a response
		return ""
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 {
		return ""
	}

	off := 12
	for range qdCount {
		var ok bool
		_, off, ok = decodeDNSName(pkt, off)
		if !ok || off+4 > len(pkt) {
			return ""
		}
		off += 4
	}

	for range anCount {
		owner, next, ok := decodeDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			return ""
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			return ""
		}
		if rrType == 12 && strings.EqualFold(owner, wantQName) {
			if target, _, ok := decodeDNSName(pkt, rdataOff); ok && target != "" {
				return target
			}
		}
		off = rdataOff + rdLen
	}
	return ""
}

// parseMDNSAnswers extracts both PTR answers matching wantByQName and any A
// records (in Answer or Additional sections) matching wantIPs.
func parseMDNSAnswers(pkt []byte, wantByQName map[string]string, wantIPs map[string]struct{}) map[string]string {
	if len(pkt) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))
	totalRR := anCount + nsCount + arCount
	if totalRR == 0 {
		return nil
	}

	off := 12
	for range qdCount {
		var ok bool
		_, off, ok = decodeDNSName(pkt, off)
		if !ok || off+4 > len(pkt) {
			return nil
		}
		off += 4
	}

	var out map[string]string
	for range totalRR {
		owner, next, ok := decodeDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		switch rrType {
		case 12: // PTR
			if ipStr, wanted := wantByQName[strings.ToLower(owner)]; wanted {
				if target, _, ok := decodeDNSName(pkt, rdataOff); ok && target != "" {
					if out == nil {
						out = make(map[string]string)
					}
					out[ipStr] = target
				}
			}
		case 1: // A
			if rdLen == 4 && owner != "" && !strings.HasPrefix(owner, "_") {
				ipStr := net.IP(pkt[rdataOff : rdataOff+4]).String()
				if _, wanted := wantIPs[ipStr]; wanted {
					if out == nil {
						out = make(map[string]string)
					}
					if _, exists := out[ipStr]; !exists {
						out[ipStr] = owner
					}
				}
			}
		}
		off = rdataOff + rdLen
	}
	return out
}

// decodeDNSName decodes an RFC 1035 domain name (supporting compression pointers)
// starting at off, returning the dotted name, the offset immediately after the
// encoded name in the wire stream, and whether decoding succeeded.
func decodeDNSName(pkt []byte, off int) (string, int, bool) {
	const maxJumps = 16
	var labels []string
	cur := off
	nextOff := -1
	jumps := 0

	for {
		if cur >= len(pkt) {
			return "", 0, false
		}
		b := pkt[cur]
		if b == 0 {
			if nextOff == -1 {
				nextOff = cur + 1
			}
			break
		}
		if b&0xc0 == 0xc0 {
			if cur+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3fff)
			if ptr >= len(pkt) {
				return "", 0, false
			}
			if nextOff == -1 {
				nextOff = cur + 2
			}
			jumps++
			if jumps > maxJumps {
				return "", 0, false
			}
			cur = ptr
			continue
		}
		if b&0xc0 != 0 {
			return "", 0, false
		}
		labelLen := int(b)
		if cur+1+labelLen > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[cur+1:cur+1+labelLen]))
		cur += 1 + labelLen
		if len(labels) > 64 {
			return "", 0, false
		}
	}
	return strings.Join(labels, "."), nextOff, true
}

// nbnsWildcardQuery is the 50-byte RFC 1002 NBSTAT wildcard node-status query.
var nbnsWildcardQuery = buildNBNSWildcardQuery()

func buildNBNSWildcardQuery() []byte {
	const encodedWildcard = "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	q := make([]byte, 0, 50)
	q = append(q,
		0x00, 0x00, // transaction ID
		0x00, 0x00, // flags: query, unicast
		0x00, 0x01, // QDCOUNT = 1
		0x00, 0x00, // ANCOUNT = 0
		0x00, 0x00, // NSCOUNT = 0
		0x00, 0x00, // ARCOUNT = 0
	)
	q = append(q, byte(len(encodedWildcard)))
	q = append(q, encodedWildcard...)
	q = append(q, 0x00)
	q = append(q,
		0x00, 0x21, // QTYPE = NBSTAT
		0x00, 0x01, // QCLASS = IN
	)
	return q
}

func lookupNBNS(ctx context.Context, ip net.IP) string {
	ip4 := ip.To4()
	if ip4 == nil || ctx.Err() != nil {
		return ""
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip4, Port: nbnsPort})
	if err != nil {
		return ""
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(defaultNameTimeout))
	}

	if _, err := conn.Write(nbnsWildcardQuery); err != nil {
		return ""
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return parseNBNSNodeStatusResponse(buf[:n])
}

// parseNBNSNodeStatusResponse parses an RFC 1002 NBSTAT reply and returns the
// host's unique NetBIOS computer name (preferring suffix 0x00 Workstation, then
// 0x20 File Server, ignoring group names).
func parseNBNSNodeStatusResponse(pkt []byte) string {
	if len(pkt) < 12 {
		return ""
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if flags&0x8000 == 0 {
		return ""
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 {
		return ""
	}

	off := 12
	for range qdCount {
		var ok bool
		_, off, ok = decodeDNSName(pkt, off)
		if !ok || off+4 > len(pkt) {
			return ""
		}
		off += 4
	}

	for range anCount {
		_, next, ok := decodeDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			return ""
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			return ""
		}
		if rrType == 0x0021 && rdLen >= 1 {
			if name := parseNBNSNamesTable(pkt[rdataOff : rdataOff+rdLen]); name != "" {
				return name
			}
		}
		off = rdataOff + rdLen
	}
	return ""
}

func parseNBNSNamesTable(rdata []byte) string {
	if len(rdata) < 1 {
		return ""
	}
	count := int(rdata[0])
	entries := rdata[1:]
	if len(entries) < count*18 {
		count = len(entries) / 18
	}

	var fallback string
	for i := range count {
		entry := entries[i*18 : (i+1)*18]
		suffix := entry[15]
		nameFlags := binary.BigEndian.Uint16(entry[16:18])
		if nameFlags&0x8000 != 0 {
			continue // Group name (e.g. WORKGROUP), not computer name
		}
		raw := strings.TrimRight(string(entry[:15]), " \x00")
		name := strings.TrimSpace(models.SanitizeText(raw))
		if !validNBNSComputerName(name) {
			continue
		}
		if suffix == 0x00 {
			return name
		}
		if suffix == 0x20 && fallback == "" {
			fallback = name
		}
	}
	return fallback
}

func validNBNSComputerName(s string) bool {
	if s == "" || len(s) > 15 || s == "*" || strings.ContainsAny(s, `\/:*?"<>|`) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
