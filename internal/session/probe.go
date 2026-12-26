package session

import (
	"context"
	"log/slog"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"gonetwatch/internal/spoofer"
)

// Active probe burst: once per MITM session, dial the target so its replies
// (TCP SYN-ACK/RST, NBNS node status, ICMP echo) reach the capture and give
// the fingerprint pipeline instant OS evidence. The MITM capture filter
// "not ether src <HostMAC>" excludes our own host-sourced probe packets
// while the target's replies are target-MAC-sourced and captured, so plain
// net package dials suffice — no raw packet crafting, no spoofer involvement.

// defaultProbeTCPPorts lists the TCP ports dialed during the burst. Covers
// Windows (445/135/139), Linux/macOS/routers/IoT (22/80/443), Android ADB
// (5555), Chromecast/Android TV (8008/8009), and iOS/iPadOS lockdownd (62078).
// Kept as a package-level var so tests can substitute a local listener port.
var defaultProbeTCPPorts = []int{445, 135, 139, 22, 80, 443, 5555, 8008, 8009, 62078}

const (
	defaultProbeDelay       = 2 * time.Second // let the ARP poison settle
	defaultProbeDialTimeout = 1500 * time.Millisecond
	defaultProbeNBNSPort    = 137
	defaultProbeSSDPPort    = 1900
	// probeICMPCtxMargin bounds the ping subprocess context beyond
	// DialTimeout so ping's own -W timeout fires first.
	probeICMPCtxMargin = 500 * time.Millisecond
)

// ssdpMSearchQuery is a standard unicast UPnP/SSDP M-SEARCH request.
var ssdpMSearchQuery = []byte(
	"M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: ssdp:all\r\n" +
		"\r\n",
)

// probeConfig tunes runActiveProbeBurst. Zero fields fall back to the
// package defaults, so probeConfig{Disable: x} is a valid minimal literal.
type probeConfig struct {
	Delay       time.Duration
	DialTimeout time.Duration
	TCPPorts    []int
	NBNSPort    int
	SSDPPort    int
	Disable     bool
}

func (c probeConfig) withDefaults() probeConfig {
	if c.Delay <= 0 {
		c.Delay = defaultProbeDelay
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = defaultProbeDialTimeout
	}
	if len(c.TCPPorts) == 0 {
		c.TCPPorts = append([]int(nil), defaultProbeTCPPorts...)
	}
	if c.NBNSPort <= 0 {
		c.NBNSPort = defaultProbeNBNSPort
	}
	if c.SSDPPort <= 0 {
		c.SSDPPort = defaultProbeSSDPPort
	}
	return c
}

// nbnsNodeStatusQuery is the well-known 50-byte RFC 1002 NBSTAT node-status
// query for the wildcard name (nmap-style): 12-byte header with QDCOUNT=1,
// the nibble-encoded wildcard name "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ("*"
// plus fifteen NUL bytes) with its length byte and DNS root-label
// terminator, then QTYPE NBSTAT (0x0021) and QCLASS IN (0x0001). Windows
// replies with its computer name, which tshark extracts as nbns.name.
var nbnsNodeStatusQuery = buildNBNSNodeStatusQuery()

func buildNBNSNodeStatusQuery() []byte {
	const encodedWildcard = "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	q := make([]byte, 0, 50)
	q = append(q,
		0x00, 0x00, // transaction ID
		0x00, 0x00, // flags: query, unicast, recursion not desired
		0x00, 0x01, // QDCOUNT = 1
		0x00, 0x00, // ANCOUNT = 0
		0x00, 0x00, // NSCOUNT = 0
		0x00, 0x00, // ARCOUNT = 0
	)
	q = append(q, byte(len(encodedWildcard))) // 0x20 name length
	q = append(q, encodedWildcard...)
	q = append(q, 0x00) // root-label terminator (DNS message format)
	q = append(q,
		0x00, 0x21, // QTYPE: NBSTAT node status
		0x00, 0x01, // QCLASS: IN
	)
	return q
}

// runActiveProbeBurst fires a single best-effort probe burst at target, once
// per call. It waits cfg.Delay (or ctx cancellation) and returns without
// probing when the burst is disabled, target is empty, the engine is nil or
// paused, or ctx is done. All probes then run concurrently and never
// propagate errors; the whole burst is bounded by roughly
// cfg.Delay + cfg.DialTimeout.
func runActiveProbeBurst(ctx context.Context, target string, engine *spoofer.Engine, cfg probeConfig) {
	cfg = cfg.withDefaults()
	if cfg.Disable || target == "" || engine == nil || engine.IsPaused() {
		return
	}
	timer := time.NewTimer(cfg.Delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	if ctx.Err() != nil || engine.IsPaused() {
		return
	}
	slog.Debug("active probe burst", "target", target, "tcp_ports", cfg.TCPPorts, "nbns_port", cfg.NBNSPort)
	var wg sync.WaitGroup
	for _, port := range cfg.TCPPorts {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			probeTCP(ctx, target, port, cfg.DialTimeout)
		}(port)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		probeNBNS(ctx, target, cfg.NBNSPort, cfg.DialTimeout)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		probeSSDP(ctx, target, cfg.SSDPPort, cfg.DialTimeout)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		probeICMP(ctx, target, cfg.DialTimeout)
	}()
	wg.Wait()
}

// probeTCP dials one TCP port; the kernel sends the SYN and the target's
// SYN-ACK or RST reply is captured and analyzed. Best-effort: any error is
// only logged. DialContext is the ctx-aware form of net.DialTimeout with the
// same cfg.DialTimeout bound.
func probeTCP(ctx context.Context, target string, port int, timeout time.Duration) {
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		slog.Debug("active probe tcp", "target", addr, "error", err)
		return
	}
	conn.Close()
	slog.Debug("active probe tcp connected", "target", addr)
}

// probeNBNS sends the NBSTAT node-status query to the target's NBNS port and
// reads at most one reply (bounded by timeout) so the exchange stays quiet.
// Best-effort: any error is only logged.
func probeNBNS(ctx context.Context, target string, port int, timeout time.Duration) {
	if ctx.Err() != nil {
		return
	}
	ip := net.ParseIP(target)
	if ip == nil {
		slog.Debug("active probe nbns: unparsable target", "target", target)
		return
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		slog.Debug("active probe nbns dial", "target", target, "port", port, "error", err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write(nbnsNodeStatusQuery); err != nil {
		slog.Debug("active probe nbns write", "target", target, "port", port, "error", err)
		return
	}
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	if _, err := conn.Read(buf); err != nil {
		slog.Debug("active probe nbns read", "target", target, "port", port, "error", err)
	}
}

// probeSSDP sends a unicast UPnP/SSDP M-SEARCH request to the target's SSDP
// port so UPnP-speaking devices (TVs, routers, printers, Android TV, Windows
// media sharing) reply with a SERVER: header that tshark extracts as http.server.
func probeSSDP(ctx context.Context, target string, port int, timeout time.Duration) {
	if ctx.Err() != nil {
		return
	}
	ip := net.ParseIP(target)
	if ip == nil {
		slog.Debug("active probe ssdp: unparsable target", "target", target)
		return
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		slog.Debug("active probe ssdp dial", "target", target, "port", port, "error", err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write(ssdpMSearchQuery); err != nil {
		slog.Debug("active probe ssdp write", "target", target, "port", port, "error", err)
		return
	}
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	if _, err := conn.Read(buf); err != nil {
		slog.Debug("active probe ssdp read", "target", target, "port", port, "error", err)
	}
}

// probeICMP sends a single ICMP echo via the system ping binary when one is
// available; it is skipped silently otherwise. Best-effort: any error is
// only logged.
func probeICMP(ctx context.Context, target string, timeout time.Duration) {
	path, err := exec.LookPath("ping")
	if err != nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, timeout+probeICMPCtxMargin)
	defer cancel()
	// -c 1: one echo request; -W 2: per-reply wait in seconds (iputils).
	if err := exec.CommandContext(pctx, path, "-c", "1", "-W", "2", target).Run(); err != nil {
		slog.Debug("active probe icmp", "target", target, "error", err)
	}
}
