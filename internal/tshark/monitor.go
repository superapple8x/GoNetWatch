package tshark

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"gonetwatch/internal/models"
	"math"
	"os/exec"
	"strings"
	"time"
)

var fields = [...]string{
	"frame.time_epoch", "frame.len", "ip.src", "ip.dst",
	"tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
	"dns.qry.name", "tls.handshake.extensions_server_name", "http.host",
	"eth.dst", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
	"ipv6.src", "ipv6.dst", "eth.src",
}

// Disable stateful reassembly, defragmentation, and TCP sequence analysis
// that GoNetWatch never queries, avoiding heavy CPU and unbounded RAM growth.
var tsharkPrefs = [...]string{
	"tcp.desegment_tcp_streams:FALSE",
	"tcp.analyze_sequence_numbers:FALSE",
	"http.desegment_headers:FALSE",
	"http.desegment_body:FALSE",
	"tls.desegment_ssl_records:FALSE",
	"tls.desegment_ssl_application_data:FALSE",
	"dns.desegment_dns_messages:FALSE",
	"ip.defragment:FALSE",
	"ipv6.defragment:FALSE",
}

const (
	// Cap captured bytes per frame to avoid copying 16-64 KiB GRO/TSO super-frames
	// while keeping standard MTU payloads (DNS, HTTP Host, TLS ClientHello SNI) intact.
	// frame.len still reports the original wire length.
	captureSnapLen = "2048"
	// Enlarge the kernel capture ring buffer (MiB) to absorb traffic bursts.
	captureBufferMiB = "8"
	// Periodically reset TShark's epan session state so long runs stay memory-bounded.
	captureSessionReset = "100000"

	scannerInitBuf   = 64 * 1024
	scannerMaxBuf    = 1024 * 1024
	maxInternEntries = 16384
)

var (
	errInvalidUint = errors.New("invalid unsigned integer")
	broadcastMAC   = []byte("ff:ff:ff:ff:ff:ff")
	pow10          = [10]uint64{
		1, 10, 100, 1_000, 10_000, 100_000,
		1_000_000, 10_000_000, 100_000_000, 1_000_000_000,
	}
)

func captureArgs(iface, filter string) []string {
	return captureArgsWithSnapLen(iface, filter, captureSnapLen)
}

func captureArgsWithSnapLen(iface, filter, snapLen string) []string {
	args := make([]string, 0, 14+len(tsharkPrefs)*2+len(fields)*2+2)
	// Keep -l so low-traffic links do not stall inside C stdio's 4-8 KiB pipe buffer
	// and arrive past the 1-second late-frame window.
	args = append(args,
		"-i", iface,
		"-s", snapLen,
		"-B", captureBufferMiB,
		"-M", captureSessionReset,
		"-l", "-n",
		"-T", "fields", "-E", "occurrence=f",
	)
	for _, pref := range tsharkPrefs {
		args = append(args, "-o", pref)
	}
	for _, field := range fields {
		args = append(args, "-e", field)
	}
	if filter != "" {
		args = append(args, "-f", filter)
	}
	return args
}

// Capture runs until cancellation or failure. The callback receives only valid frames.
func Capture(ctx context.Context, iface, filter string, accept func(models.PacketData), rejected func()) error {
	return stream(ctx, exec.CommandContext(ctx, "tshark", captureArgs(iface, filter)...), accept, rejected)
}

// Keep diagnostics bounded even for long sessions with repeated warnings.
type diagnostics struct{ strings.Builder }

func (d *diagnostics) Write(b []byte) (int, error) {
	d.Builder.Write(b[:min(len(b), 4096-d.Len())])
	return len(b), nil
}

// stringInterner deduplicates repeated IP/hostname strings parsed from []byte
// without allocating on cache hits (via Go's m[string(b)] lookup optimization)
// and without retaining the underlying scanner line buffer.
type stringInterner struct {
	m map[string]string
}

func (si *stringInterner) get(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if si == nil {
		return string(b)
	}
	if s, ok := si.m[string(b)]; ok {
		return s
	}
	s := string(b)
	if len(si.m) < maxInternEntries {
		if si.m == nil {
			si.m = make(map[string]string, 256)
		}
		si.m[s] = s
	}
	return s
}

// getLower is used for MAC addresses: tshark normally emits lowercase, but
// normalize so callers can compare against a lowercase target MAC.
func (si *stringInterner) getLower(b []byte) string {
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			return si.get(bytes.ToLower(b))
		}
	}
	return si.get(b)
}

type captureLayout uint8

const (
	layoutLegacy captureLayout = iota
	layoutDNS
	layoutFingerprint    // 17 base + 8 DNS + 6 L3/L4 scalars + 8 rare = 39 fields
	layoutFingerprintAny // 39 + sll.src.eth before rare tail = 40 fields
)

func stream(ctx context.Context, cmd *exec.Cmd, accept func(models.PacketData), rejected func()) error {
	return streamMode(ctx, cmd, accept, rejected, layoutLegacy)
}

func streamLayout(ctx context.Context, cmd *exec.Cmd, accept func(models.PacketData), rejected func(), passive bool) error {
	mode := layoutLegacy
	if passive {
		mode = layoutDNS
	}
	return streamMode(ctx, cmd, accept, rejected, mode)
}

func streamMode(ctx context.Context, cmd *exec.Cmd, accept func(models.PacketData), rejected func(), mode captureLayout) error {
	var stderr diagnostics
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("tshark stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tshark: %w", err)
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, scannerInitBuf), scannerMaxBuf)
	var ips, hosts, macs, fps stringInterner
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		pkt, err := parseMode(scanner.Bytes(), &ips, &hosts, &macs, &fps, mode)
		if err != nil {
			rejected()
			continue
		}
		accept(pkt)
	}
	if scanner.Err() != nil {
		// A child blocked writing to an unread pipe would never exit on its own.
		_ = cmd.Process.Kill()
	}
	err = cmd.Wait()
	switch {
	case ctx.Err() != nil:
		return nil
	case scanner.Err() != nil:
		return fmt.Errorf("read tshark: %w", scanner.Err())
	case err != nil:
		return fmt.Errorf("tshark: %w: %s", err, strings.TrimSpace(stderr.String()))
	default:
		return fmt.Errorf("tshark stopped unexpectedly: %s", strings.TrimSpace(stderr.String()))
	}
}

func parseMode(line []byte, ips, hosts, macs, fps *stringInterner, mode captureLayout) (models.PacketData, error) {
	switch mode {
	case layoutLegacy:
		return parseLayout(line, ips, hosts, macs, false)
	case layoutDNS:
		return parseLayout(line, ips, hosts, macs, true)
	case layoutFingerprint:
		return parseFingerprintPacket(line, ips, hosts, macs, fps, false)
	case layoutFingerprintAny:
		return parseFingerprintPacket(line, ips, hosts, macs, fps, true)
	default:
		return models.PacketData{}, fmt.Errorf("unknown capture layout: %d", mode)
	}
}

func parsePacket(line string) (models.PacketData, error) {
	return parsePacketBytes([]byte(line), nil, nil, nil)
}

func parsePacketBytes(line []byte, ips, hosts, macs *stringInterner) (models.PacketData, error) {
	return parseLayout(line, ips, hosts, macs, false)
}

func parseLayout(line []byte, ips, hosts, macs *stringInterner, passive bool) (models.PacketData, error) {
	var columns [len(fields) + len(dnsFields)][]byte
	f := columns[:len(fields)]
	if passive {
		f = columns[:]
	}
	rest := line
	for i := 0; i < len(f)-1; i++ {
		idx := bytes.IndexByte(rest, '\t')
		if idx < 0 {
			return models.PacketData{}, fmt.Errorf("unexpected field count: %d", i+1)
		}
		f[i] = rest[:idx]
		rest = rest[idx+1:]
	}
	if bytes.IndexByte(rest, '\t') >= 0 {
		return models.PacketData{}, fmt.Errorf("unexpected field count: >%d", len(f))
	}
	f[len(f)-1] = rest
	return decodeBaseFields(f, ips, hosts, macs, passive)
}

func decodeBaseFields(f [][]byte, ips, hosts, macs *stringInterner, withDNS bool) (models.PacketData, error) {
	var p models.PacketData

	// Avoid float64 rounding of fractional epoch seconds.
	whole, fraction := f[0], []byte(nil)
	decimal := false
	if dot := bytes.IndexByte(f[0], '.'); dot >= 0 {
		whole = f[0][:dot]
		fraction = f[0][dot+1:]
		decimal = true
	}
	sec, err := parseUintBytes(whole, math.MaxInt64)
	if err != nil || len(fraction) > 9 || (decimal && len(fraction) == 0) {
		return p, fmt.Errorf("invalid epoch")
	}
	var ns uint64
	if len(fraction) > 0 {
		rawNS, err := parseUintBytes(fraction, 999_999_999)
		if err != nil {
			return p, err
		}
		ns = rawNS * pow10[9-len(fraction)]
	}
	p.Timestamp = time.Unix(int64(sec), int64(ns))

	length, err := parseUintBytes(f[1], math.MaxInt32)
	if err != nil || length == 0 {
		return p, fmt.Errorf("invalid frame length")
	}
	p.Length = int(length)

	srcIP, dstIP := f[2], f[3]
	if len(srcIP) == 0 && len(dstIP) == 0 {
		srcIP, dstIP = f[14], f[15]
	}
	if len(srcIP) == 0 {
		srcIP = f[12]
	}
	if len(dstIP) == 0 {
		dstIP = f[13]
	}
	p.SrcIP = ips.get(srcIP)
	p.DstIP = ips.get(dstIP)
	p.SrcMAC = macs.getLower(f[16])

	if len(f[4]) > 0 || len(f[5]) > 0 {
		s, e1 := parseUintBytes(f[4], math.MaxUint16)
		d, e2 := parseUintBytes(f[5], math.MaxUint16)
		if e1 != nil || e2 != nil {
			return p, fmt.Errorf("invalid TCP ports")
		}
		p.Protocol, p.SrcPort, p.DstPort = "TCP", int(s), int(d)
	} else if len(f[6]) > 0 || len(f[7]) > 0 {
		s, e1 := parseUintBytes(f[6], math.MaxUint16)
		d, e2 := parseUintBytes(f[7], math.MaxUint16)
		if e1 != nil || e2 != nil {
			return p, fmt.Errorf("invalid UDP ports")
		}
		p.Protocol, p.SrcPort, p.DstPort = "UDP", int(s), int(d)
	} else {
		p.Protocol = "OTHER"
	}

	sni, question, http := hosts.get(f[9]), hosts.get(f[8]), hosts.get(f[10])
	p.Hostname = sni
	if p.Hostname == "" {
		p.Hostname = question
	}
	if p.Hostname == "" {
		p.Hostname = http
	}
	if withDNS {
		p.SNI, p.HTTPHost = sni, http
		if (p.SrcPort == 53 || p.DstPort == 53) && (question != "" || len(f[len(fields)]) > 0) {
			p.DNS = decodeDNS(question, f[len(fields):len(fields)+len(dnsFields)])
			p.DNSInvalid = p.DNS == nil
		}
	}
	p.IsBroadcast = isBroadcastMAC(f[11])
	return p, nil
}

func parseUintBytes(b []byte, maxVal uint64) (uint64, error) {
	if len(b) == 0 {
		return 0, errInvalidUint
	}
	var n uint64
	cutoff := maxVal / 10
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, errInvalidUint
		}
		if n > cutoff {
			return 0, errInvalidUint
		}
		n = n*10 + uint64(c-'0')
		if n > maxVal {
			return 0, errInvalidUint
		}
	}
	return n, nil
}

func isBroadcastMAC(b []byte) bool {
	if len(b) != len(broadcastMAC) {
		return false
	}
	for i := range broadcastMAC {
		c := b[i]
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		if c != broadcastMAC[i] {
			return false
		}
	}
	return true
}
