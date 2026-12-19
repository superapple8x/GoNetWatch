package tshark

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"gonetwatch/internal/models"
	"math"
	"os"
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
	if !models.IsPlainASCIIBytes(b) {
		s := models.SanitizeText(string(b))
		if si == nil || s == "" {
			return s
		}
		if existing, ok := si.m[s]; ok {
			return existing
		}
		if len(si.m) < maxInternEntries {
			if si.m == nil {
				si.m = make(map[string]string, 256)
			}
			si.m[s] = s
		}
		return s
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

func streamPipeline(ctx context.Context, dumpcapCmd, tsharkCmd *exec.Cmd, accept func(models.PacketData), rejected func(), withSLL bool) error {
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("capture pipe: %w", err)
	}

	var dumpcapStderr, tsharkStderr diagnostics
	dumpcapCmd.Stdout = pipeW
	dumpcapCmd.Stderr = &dumpcapStderr
	tsharkCmd.Stdin = pipeR
	tsharkCmd.Stderr = &tsharkStderr

	out, err := tsharkCmd.StdoutPipe()
	if err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		return fmt.Errorf("tshark stdout: %w", err)
	}
	if err := startWithZeroCaps(tsharkCmd); err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		return fmt.Errorf("start tshark: %w", err)
	}
	if err := dumpcapCmd.Start(); err != nil {
		_ = pipeR.Close()
		_ = pipeW.Close()
		_ = tsharkCmd.Process.Kill()
		_ = tsharkCmd.Wait()
		return fmt.Errorf("start dumpcap: %w", err)
	}
	// Close the parent's pipe ends so EOF propagates cleanly if either child exits.
	_ = pipeR.Close()
	_ = pipeW.Close()

	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, scannerInitBuf), scannerMaxBuf)
	var ips, hosts, macs, fps stringInterner
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		pkt, err := parseFingerprintPacket(scanner.Bytes(), &ips, &hosts, &macs, &fps, withSLL)
		if err != nil {
			rejected()
			continue
		}
		accept(pkt)
	}
	if ctx.Err() != nil || scanner.Err() != nil {
		if dumpcapCmd.Process != nil {
			_ = dumpcapCmd.Process.Kill()
		}
		if tsharkCmd.Process != nil {
			_ = tsharkCmd.Process.Kill()
		}
	}
	tsharkErr := tsharkCmd.Wait()
	if dumpcapCmd.Process != nil {
		_ = dumpcapCmd.Process.Kill()
	}
	dumpcapErr := dumpcapCmd.Wait()

	switch {
	case ctx.Err() != nil:
		return nil
	case scanner.Err() != nil:
		return fmt.Errorf("read tshark: %w", scanner.Err())
	case dumpcapErr != nil:
		msg := strings.TrimSpace(dumpcapStderr.String())
		if msg == "" {
			msg = strings.TrimSpace(tsharkStderr.String())
		}
		return fmt.Errorf("dumpcap: %w: %s", dumpcapErr, msg)
	case tsharkErr != nil:
		return fmt.Errorf("tshark: %w: %s", tsharkErr, strings.TrimSpace(tsharkStderr.String()))
	default:
		msg := strings.TrimSpace(tsharkStderr.String())
		if msg == "" {
			msg = strings.TrimSpace(dumpcapStderr.String())
		}
		return fmt.Errorf("tshark stopped unexpectedly: %s", msg)
	}
}

func stream(ctx context.Context, cmd *exec.Cmd, accept func(models.PacketData), rejected func(), withSLL bool) error {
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
		pkt, err := parseFingerprintPacket(scanner.Bytes(), &ips, &hosts, &macs, &fps, withSLL)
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

func decodeBaseFields(f [][]byte, ips, hosts, macs *stringInterner) (models.PacketData, error) {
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
	p.SNI, p.HTTPHost = sni, http
	if (p.SrcPort == 53 || p.DstPort == 53) && (question != "" || len(f[len(fields)]) > 0) {
		p.DNS = decodeDNS(question, f[len(fields):len(fields)+len(dnsFields)])
		p.DNSInvalid = p.DNS == nil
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
