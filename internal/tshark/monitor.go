package tshark

import (
	"bufio"
	"context"
	"fmt"
	"gonetwatch/internal/models"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var fields = [...]string{
	"frame.time_epoch", "frame.len", "ip.src", "ip.dst",
	"tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
	"dns.qry.name", "tls.handshake.extensions_server_name", "http.host",
	"eth.dst", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
	"ipv6.src", "ipv6.dst",
}

// Capture runs until cancellation or failure. The callback receives only valid frames.
func Capture(ctx context.Context, iface, filter string, accept func(models.PacketData), rejected func()) error {
	args := []string{"-i", iface, "-l", "-n", "-T", "fields", "-E", "occurrence=f"}
	for _, field := range fields {
		args = append(args, "-e", field)
	}
	if filter != "" {
		args = append(args, "-f", filter)
	}
	return stream(ctx, exec.CommandContext(ctx, "tshark", args...), accept, rejected)
}

// Keep diagnostics bounded even for long sessions with repeated warnings.
type diagnostics struct{ strings.Builder }

func (d *diagnostics) Write(b []byte) (int, error) {
	d.Builder.Write(b[:min(len(b), 4096-d.Len())])
	return len(b), nil
}

func stream(ctx context.Context, cmd *exec.Cmd, accept func(models.PacketData), rejected func()) error {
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
	scanner.Buffer(nil, 1024*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		pkt, err := parsePacket(scanner.Text())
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

func parsePacket(line string) (models.PacketData, error) {
	var p models.PacketData
	f := strings.Split(line, "\t")
	if len(f) != len(fields) {
		return p, fmt.Errorf("unexpected field count: %d", len(f))
	}
	// Avoid float64 rounding of fractional epoch seconds.
	whole, fraction, decimal := strings.Cut(f[0], ".")
	sec, err := strconv.ParseUint(whole, 10, 63)
	if err != nil || len(fraction) > 9 || (decimal && fraction == "") {
		return p, fmt.Errorf("invalid epoch")
	}
	ns, err := strconv.ParseUint(fraction+strings.Repeat("0", 9-len(fraction)), 10, 32)
	if err != nil {
		return p, err
	}
	p.Timestamp = time.Unix(int64(sec), int64(ns))
	length, err := strconv.ParseUint(f[1], 10, 31)
	if err != nil || length == 0 {
		return p, fmt.Errorf("invalid frame length")
	}
	p.Length = int(length)
	p.SrcIP, p.DstIP = f[2], f[3]
	if p.SrcIP == "" && p.DstIP == "" {
		p.SrcIP, p.DstIP = f[14], f[15]
	}
	if p.SrcIP == "" {
		p.SrcIP = f[12]
	}
	if p.DstIP == "" {
		p.DstIP = f[13]
	}
	p.Protocol = "OTHER"
	for i, proto := range []string{"TCP", "UDP"} {
		src, dst := f[4+i*2], f[5+i*2]
		if src == "" && dst == "" {
			continue
		}
		s, e1 := strconv.ParseUint(src, 10, 16)
		d, e2 := strconv.ParseUint(dst, 10, 16)
		if e1 != nil || e2 != nil {
			return p, fmt.Errorf("invalid %s ports", proto)
		}
		p.Protocol, p.SrcPort, p.DstPort = proto, int(s), int(d)
		break
	}
	p.Hostname = f[9]
	if p.Hostname == "" {
		p.Hostname = f[8]
	}
	if p.Hostname == "" {
		p.Hostname = f[10]
	}
	p.EthDst = f[11]
	return p, nil
}
