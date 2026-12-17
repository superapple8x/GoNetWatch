package tshark

import (
	"context"
	"math"
	"os/exec"

	"gonetwatch/internal/models"
)

var dnsFields = [...]string{"dns.id", "dns.flags.response", "dns.flags.opcode", "dns.flags.truncated", "dns.flags.rcode", "dns.count.queries", "dns.qry.type", "dns.qry.class"}

func dnsCaptureArgs(iface, filter string) []string {
	args := captureArgs(iface, "")
	for _, f := range dnsFields {
		args = append(args, "-e", f)
	}
	if filter != "" {
		args = append(args, "-f", filter)
	}
	return args
}

// CaptureWithDNS pairs the extended DNS field layout with its decoder.
func CaptureWithDNS(ctx context.Context, iface, filter string, accept func(models.PacketData), rejected func()) error {
	return streamLayout(ctx, exec.CommandContext(ctx, "tshark", dnsCaptureArgs(iface, filter)...), accept, rejected, true)
}

func decodeDNS(name string, f [][]byte) *models.DNSMessage {
	if name == "" || len(f[2]) != 1 || f[2][0] != '0' || len(f[5]) != 1 || f[5][0] != '1' {
		return nil
	}
	if len(f[1]) == 0 || len(f[3]) == 0 {
		return nil
	}
	id, e1 := parseHexOrDecUintBytes(f[0], math.MaxUint16)
	reply, ok2 := parseBoolFlag(f[1])
	tc, ok3 := parseBoolFlag(f[3])
	typ, e4 := parseHexOrDecUintBytes(f[6], math.MaxUint16)
	class, e5 := parseHexOrDecUintBytes(f[7], math.MaxUint16)
	if e1 != nil || !ok2 || !ok3 || e4 != nil || e5 != nil {
		return nil
	}
	var code uint64
	if reply {
		var err error
		code, err = parseHexOrDecUintBytes(f[4], 15)
		if err != nil {
			return nil
		}
	}
	return &models.DNSMessage{Name: name, ID: uint16(id), Type: uint16(typ), Class: uint16(class), Response: reply, Truncated: tc, Code: uint8(code)}
}
