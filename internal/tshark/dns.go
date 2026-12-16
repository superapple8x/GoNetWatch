package tshark

import (
	"context"
	"os/exec"
	"strconv"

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
	if name == "" || string(f[2]) != "0" || string(f[5]) != "1" {
		return nil
	}
	id, e1 := strconv.ParseUint(string(f[0]), 0, 16)
	reply, e2 := strconv.ParseBool(string(f[1]))
	tc, e3 := strconv.ParseBool(string(f[3]))
	typ, e4 := strconv.ParseUint(string(f[6]), 0, 16)
	class, e5 := strconv.ParseUint(string(f[7]), 0, 16)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return nil
	}
	var code uint64
	if reply {
		var err error
		code, err = strconv.ParseUint(string(f[4]), 0, 4)
		if err != nil {
			return nil
		}
	}
	return &models.DNSMessage{Name: name, ID: uint16(id), Type: uint16(typ), Class: uint16(class), Response: reply, Truncated: tc, Code: uint8(code)}
}
