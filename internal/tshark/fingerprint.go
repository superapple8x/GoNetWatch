package tshark

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os/exec"

	"gonetwatch/internal/models"
)

const (
	// Raise snapshot length for the fingerprint layout so GRO-coalesced
	// post-quantum TLS ClientHellos (>2 KiB) survive intact for JA4/JA3.
	fingerprintSnapLen = "4096"

	fpSLLField = "sll.src.eth"
)

// Always-present / common L3+L4 fields placed before the rare handshake/broadcast tail.
var fpScalarFields = [...]string{
	"ip.ttl",
	"ip.flags.df",
	"ipv6.hlim",
	"tcp.flags",
	"tcp.window_size_value",
	"tcp.options",
}

// Rare handshake/broadcast fields placed at the end so empty tails fast-skip
// with a single bytes.Equal while preserving exact column-count validation.
var fpRareFields = [...]string{
	"tls.handshake.ja4",
	"tls.handshake.ja3",
	"http.user_agent",
	"dhcp.option.dhcp",
	"dhcp.hw.mac_addr",
	"dhcp.option.vendor_class_id",
	"dhcp.option.hostname",
	// nbns.name is the echoed query name (active NBSTAT probes turn it into
	// wildcard garbage like "*<00><00>..."); nbns.netbios_name is the NBSTAT
	// RDATA names table carrying the responder's own registered names.
	"nbns.name",
	"nbns.netbios_name",
	// http.server carries SSDP SERVER: headers on UDP/1900 (tshark dissects SSDP
	// using the HTTP dissector); callers must gate on UDP/1900 so remote web
	// servers on TCP/80 are never attributed to a LAN device.
	"http.server",
}

// len(fpRareFields)-1 tabs: the all-empty rare tail used by the fast path.
var emptyRareTail = []byte("\t\t\t\t\t\t\t\t\t")

const (
	fpScalarStart     = len(fields) + len(dnsFields)
	fpRareStart       = fpScalarStart + len(fpScalarFields)
	fpRareStartWithSL = fpRareStart + 1
	fpTotalCols       = fpRareStart + len(fpRareFields)
	fpTotalColsWithSL = fpRareStartWithSL + len(fpRareFields)
)

func fingerprintCaptureArgs(iface, filter string) []string {
	args := captureArgsWithSnapLen(iface, "", fingerprintSnapLen)
	for _, f := range dnsFields {
		args = append(args, "-e", f)
	}
	for _, f := range fpScalarFields {
		args = append(args, "-e", f)
	}
	if iface == "any" {
		args = append(args, "-e", fpSLLField)
	}
	for _, f := range fpRareFields {
		args = append(args, "-e", f)
	}
	if filter != "" {
		args = append(args, "-f", filter)
	}
	return args
}

// CaptureWithFingerprints pairs the passive DNS + fingerprint field layout with its decoder.
// When running as root (e.g. MITM mode), it enforces privilege separation by
// running dumpcap as an unprivileged user with only CAP_NET_RAW piped into an
// unprivileged tshark (-r -) with zero capabilities. When non-root and a
// sibling dumpcap is executable (e.g. systemd service or wireshark group), it
// uses the same split pipeline with tshark stripped of ambient capabilities.
func CaptureWithFingerprints(ctx context.Context, iface, filter string, accept func(models.PacketData), rejected func()) error {
	tsharkPath, err := lookPathBinary("tshark")
	if err != nil {
		return fmt.Errorf("resolve tshark: %w", err)
	}
	withSLL := iface == "any"

	if geteuid() == 0 {
		dumpcapPath, err := lookPathBinary("dumpcap")
		if err != nil {
			return fmt.Errorf("resolve dumpcap for privilege-separated capture: %w", err)
		}
		uid, gid, err := resolveUnprivilegedAccount()
		if err != nil {
			return err
		}
		dumpcapCmd := exec.CommandContext(ctx, dumpcapPath, dumpcapCaptureArgs(iface, filter)...)
		configureElevatedDumpcap(dumpcapCmd, dumpcapPath, uid, gid)

		tsharkCmd := exec.CommandContext(ctx, tsharkPath, fingerprintDissectArgs(withSLL)...)
		configureElevatedTShark(tsharkCmd, uid, gid)

		return streamPipeline(ctx, dumpcapCmd, tsharkCmd, accept, rejected, withSLL)
	}

	if dumpcapPath, ok := findSiblingDumpcap(tsharkPath); ok {
		dumpcapCmd := exec.CommandContext(ctx, dumpcapPath, dumpcapCaptureArgs(iface, filter)...)
		dumpcapCmd.Env = dumpcapEnv

		tsharkCmd := exec.CommandContext(ctx, tsharkPath, fingerprintDissectArgs(withSLL)...)
		tsharkCmd.Env = unprivilegedTSharkEnv

		return streamPipeline(ctx, dumpcapCmd, tsharkCmd, accept, rejected, withSLL)
	}

	return stream(ctx, exec.CommandContext(ctx, tsharkPath, fingerprintCaptureArgs(iface, filter)...), accept, rejected, withSLL)
}

func parseFingerprintPacket(line []byte, ips, hosts, macs, fps *stringInterner, withSLL bool) (models.PacketData, error) {
	var columns [fpTotalColsWithSL][]byte
	rareStart := fpRareStart
	totalCols := fpTotalCols
	if withSLL {
		rareStart = fpRareStartWithSL
		totalCols = fpTotalColsWithSL
	}

	rest := line
	for i := 0; i < rareStart; i++ {
		idx := bytes.IndexByte(rest, '\t')
		if idx < 0 {
			return models.PacketData{}, fmt.Errorf("unexpected field count: %d", i+1)
		}
		columns[i] = rest[:idx]
		rest = rest[idx+1:]
	}

	rareEmpty := bytes.Equal(rest, emptyRareTail)
	if !rareEmpty {
		for i := rareStart; i < totalCols-1; i++ {
			idx := bytes.IndexByte(rest, '\t')
			if idx < 0 {
				return models.PacketData{}, fmt.Errorf("unexpected field count: %d", i+1)
			}
			columns[i] = rest[:idx]
			rest = rest[idx+1:]
		}
		if bytes.IndexByte(rest, '\t') >= 0 {
			return models.PacketData{}, fmt.Errorf("unexpected field count: >%d", totalCols)
		}
		columns[totalCols-1] = rest
	}

	p, err := decodeBaseFields(columns[:fpScalarStart], ips, hosts, macs)
	if err != nil {
		return p, err
	}

	// On Linux cooked captures (-i any), fall back to sll.src.eth when eth.src is absent.
	if withSLL && p.SrcMAC == "" && len(columns[fpRareStart]) > 0 {
		p.SrcMAC = macs.getLower(columns[fpRareStart])
	}

	// Decode always-present L3/L4 scalars inline (zero allocations).
	sc := columns[fpScalarStart:fpRareStart]
	ttlBytes := sc[0] // ip.ttl
	if len(ttlBytes) == 0 {
		ttlBytes = sc[2] // ipv6.hlim
	}
	if len(ttlBytes) > 0 {
		ttl, err := parseUintBytes(ttlBytes, math.MaxUint8)
		if err != nil {
			return p, fmt.Errorf("invalid TTL")
		}
		p.TTL = uint8(ttl)
	}
	if len(sc[1]) > 0 { // ip.flags.df
		df, ok := parseBoolFlag(sc[1])
		if !ok {
			return p, fmt.Errorf("invalid DF flag")
		}
		p.DF = df
	}
	if len(sc[3]) > 0 { // tcp.flags
		flags, err := parseHexOrDecUintBytes(sc[3], math.MaxUint16)
		if err != nil {
			return p, fmt.Errorf("invalid TCP flags")
		}
		p.TCPFlags = uint16(flags)
	}
	if len(sc[4]) > 0 { // tcp.window_size_value
		win, err := parseUintBytes(sc[4], math.MaxUint16)
		if err != nil {
			return p, fmt.Errorf("invalid TCP window")
		}
		p.TCPWindow = uint16(win)
	}

	// Decode TCP option bytes on any SYN-flagged packet (initial SYN or SYN-ACK)
	// so active probes can classify the responder's stack from its SYN-ACK reply.
	var synOpts [40]byte
	var synOptsLen int
	if p.IsSYN() && len(sc[5]) > 0 {
		n, ok := decodeHexInto(synOpts[:], sc[5])
		if !ok {
			return p, fmt.Errorf("invalid TCP options")
		}
		synOptsLen = n
	}

	if synOptsLen == 0 && rareEmpty {
		return p, nil
	}

	fp := &models.FingerprintData{}
	if synOptsLen > 0 {
		fp.TCPOptions = synOpts
		fp.TCPOptionsLen = uint8(synOptsLen)
	}
	if !rareEmpty {
		r := columns[rareStart:totalCols]
		fp.JA4 = fps.get(r[0])
		fp.JA3 = fps.get(r[1])
		fp.UserAgent = fps.get(r[2])
		if len(r[3]) > 0 {
			msgType, err := parseUintBytes(r[3], math.MaxUint8)
			if err != nil {
				return p, fmt.Errorf("invalid DHCP message type")
			}
			fp.DHCPMsgType = uint8(msgType)
		}
		fp.DHCPClientMAC = macs.getLower(r[4])
		fp.DHCPVendorClass = fps.get(r[5])
		fp.DHCPHostname = fps.get(r[6])
		fp.NBNSName = fps.get(r[7])
		fp.NBNSNetbiosName = fps.get(r[8])
		fp.HTTPServer = fps.get(r[9])
	}
	p.FP = fp
	return p, nil
}

func parseBoolFlag(b []byte) (bool, bool) {
	switch len(b) {
	case 0:
		return false, true
	case 1:
		if b[0] == '1' {
			return true, true
		}
		if b[0] == '0' {
			return false, true
		}
	case 4:
		if (b[0] == 'T' || b[0] == 't') && b[1] == 'r' && b[2] == 'u' && b[3] == 'e' {
			return true, true
		}
	case 5:
		if (b[0] == 'F' || b[0] == 'f') && b[1] == 'a' && b[2] == 'l' && b[3] == 's' && b[4] == 'e' {
			return false, true
		}
	}
	return false, false
}

func parseHexOrDecUintBytes(b []byte, maxVal uint64) (uint64, error) {
	if len(b) >= 2 && b[0] == '0' && (b[1] == 'x' || b[1] == 'X') {
		b = b[2:]
		if len(b) == 0 {
			return 0, errInvalidUint
		}
		var n uint64
		cutoff := maxVal / 16
		for _, c := range b {
			v, ok := hexNibble(c)
			if !ok || n > cutoff {
				return 0, errInvalidUint
			}
			n = n*16 + uint64(v)
			if n > maxVal {
				return 0, errInvalidUint
			}
		}
		return n, nil
	}
	return parseUintBytes(b, maxVal)
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// decodeHexInto decodes contiguous or colon-separated hex bytes into dst with zero allocations.
func decodeHexInto(dst, src []byte) (int, bool) {
	n := 0
	var hi byte
	haveHi := false
	for _, c := range src {
		if c == ':' {
			if haveHi {
				return 0, false
			}
			continue
		}
		v, ok := hexNibble(c)
		if !ok {
			return 0, false
		}
		if !haveHi {
			hi = v
			haveHi = true
			continue
		}
		if n >= len(dst) {
			return 0, false
		}
		dst[n] = (hi << 4) | v
		n++
		haveHi = false
	}
	if haveHi {
		return 0, false
	}
	return n, true
}
