package tshark

import (
	"bytes"
	"encoding/binary"
	"gonetwatch/internal/models"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFingerprintCaptureArgs(t *testing.T) {
	args := fingerprintCaptureArgs("eth0", "not ether src aa:bb:cc:dd:ee:ff")
	// Verify elevated snapshot length and trailing BPF filter.
	if idx := slices.Index(args, "-s"); idx < 0 || args[idx+1] != fingerprintSnapLen {
		t.Fatalf("expected -s %s in %v", fingerprintSnapLen, args)
	}
	if len(args) < 2 || args[len(args)-2] != "-f" || args[len(args)-1] != "not ether src aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected trailing -f filter, got %v", args)
	}
	var eFields []string
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-e" {
			eFields = append(eFields, args[i+1])
		}
	}
	if len(eFields) != fpTotalCols {
		t.Fatalf("eth0 field count = %d, want %d", len(eFields), fpTotalCols)
	}
	if slices.Contains(eFields, fpSLLField) {
		t.Fatalf("eth0 layout should not include %s", fpSLLField)
	}

	anyArgs := fingerprintCaptureArgs("any", "")
	var anyFields []string
	for i := 0; i < len(anyArgs)-1; i++ {
		if anyArgs[i] == "-e" {
			anyFields = append(anyFields, anyArgs[i+1])
		}
	}
	if len(anyFields) != fpTotalColsWithSL {
		t.Fatalf("any field count = %d, want %d", len(anyFields), fpTotalColsWithSL)
	}
	if anyFields[fpRareStart] != fpSLLField {
		t.Fatalf("expected %s at index %d (before rare tail), got %q", fpSLLField, fpRareStart, anyFields[fpRareStart])
	}
}

func makeFPLine(base string, dns []string, scalars [6]string, sll string, withSLL bool, rare [len(fpRareFields)]string) string {
	var parts []string
	parts = append(parts, base)
	if len(dns) == 0 {
		dns = make([]string, len(dnsFields))
	}
	parts = append(parts, dns...)
	parts = append(parts, scalars[:]...)
	if withSLL {
		parts = append(parts, sll)
	}
	parts = append(parts, rare[:]...)
	return strings.Join(parts, "\t")
}

func TestParseFingerprintPacket(t *testing.T) {
	tcpBase := "1700000000.123456789\t74\t10.0.0.5\t10.0.0.1\t51234\t443\t\t\t\t\t\t00:11:22:33:44:55\t\t\t\t\taa:bb:cc:dd:ee:01"

	// 1. Non-SYN TCP data packet with TCP timestamp options and empty rare tail -> fast path, p.FP == nil.
	nonSYN := makeFPLine(tcpBase, nil, [6]string{"64", "True", "", "0x0010", "501", "0101080a0102030405060708"}, "", false, [len(fpRareFields)]string{})
	p, err := parseFingerprintPacket([]byte(nonSYN), nil, nil, nil, nil, false)
	if err != nil {
		t.Fatalf("non-SYN parse failed: %v", err)
	}
	if p.TTL != 64 || !p.DF || p.TCPFlags != 0x0010 || p.TCPWindow != 501 || p.IsInitialSYN() || p.FP != nil {
		t.Fatalf("unexpected non-SYN packet: %+v", p)
	}

	// 2. Initial SYN with MSS,NOP,WS,NOP,NOP,SACK -> decodes options.
	synLine := makeFPLine(tcpBase, nil, [6]string{"128", "True", "", "0x0002", "64240", "020405b40103030701010402"}, "", false, [len(fpRareFields)]string{})
	p, err = parseFingerprintPacket([]byte(synLine), nil, nil, nil, nil, false)
	if err != nil {
		t.Fatalf("SYN parse failed: %v", err)
	}
	if !p.IsInitialSYN() || p.TTL != 128 || !p.DF || p.TCPWindow != 64240 || p.FP == nil || p.FP.TCPOptionsLen != 12 {
		t.Fatalf("unexpected SYN packet: %+v fp=%+v", p, p.FP)
	}
	opts := models.DecodeTCPOptions(p.FP.TCPOptions[:p.FP.TCPOptionsLen])
	if opts.Layout() != "MSS,NOP,WS,NOP,NOP,SACK" || opts.MSS != 1460 || opts.WScale != 7 || !opts.SACKPerm {
		t.Fatalf("unexpected SYN options: %+v layout=%q", opts, opts.Layout())
	}

	// 2b. SYN-ACK (SYN=1, ACK=1) also decodes TCP options so active probes can
	// classify the responder's stack from its reply.
	synackLine := makeFPLine(tcpBase, nil, [6]string{"128", "True", "", "0x0012", "65535", "020405b40103030801010402"}, "", false, [len(fpRareFields)]string{})
	p, err = parseFingerprintPacket([]byte(synackLine), nil, nil, nil, nil, false)
	if err != nil {
		t.Fatalf("SYN-ACK parse failed: %v", err)
	}
	if !p.IsSYNACK() || p.IsInitialSYN() || !p.IsSYN() || p.TTL != 128 || p.TCPWindow != 65535 ||
		p.FP == nil || p.FP.TCPOptionsLen == 0 {
		t.Fatalf("unexpected SYN-ACK packet: %+v fp=%+v", p, p.FP)
	}
	synackOpts := models.DecodeTCPOptions(p.FP.TCPOptions[:p.FP.TCPOptionsLen])
	if synackOpts.Layout() != "MSS,NOP,WS,NOP,NOP,SACK" || synackOpts.MSS != 1460 || synackOpts.WScale != 8 || !synackOpts.SACKPerm {
		t.Fatalf("unexpected SYN-ACK options: %+v layout=%q", synackOpts, synackOpts.Layout())
	}

	// 3. IPv6 hop limit fallback when ip.ttl is empty.
	v6Base := "1700000000.5\t86\t\t\t51234\t443\t\t\t\t\t\t00:11:22:33:44:55\t\t\t2001:db8::5\t2001:db8::1\taa:bb:cc:dd:ee:02"
	v6Line := makeFPLine(v6Base, nil, [6]string{"", "", "64", "0x0012", "65535", ""}, "", false, [len(fpRareFields)]string{})
	p, err = parseFingerprintPacket([]byte(v6Line), nil, nil, nil, nil, false)
	if err != nil || p.TTL != 64 || p.DF || p.IsInitialSYN() || p.FP != nil {
		t.Fatalf("unexpected IPv6 packet: %+v err=%v", p, err)
	}

	// 4. TLS + DHCP + NBNS rare tail and buffer-alias safety.
	var ips, hosts, macs, fps stringInterner
	rareLine := makeFPLine(tcpBase, nil, [6]string{"64", "False", "", "0x0018", "32768", ""}, "", false, [len(fpRareFields)]string{
		"t13d1516h2_8daaf6152771_e5627efa2ab1",
		"3bfdb2fe0123456789abcdef01234567",
		"Mozilla/5.0",
		"1",
		"AA:BB:CC:DD:EE:09",
		"android-dhcp-14",
		"pixel-7",
		"DESKTOP-WIN",
	})
	buf := []byte(rareLine)
	p, err = parseFingerprintPacket(buf, &ips, &hosts, &macs, &fps, false)
	if err != nil || p.FP == nil {
		t.Fatalf("rare tail parse failed: %+v err=%v", p, err)
	}
	for i := range buf {
		buf[i] = 'X'
	}
	if p.FP.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" ||
		p.FP.JA3 != "3bfdb2fe0123456789abcdef01234567" ||
		p.FP.UserAgent != "Mozilla/5.0" ||
		p.FP.DHCPMsgType != 1 ||
		p.FP.DHCPClientMAC != "aa:bb:cc:dd:ee:09" ||
		p.FP.DHCPVendorClass != "android-dhcp-14" ||
		p.FP.DHCPHostname != "pixel-7" ||
		p.FP.NBNSName != "DESKTOP-WIN" {
		t.Fatalf("rare tail fields corrupted or aliased: %+v", p.FP)
	}

	// 5. -i any (SLL2) fallback MAC + empty rare tail fast path.
	noEthBase := strings.TrimSuffix(tcpBase, "aa:bb:cc:dd:ee:01")
	anyLine := makeFPLine(noEthBase, nil, [6]string{"64", "1", "", "0x0010", "501", ""}, "AA:BB:CC:DD:EE:77", true, [len(fpRareFields)]string{})
	p, err = parseFingerprintPacket([]byte(anyLine), &ips, &hosts, &macs, &fps, true)
	if err != nil || p.SrcMAC != "aa:bb:cc:dd:ee:77" || !p.DF || p.FP != nil {
		t.Fatalf("any/SLL2 packet failed: %+v err=%v", p, err)
	}

	// 6. Invalid column counts and malformed scalar/option values are rejected.
	for name, bad := range map[string]string{
		"truncated_tail":    strings.TrimSuffix(nonSYN, "\t"),
		"extra_column":      nonSYN + "\t",
		"extra_rare_column": rareLine + "\textra",
		"legacy_line":       sample,
		"dns_line":          sample + questionFields,
		"bad_ttl":           makeFPLine(tcpBase, nil, [6]string{"256", "True", "", "0x0010", "501", ""}, "", false, [len(fpRareFields)]string{}),
		"bad_df":            makeFPLine(tcpBase, nil, [6]string{"64", "maybe", "", "0x0010", "501", ""}, "", false, [len(fpRareFields)]string{}),
		"bad_tcp_flags":     makeFPLine(tcpBase, nil, [6]string{"64", "True", "", "0xzzzz", "501", ""}, "", false, [len(fpRareFields)]string{}),
		"bad_tcp_window":    makeFPLine(tcpBase, nil, [6]string{"64", "True", "", "0x0010", "70000", ""}, "", false, [len(fpRareFields)]string{}),
		"bad_syn_opts_hex":  makeFPLine(tcpBase, nil, [6]string{"64", "True", "", "0x0002", "64240", "0204zz"}, "", false, [len(fpRareFields)]string{}),
		"bad_syn_opts_odd":  makeFPLine(tcpBase, nil, [6]string{"64", "True", "", "0x0002", "64240", "020"}, "", false, [len(fpRareFields)]string{}),
		"bad_syn_opts_long": makeFPLine(tcpBase, nil, [6]string{"64", "True", "", "0x0002", "64240", strings.Repeat("01", 41)}, "", false, [len(fpRareFields)]string{}),
		"bad_dhcp_type":     makeFPLine(tcpBase, nil, [6]string{"64", "False", "", "", "", ""}, "", false, [len(fpRareFields)]string{"", "", "", "999", "", "", "", ""}),
	} {
		if _, err := parseFingerprintPacket([]byte(bad), nil, nil, nil, nil, false); err == nil {
			t.Errorf("%s: expected error, accepted %q", name, bad)
		}
	}
}

// --- Pure-Go PCAP builders for offline TShark dissector tests ---

type pcapFrame struct {
	tsSec, tsUsec uint32
	origLen       uint32
	data          []byte
}

func writePCAP(t *testing.T, path string, linkType uint32, frames []pcapFrame) {
	t.Helper()
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, struct {
		Magic    uint32
		Major    uint16
		Minor    uint16
		ThisZone int32
		SigFigs  uint32
		SnapLen  uint32
		Network  uint32
	}{0xa1b2c3d4, 2, 4, 0, 0, 65535, linkType})
	for _, fr := range frames {
		origLen := fr.origLen
		if origLen == 0 {
			origLen = uint32(len(fr.data))
		}
		_ = binary.Write(&buf, binary.LittleEndian, struct {
			Sec, Usec, InclLen, OrigLen uint32
		}{fr.tsSec, fr.tsUsec, uint32(len(fr.data)), origLen})
		buf.Write(fr.data)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildIPv4(src, dst [4]byte, proto uint8, ttl uint8, df bool, payload []byte) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(hdr[4:6], 0x1234)
	if df {
		binary.BigEndian.PutUint16(hdr[6:8], 0x4000)
	}
	hdr[8] = ttl
	hdr[9] = proto
	copy(hdr[12:16], src[:])
	copy(hdr[16:20], dst[:])
	binary.BigEndian.PutUint16(hdr[10:12], ipv4Checksum(hdr))
	return append(hdr, payload...)
}

func buildTCP(sport, dport uint16, flags uint8, window uint16, opts, payload []byte) []byte {
	hdr := make([]byte, 20+len(opts))
	binary.BigEndian.PutUint16(hdr[0:2], sport)
	binary.BigEndian.PutUint16(hdr[2:4], dport)
	binary.BigEndian.PutUint32(hdr[4:8], 1000)
	hdr[12] = uint8((20 + len(opts)) / 4 << 4)
	hdr[13] = flags
	binary.BigEndian.PutUint16(hdr[14:16], window)
	copy(hdr[20:], opts)
	return append(hdr, payload...)
}

func buildUDP(sport, dport uint16, payload []byte) []byte {
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint16(hdr[0:2], sport)
	binary.BigEndian.PutUint16(hdr[2:4], dport)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(8+len(payload)))
	return append(hdr, payload...)
}

func buildEth(dst, src [6]byte, etherType uint16, payload []byte) []byte {
	out := make([]byte, 14+len(payload))
	copy(out[0:6], dst[:])
	copy(out[6:12], src[:])
	binary.BigEndian.PutUint16(out[12:14], etherType)
	copy(out[14:], payload)
	return out
}

func runOfflineFingerprintTShark(t *testing.T, iface, pcapPath string) [][]byte {
	t.Helper()
	if _, err := exec.LookPath("tshark"); err != nil {
		t.Skip("tshark not installed")
	}
	args := fingerprintCaptureArgs(iface, "")
	for i, arg := range args {
		if arg == "-T" {
			args = append([]string{"-n", "-r", pcapPath}, args[i:]...)
			break
		}
	}
	out, err := exec.Command("tshark", args...).Output()
	if err != nil {
		t.Fatalf("tshark failed: %v", err)
	}
	trimmed := bytes.TrimRight(out, "\r\n")
	if len(trimmed) == 0 {
		return nil
	}
	return bytes.Split(trimmed, []byte("\n"))
}

func TestOfflineFingerprintSYNACKHTTPAndDHCP(t *testing.T) {
	dstMAC := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcMAC := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	bcastMAC := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	// Frame 1: Initial SYN with MSS,NOP,WS,NOP,NOP,SACK
	synOpts := []byte{0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x07, 0x01, 0x01, 0x04, 0x02}
	synFrame := buildEth(dstMAC, srcMAC, 0x0800,
		buildIPv4([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 1}, 6, 64, true,
			buildTCP(51234, 80, 0x02, 64240, synOpts, nil)))

	// Frame 2: Non-SYN ACK carrying RFC 7323 Timestamps options (must NOT allocate FP)
	tsOpts := []byte{0x01, 0x01, 0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	ackFrame := buildEth(dstMAC, srcMAC, 0x0800,
		buildIPv4([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 1}, 6, 64, true,
			buildTCP(51234, 80, 0x10, 501, tsOpts, nil)))

	// Frame 3: HTTP GET with a literal tab inside User-Agent (verifies TShark tab escaping)
	httpPayload := []byte("GET / HTTP/1.1\r\nHost: app.example\r\nUser-Agent: Evil\tTab/1.0\r\n\r\n")
	httpFrame := buildEth(dstMAC, srcMAC, 0x0800,
		buildIPv4([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 1}, 6, 64, true,
			buildTCP(51234, 80, 0x18, 501, nil, httpPayload)))

	// Frame 4: DHCP DISCOVER (option 53=1, option 12=pixel-7, option 60=android-dhcp-14)
	dhcp := make([]byte, 240)
	dhcp[0], dhcp[1], dhcp[2] = 1, 1, 6
	binary.BigEndian.PutUint32(dhcp[4:8], 0x12345678)
	binary.BigEndian.PutUint16(dhcp[10:12], 0x8000)
	dhcpMAC := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	copy(dhcp[28:34], dhcpMAC[:])
	copy(dhcp[236:240], []byte{0x63, 0x82, 0x53, 0x63})
	dhcp = append(dhcp,
		53, 1, 1, // DHCP Discover
		12, 7, 'p', 'i', 'x', 'e', 'l', '-', '7',
		60, 15, 'a', 'n', 'd', 'r', 'o', 'i', 'd', '-', 'd', 'h', 'c', 'p', '-', '1', '4',
		255,
	)
	dhcpFrame := buildEth(bcastMAC, dhcpMAC, 0x0800,
		buildIPv4([4]byte{0, 0, 0, 0}, [4]byte{255, 255, 255, 255}, 17, 64, false,
			buildUDP(68, 67, dhcp)))

	file := filepath.Join(t.TempDir(), "fp.pcap")
	writePCAP(t, file, 1, []pcapFrame{
		{tsSec: 1700000000, data: synFrame},
		{tsSec: 1700000001, data: ackFrame},
		{tsSec: 1700000002, data: httpFrame},
		{tsSec: 1700000003, data: dhcpFrame},
	})

	lines := runOfflineFingerprintTShark(t, "eth0", file)
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4", len(lines))
	}

	var ips, hosts, macs, fps stringInterner

	// Check SYN
	p0, err := parseFingerprintPacket(lines[0], &ips, &hosts, &macs, &fps, false)
	if err != nil || !p0.IsInitialSYN() || p0.TTL != 64 || !p0.DF || p0.TCPWindow != 64240 || p0.FP == nil {
		t.Fatalf("SYN: %+v err=%v", p0, err)
	}
	if got := models.DecodeTCPOptions(p0.FP.TCPOptions[:p0.FP.TCPOptionsLen]).Layout(); got != "MSS,NOP,WS,NOP,NOP,SACK" {
		t.Fatalf("SYN option layout = %q, want MSS,NOP,WS,NOP,NOP,SACK", got)
	}

	// Check ACK (non-SYN options must be skipped -> p.FP == nil)
	p1, err := parseFingerprintPacket(lines[1], &ips, &hosts, &macs, &fps, false)
	if err != nil || p1.IsInitialSYN() || p1.TCPFlags != 0x0010 || p1.TCPWindow != 501 || p1.FP != nil {
		t.Fatalf("ACK: %+v fp=%+v err=%v", p1, p1.FP, err)
	}

	// Check HTTP User-Agent with escaped tab
	p2, err := parseFingerprintPacket(lines[2], &ips, &hosts, &macs, &fps, false)
	if err != nil || p2.FP == nil || p2.HTTPHost != "app.example" || p2.FP.UserAgent != `Evil\tTab/1.0` {
		t.Fatalf("HTTP: %+v fp=%+v err=%v", p2, p2.FP, err)
	}

	// Check DHCP DISCOVER
	p3, err := parseFingerprintPacket(lines[3], &ips, &hosts, &macs, &fps, false)
	if err != nil || p3.FP == nil ||
		p3.FP.DHCPMsgType != 1 ||
		p3.FP.DHCPClientMAC != "aa:bb:cc:dd:ee:02" ||
		p3.FP.DHCPVendorClass != "android-dhcp-14" ||
		p3.FP.DHCPHostname != "pixel-7" {
		t.Fatalf("DHCP: %+v fp=%+v err=%v", p3, p3.FP, err)
	}
}

func TestOfflineFingerprintSLL2(t *testing.T) {
	// SLL2 (linktype 276): protocol(2), reserved(2), ifindex(4), hatype(2), pkttype(1), halen(1), addr(8)
	sll2 := make([]byte, 20)
	binary.BigEndian.PutUint16(sll2[0:2], 0x0800)
	binary.BigEndian.PutUint32(sll2[4:8], 2)
	binary.BigEndian.PutUint16(sll2[8:10], 1)
	sll2[11] = 6
	copy(sll2[12:18], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11})

	synOpts := []byte{0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x07, 0x01, 0x01, 0x04, 0x02}
	pkt := append(sll2, buildIPv4([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 1}, 6, 64, true,
		buildTCP(51234, 443, 0x02, 64240, synOpts, nil))...)

	file := filepath.Join(t.TempDir(), "sll2.pcap")
	writePCAP(t, file, 276, []pcapFrame{{tsSec: 1700000000, data: pkt}})

	lines := runOfflineFingerprintTShark(t, "any", file)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	p, err := parseFingerprintPacket(lines[0], nil, nil, nil, nil, true)
	if err != nil || p.SrcMAC != "aa:bb:cc:dd:ee:11" || !p.IsInitialSYN() || p.TTL != 64 || p.FP == nil {
		t.Fatalf("SLL2: %+v fp=%+v err=%v", p, p.FP, err)
	}
}

// buildLargeTLSClientHello builds a valid TLS 1.3 ClientHello with a 2,400-byte
// key_share extension (total frame > 2,500 bytes, matching modern post-quantum browsers).
func buildLargeTLSClientHello() []byte {
	// Extension 0: server_name ("pq.example")
	host := []byte("pq.example")
	sniList := make([]byte, 3+len(host))
	sniList[0] = 0 // host_name
	binary.BigEndian.PutUint16(sniList[1:3], uint16(len(host)))
	copy(sniList[3:], host)
	sniData := make([]byte, 2+len(sniList))
	binary.BigEndian.PutUint16(sniData[0:2], uint16(len(sniList)))
	copy(sniData[2:], sniList)

	// Extension 43: supported_versions (TLS 1.3 = 0x0304)
	svData := []byte{0x02, 0x03, 0x04}

	// Extension 51: key_share with a 2,400-byte synthetic post-quantum key
	keyBytes := bytes.Repeat([]byte{0x42}, 2400)
	ksEntry := make([]byte, 4+len(keyBytes))
	binary.BigEndian.PutUint16(ksEntry[0:2], 0x11ec) // X25519MLKEM768
	binary.BigEndian.PutUint16(ksEntry[2:4], uint16(len(keyBytes)))
	copy(ksEntry[4:], keyBytes)
	ksData := make([]byte, 2+len(ksEntry))
	binary.BigEndian.PutUint16(ksData[0:2], uint16(len(ksEntry)))
	copy(ksData[2:], ksEntry)

	var exts bytes.Buffer
	writeExt := func(typ uint16, data []byte) {
		_ = binary.Write(&exts, binary.BigEndian, typ)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(data)))
		exts.Write(data)
	}
	writeExt(0, sniData)
	writeExt(43, svData)
	writeExt(51, ksData)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})                         // legacy_version TLS 1.2
	body.Write(bytes.Repeat([]byte{0x11}, 32))             // random
	body.WriteByte(0)                                      // session_id len
	body.Write([]byte{0x00, 0x04, 0x13, 0x01, 0x13, 0x02}) // cipher suites
	body.Write([]byte{0x01, 0x00})                         // compression null
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	hs := make([]byte, 4+hsLen)
	hs[0] = 1 // ClientHello
	hs[1] = byte(hsLen >> 16)
	hs[2] = byte(hsLen >> 8)
	hs[3] = byte(hsLen)
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0] = 22 // Handshake
	rec[1], rec[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestOfflineFingerprintLargeClientHelloSnapLen(t *testing.T) {
	dstMAC := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcMAC := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03}
	ch := buildLargeTLSClientHello()
	fullFrame := buildEth(dstMAC, srcMAC, 0x0800,
		buildIPv4([4]byte{10, 0, 0, 5}, [4]byte{10, 0, 0, 1}, 6, 64, true,
			buildTCP(51234, 443, 0x18, 64240, nil, ch)))
	if len(fullFrame) <= 2048 || len(fullFrame) > 4096 {
		t.Fatalf("unexpected ClientHello frame len %d (want 2049..4096)", len(fullFrame))
	}

	dir := t.TempDir()
	truncFile := filepath.Join(dir, "ch_2048.pcap")
	fullFile := filepath.Join(dir, "ch_4096.pcap")

	writePCAP(t, truncFile, 1, []pcapFrame{{
		tsSec:   1700000000,
		origLen: uint32(len(fullFrame)),
		data:    fullFrame[:2048],
	}})
	writePCAP(t, fullFile, 1, []pcapFrame{{
		tsSec:   1700000000,
		origLen: uint32(len(fullFrame)),
		data:    fullFrame,
	}})

	lines2048 := runOfflineFingerprintTShark(t, "eth0", truncFile)
	if len(lines2048) != 1 {
		t.Fatalf("2048 lines = %d, want 1", len(lines2048))
	}
	p2048, err := parseFingerprintPacket(lines2048[0], nil, nil, nil, nil, false)
	if err != nil {
		t.Fatalf("2048 parse error: %v", err)
	}
	if p2048.FP != nil && (p2048.FP.JA4 != "" || p2048.FP.JA3 != "") {
		t.Fatalf("expected JA4/JA3 absent at 2048 snaplen, got %+v", p2048.FP)
	}

	lines4096 := runOfflineFingerprintTShark(t, "eth0", fullFile)
	if len(lines4096) != 1 {
		t.Fatalf("4096 lines = %d, want 1", len(lines4096))
	}
	p4096, err := parseFingerprintPacket(lines4096[0], nil, nil, nil, nil, false)
	if err != nil {
		t.Fatalf("4096 parse error: %v", err)
	}
	if p4096.FP == nil || p4096.FP.JA4 == "" || p4096.FP.JA3 == "" || p4096.SNI != "pq.example" {
		t.Fatalf("expected JA4/JA3 + SNI at 4096 snaplen, got p=%+v fp=%+v", p4096, p4096.FP)
	}
}

func BenchmarkParseFingerprintEmptyRareTail(b *testing.B) {
	rawSamples := []string{
		makeFPLine(benchSamples[0], nil, [6]string{"64", "True", "", "0x0010", "501", "0101080a0102030405060708"}, "", false, [len(fpRareFields)]string{}),
		makeFPLine(benchSamples[1], nil, [6]string{"64", "True", "", "", "", ""}, "", false, [len(fpRareFields)]string{}),
		makeFPLine(benchSamples[2], nil, [6]string{"64", "True", "", "0x0018", "501", ""}, "", false, [len(fpRareFields)]string{}),
		makeFPLine(benchSamples[3], nil, [6]string{"", "", "64", "0x0010", "501", ""}, "", false, [len(fpRareFields)]string{}),
		makeFPLine(benchSamples[4], nil, [6]string{"", "", "", "", "", ""}, "", false, [len(fpRareFields)]string{}),
	}
	lines := make([][]byte, len(rawSamples))
	for i, s := range rawSamples {
		lines[i] = []byte(s)
	}
	var ips, hosts, macs, fps stringInterner
	for _, line := range lines {
		if _, err := parseFingerprintPacket(line, &ips, &hosts, &macs, &fps, false); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink models.PacketData
	for i := 0; i < b.N; i++ {
		p, err := parseFingerprintPacket(lines[i%len(lines)], &ips, &hosts, &macs, &fps, false)
		if err != nil {
			b.Fatal(err)
		}
		sink = p
	}
	_ = sink
}

func BenchmarkParseFingerprintSYN(b *testing.B) {
	line := []byte(makeFPLine(benchSamples[0], nil, [6]string{"64", "True", "", "0x0002", "64240", "020405b40103030701010402"}, "", false, [len(fpRareFields)]string{}))
	var ips, hosts, macs, fps stringInterner
	if _, err := parseFingerprintPacket(line, &ips, &hosts, &macs, &fps, false); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink models.PacketData
	for i := 0; i < b.N; i++ {
		p, err := parseFingerprintPacket(line, &ips, &hosts, &macs, &fps, false)
		if err != nil {
			b.Fatal(err)
		}
		sink = p
	}
	_ = sink
}

// TestParseFingerprintNBSTATNames verifies the two NBNS rare columns: the
// echoed query name (nbns.name) may be wildcard escape garbage while the
// RDATA names table (nbns.netbios_name) carries the responder's real names.
func TestParseFingerprintNBSTATNames(t *testing.T) {
	tcpBase := "1700000000.123456789\t74\t10.0.0.71\t10.0.0.1\t137\t137\t\t\t\t\t\t00:11:22:33:44:55\t\t\t\t\taa:bb:cc:dd:ee:71"
	line := makeFPLine(tcpBase, nil, [6]string{"64", "False", "", "0x0010", "501", ""}, "", false, [len(fpRareFields)]string{
		"", "", "", "", "", "", "",
		"*<00><00><00><00><00><00><00><00><00><00><00><00><00><00><00>",
		"DERRY-PC",
	})
	var ips, hosts, macs, fps stringInterner
	p, err := parseFingerprintPacket([]byte(line), &ips, &hosts, &macs, &fps, false)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.FP == nil {
		t.Fatal("expected FP metadata for NBNS packet")
	}
	if p.FP.NBNSName == "" || p.FP.NBNSNetbiosName != "DERRY-PC" {
		t.Fatalf("NBNS columns: name=%q netbios=%q, want garbage name + DERRY-PC",
			p.FP.NBNSName, p.FP.NBNSNetbiosName)
	}
}

// TestOfflineFingerprintNBSTATNames runs a crafted RFC 1002 NBSTAT response
// (echoed wildcard query name + RDATA names table with the real computer
// name) through the real tshark binary and asserts the extractor picks up
// the RDATA name, not the wildcard echo.
func TestOfflineFingerprintNBSTATNames(t *testing.T) {
	// Encoded wildcard query name: "*" + 15 NULs (32 nibbles).
	encName := append([]byte{0x20}, []byte("CK"+strings.Repeat("A", 30))...)
	encName = append(encName, 0x00)
	// RDATA: 1 name, "DERRY-PC" space-padded to 15, suffix 0, flags 0x0004.
	name15 := append([]byte("DERRY-PC"), bytes.Repeat([]byte{' '}, 7)...)
	rdata := append([]byte{0x01}, name15...)
	rdata = append(rdata, 0x00, 0x00, 0x04)
	payload := []byte{0x80, 0xf0, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}
	payload = append(payload, encName...)
	payload = append(payload, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, byte(len(rdata)))
	payload = append(payload, rdata...)

	srcMAC := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x71}
	dstMAC := [6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	frame := buildEth(dstMAC, srcMAC, 0x0800,
		buildIPv4([4]byte{10, 0, 0, 71}, [4]byte{10, 0, 0, 1}, 17, 64, false,
			buildUDP(137, 137, payload)))
	file := filepath.Join(t.TempDir(), "nbstat.pcap")
	writePCAP(t, file, 1, []pcapFrame{{tsSec: 1700000000, data: frame}})

	lines := runOfflineFingerprintTShark(t, "eth0", file)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	var ips, hosts, macs, fps stringInterner
	p, err := parseFingerprintPacket(lines[0], &ips, &hosts, &macs, &fps, false)
	if err != nil || p.FP == nil {
		t.Fatalf("NBSTAT: %+v err=%v", p, err)
	}
	if p.FP.NBNSNetbiosName != "DERRY-PC" {
		t.Fatalf("netbios name = %q, want DERRY-PC (echoed query name was %q)",
			p.FP.NBNSNetbiosName, p.FP.NBNSName)
	}
}
