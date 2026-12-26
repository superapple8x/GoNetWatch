package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
)

func TestCleanHostName(t *testing.T) {
	ip := net.ParseIP("192.168.1.42").To4()
	cases := []struct {
		raw  string
		want string
	}{
		{"raspberrypi.local.", "raspberrypi"},
		{"MacBook-Pro.LOCAL.", "MacBook-Pro"},
		{"desktop.lan.", "desktop.lan"},
		{"  WORKSTATION-1  ", "WORKSTATION-1"},
		{"192.168.1.42", ""},
		{"42.1.168.192.in-addr.arpa.", ""},
		{"_gateway", ""},
		{"_outbound", ""},
		{"localhost", ""},
		{"*<00><00><00><00><00>", ""},
		{"evil\x1b[31mhost", "evilhost"},
		{"bad<00>name", ""},
		{".local.", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := CleanHostName(tc.raw, ip); got != tc.want {
			t.Errorf("CleanHostName(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestBuildAndParseDNSPTRAndMDNSAnswers(t *testing.T) {
	ip := net.ParseIP("192.168.100.13").To4()
	qname := reverseIPv4Name(ip)
	if qname != "13.100.168.192.in-addr.arpa" {
		t.Fatalf("reverseIPv4Name = %q", qname)
	}
	q := buildDNSPTRQuery(0, 0x0000, qname, true)
	if len(q) < 12 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Fatalf("invalid query header: %x", q)
	}

	// Build a minimal mDNS PTR response with an echoed question and a compressed owner pointer,
	// plus an Additional A record for another target IP.
	resp := make([]byte, 0, 160)
	resp = append(resp,
		0x00, 0x00, // ID
		0x84, 0x00, // Flags: QR=1, AA=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x01, // ANCOUNT=1
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x01, // ARCOUNT=1
	)
	// Question at offset 12: qname + QTYPE PTR + QCLASS IN|QU
	resp = append(resp, q[12:]...)
	// Answer: pointer to offset 12 (0xC00C)
	resp = append(resp, 0xc0, 0x0c)
	resp = append(resp, 0x00, 0x0c)             // TYPE = PTR
	resp = append(resp, 0x00, 0x01)             // CLASS = IN
	resp = append(resp, 0x00, 0x00, 0x00, 0x78) // TTL = 120
	rdata := []byte{11}
	rdata = append(rdata, "raspberrypi"...)
	rdata = append(rdata, 5)
	rdata = append(rdata, "local"...)
	rdata = append(rdata, 0x00)
	resp = append(resp, byte(len(rdata)>>8), byte(len(rdata)))
	resp = append(resp, rdata...)

	// Additional A record: "appletv.local" -> 192.168.100.71
	resp = append(resp, 7)
	resp = append(resp, "appletv"...)
	resp = append(resp, 5)
	resp = append(resp, "local"...)
	resp = append(resp, 0x00)
	resp = append(resp, 0x00, 0x01)             // TYPE = A
	resp = append(resp, 0x00, 0x01)             // CLASS = IN
	resp = append(resp, 0x00, 0x00, 0x00, 0x78) // TTL = 120
	resp = append(resp, 0x00, 0x04)             // RDLENGTH = 4
	resp = append(resp, 192, 168, 100, 71)

	got := parseDNSPTRResponse(resp, qname)
	if got != "raspberrypi.local" {
		t.Fatalf("parseDNSPTRResponse = %q, want raspberrypi.local", got)
	}
	if cleaned := CleanHostName(got, ip); cleaned != "raspberrypi" {
		t.Fatalf("CleanHostName(%q) = %q, want raspberrypi", got, cleaned)
	}

	// Non-matching owner returns empty.
	if got := parseDNSPTRResponse(resp, "99.100.168.192.in-addr.arpa"); got != "" {
		t.Fatalf("expected empty for mismatched owner, got %q", got)
	}

	// parseMDNSAnswers extracts both the PTR answer and the A record.
	batch := parseMDNSAnswers(
		resp,
		map[string]string{qname: "192.168.100.13"},
		map[string]struct{}{"192.168.100.13": {}, "192.168.100.71": {}},
	)
	if batch["192.168.100.13"] != "raspberrypi.local" {
		t.Errorf("batch[.13] = %q, want raspberrypi.local", batch["192.168.100.13"])
	}
	if batch["192.168.100.71"] != "appletv.local" {
		t.Errorf("batch[.71] = %q, want appletv.local", batch["192.168.100.71"])
	}
}

func makeNBNSNameEntry(name string, suffix byte, group bool) []byte {
	entry := make([]byte, 18)
	for i := range 15 {
		entry[i] = ' '
	}
	copy(entry[:15], name)
	entry[15] = suffix
	if group {
		binary.BigEndian.PutUint16(entry[16:18], 0x8400)
	} else {
		binary.BigEndian.PutUint16(entry[16:18], 0x0400)
	}
	return entry
}

func TestParseNBNSNodeStatusResponse(t *testing.T) {
	rdata := []byte{3}
	rdata = append(rdata, makeNBNSNameEntry("WORKGROUP", 0x00, true)...)
	rdata = append(rdata, makeNBNSNameEntry("FILESRV", 0x20, false)...)
	rdata = append(rdata, makeNBNSNameEntry("DESKTOP-PC", 0x00, false)...)

	pkt := make([]byte, 0, 128)
	pkt = append(pkt,
		0x00, 0x00,
		0x84, 0x00,
		0x00, 0x00,
		0x00, 0x01,
		0x00, 0x00,
		0x00, 0x00,
	)
	const encodedWildcard = "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	pkt = append(pkt, byte(len(encodedWildcard)))
	pkt = append(pkt, encodedWildcard...)
	pkt = append(pkt, 0x00)
	pkt = append(pkt, 0x00, 0x21)
	pkt = append(pkt, 0x00, 0x01)
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x00)
	pkt = append(pkt, byte(len(rdata)>>8), byte(len(rdata)))
	pkt = append(pkt, rdata...)

	if got := parseNBNSNodeStatusResponse(pkt); got != "DESKTOP-PC" {
		t.Fatalf("parseNBNSNodeStatusResponse = %q, want DESKTOP-PC", got)
	}

	onlyGroup := append([]byte{1}, makeNBNSNameEntry("WORKGROUP", 0x00, true)...)
	if got := parseNBNSNamesTable(onlyGroup); got != "" {
		t.Fatalf("group-only table = %q, want empty", got)
	}

	onlyFileSrv := append([]byte{1}, makeNBNSNameEntry("NAS-BOX", 0x20, false)...)
	if got := parseNBNSNamesTable(onlyFileSrv); got != "NAS-BOX" {
		t.Fatalf("0x20 fallback = %q, want NAS-BOX", got)
	}
}

func TestResolveNamesPriorityAndSanitization(t *testing.T) {
	oldGW, oldRDNS, oldMDNS, oldLLMNR, oldNBNS := gatewayPTRFn, rdnsLookupFn, mdnsBatchFn, llmnrLookupFn, nbnsLookupFn
	t.Cleanup(func() {
		gatewayPTRFn, rdnsLookupFn, mdnsBatchFn, llmnrLookupFn, nbnsLookupFn = oldGW, oldRDNS, oldMDNS, oldLLMNR, oldNBNS
	})

	gatewayPTRFn = func(_ context.Context, gwIP, ip net.IP) string {
		if gwIP.String() == "192.168.1.1" && ip.String() == "192.168.1.9" {
			return "dhcp-lease.lan."
		}
		return ""
	}
	rdnsLookupFn = func(_ context.Context, ip net.IP) string {
		switch ip.String() {
		case "192.168.1.1":
			return "_gateway" // synthetic NSS name must be ignored
		case "192.168.1.9":
			return "ignored-rdns"
		case "192.168.1.10":
			return "router-dns.lan."
		default:
			return ""
		}
	}
	mdnsBatchFn = func(_ context.Context, _ string, _ net.IP, _ []net.IP) map[string]string {
		return map[string]string{
			"192.168.1.10": "ignored-mdns.local.",
			"192.168.1.11": "macbook.local.",
		}
	}
	llmnrLookupFn = func(_ context.Context, _ net.IP, ip net.IP) string {
		switch ip.String() {
		case "192.168.1.11":
			return "ignored-llmnr"
		case "192.168.1.12":
			return "win11-box"
		default:
			return ""
		}
	}
	nbnsLookupFn = func(_ context.Context, ip net.IP) string {
		switch ip.String() {
		case "192.168.1.12":
			return "IGNORED-NBNS"
		case "192.168.1.13":
			return "WIN-HOST\x1b[31m"
		default:
			return ""
		}
	}

	hosts := []Host{
		{IP: net.ParseIP("192.168.1.1").To4()},
		{IP: net.ParseIP("192.168.1.9").To4()},
		{IP: net.ParseIP("192.168.1.10").To4()},
		{IP: net.ParseIP("192.168.1.11").To4()},
		{IP: net.ParseIP("192.168.1.12").To4()},
		{IP: net.ParseIP("192.168.1.13").To4()},
		{IP: net.ParseIP("192.168.1.14").To4()},
	}

	got := ResolveNames(context.Background(), "eth0", "192.168.1.1", hosts)
	if _, ok := got["192.168.1.1"]; ok {
		t.Errorf(".1 unexpectedly kept synthetic _gateway: %q", got["192.168.1.1"])
	}
	if got["192.168.1.9"] != "dhcp-lease.lan" {
		t.Errorf(".9 = %q, want dhcp-lease.lan (gateway PTR priority)", got["192.168.1.9"])
	}
	if got["192.168.1.10"] != "router-dns.lan" {
		t.Errorf(".10 = %q, want router-dns.lan (rDNS priority)", got["192.168.1.10"])
	}
	if got["192.168.1.11"] != "macbook" {
		t.Errorf(".11 = %q, want macbook (mDNS priority)", got["192.168.1.11"])
	}
	if got["192.168.1.12"] != "win11-box" {
		t.Errorf(".12 = %q, want win11-box (LLMNR priority)", got["192.168.1.12"])
	}
	if got["192.168.1.13"] != "WIN-HOST" {
		t.Errorf(".13 = %q, want WIN-HOST (NBNS sanitized)", got["192.168.1.13"])
	}
	if _, ok := got["192.168.1.14"]; ok {
		t.Errorf(".14 unexpectedly resolved to %q", got["192.168.1.14"])
	}
}

func TestWatchNamesStreamsAndStopsWhenAllResolved(t *testing.T) {
	oldGW, oldRDNS, oldMDNSW, oldSSDPW, oldLLMNR, oldNBNS := gatewayPTRFn, rdnsLookupFn, mdnsWatchFn, ssdpWatchFn, llmnrLookupFn, nbnsLookupFn
	t.Cleanup(func() {
		gatewayPTRFn, rdnsLookupFn, mdnsWatchFn, ssdpWatchFn, llmnrLookupFn, nbnsLookupFn = oldGW, oldRDNS, oldMDNSW, oldSSDPW, oldLLMNR, oldNBNS
	})

	mdnsWatchFn = func(ctx context.Context, _ string, _ net.IP, _ []net.IP, _ func(string) bool, _ func(string, string) bool) {
		<-ctx.Done()
	}
	ssdpWatchFn = func(ctx context.Context, _ net.IP, _ []net.IP, _ func(string) bool, emit func(string, string) bool) {
		emit("192.168.1.30", "Living Room TV")
		<-ctx.Done()
	}
	gatewayPTRFn = func(_ context.Context, _, _ net.IP) string { return "" }
	rdnsLookupFn = func(_ context.Context, ip net.IP) string {
		if ip.String() == "192.168.1.10" {
			return "laptop.lan."
		}
		return ""
	}
	llmnrLookupFn = func(_ context.Context, _, _ net.IP) string { return "" }
	nbnsLookupFn = func(_ context.Context, ip net.IP) string {
		if ip.String() == "192.168.1.20" {
			return "WIN-BOX"
		}
		return ""
	}

	hosts := []Host{
		{IP: net.ParseIP("192.168.1.10").To4()},
		{IP: net.ParseIP("192.168.1.20").To4()},
		{IP: net.ParseIP("192.168.1.30").To4()},
	}

	var mu sync.Mutex
	got := make(map[string]string)
	WatchNames(context.Background(), "", "", hosts, func(ip, name string) {
		mu.Lock()
		got[ip] = name
		mu.Unlock()
	})

	if got["192.168.1.10"] != "laptop.lan" || got["192.168.1.20"] != "WIN-BOX" || got["192.168.1.30"] != "Living Room TV" {
		t.Fatalf("WatchNames got %v, want .10=laptop.lan, .20=WIN-BOX, .30=Living Room TV", got)
	}
}
