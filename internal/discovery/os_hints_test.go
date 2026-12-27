package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseAndClassifySSDPServerOS(t *testing.T) {
	pkt := []byte("HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=1800\r\n" +
		"SERVER: Android/14 UPnP/1.0 Cast/1.0\r\n" +
		"LOCATION: http://192.168.1.13:8008/ssdp/device-desc.xml\r\n\r\n")
	srv := parseSSDPServer(pkt)
	if srv != "Android/14 UPnP/1.0 Cast/1.0" {
		t.Fatalf("parseSSDPServer = %q", srv)
	}

	cases := []struct {
		server string
		want   string
	}{
		{"Android/14 UPnP/1.0 Cast/1.0", "Android 14"},
		{"Microsoft-Windows/10.0 UPnP/1.0", "Windows"},
		{"Darwin/23.0 UPnP/1.0", "Apple"},
		{"Mac OS X/14.0 UPnP/1.0", "macOS"},
		{"iOS/17.4 UPnP/1.0", "iOS"},
		{"Linux/5.15 UPnP/1.0 MiniDLNA/1.3", "Linux"},
		{"Tizen/6.5 UPnP/1.0", "Embedded"},
		{"FreeBSD/14.0 UPnP/1.0", "BSD"},
		{"Unknown/1.0", ""},
	}
	for _, tc := range cases {
		if got := classifySSDPServerOS(tc.server); got != tc.want {
			t.Errorf("classifySSDPServerOS(%q) = %q, want %q", tc.server, got, tc.want)
		}
	}
}

func TestClassifyMDNSPacketOS(t *testing.T) {
	buildResp := func(rrName string) []byte {
		var pkt []byte
		pkt = append(pkt, 0, 0, 0x84, 0x00) // QR=1 response
		pkt = append(pkt, 0, 0, 0, 1, 0, 0, 0, 0)
		for _, lbl := range strings.Split(strings.TrimSuffix(rrName, "."), ".") {
			pkt = append(pkt, byte(len(lbl)))
			pkt = append(pkt, lbl...)
		}
		pkt = append(pkt, 0)
		pkt = append(pkt, 0, 12, 0, 1) // PTR IN
		pkt = append(pkt, 0, 0, 0, 120)
		pkt = append(pkt, 0, 0) // RDLENGTH=0
		return pkt
	}
	if got := classifyMDNSPacketOS(buildResp("MyMac._companion-link._tcp.local")); got != "Apple" {
		t.Errorf("companion-link = %q, want Apple", got)
	}
	if got := classifyMDNSPacketOS(buildResp("HP._ipp._tcp.local")); got != "Embedded" {
		t.Errorf("ipp = %q, want Embedded", got)
	}
	if got := classifyMDNSPacketOS(buildResp("Shield._androidtvremote2._tcp.local")); got != "Android" {
		t.Errorf("androidtvremote = %q, want Android", got)
	}
	if got := classifyMDNSPacketOS(buildResp("host.local")); got != "" {
		t.Errorf("generic host.local = %q, want empty", got)
	}
}

func TestWatchOSHintsStreamsAndCancelsWhenDone(t *testing.T) {
	oldSSDP, oldMDNS, oldTCP, oldICMP := ssdpOSWatchFn, mdnsOSWatchFn, tcpOSProbeFn, icmpTTLProbeFn
	t.Cleanup(func() {
		ssdpOSWatchFn, mdnsOSWatchFn, tcpOSProbeFn, icmpTTLProbeFn = oldSSDP, oldMDNS, oldTCP, oldICMP
	})

	ssdpOSWatchFn = func(ctx context.Context, _ net.IP, _ []net.IP, _ func(string) bool, emit func(string, string) bool) {
		emit("192.168.1.10", "Android 14")
		<-ctx.Done()
	}
	mdnsOSWatchFn = func(ctx context.Context, _ string, _ net.IP, _ []net.IP, _ func(string) bool, emit func(string, string) bool) {
		emit("192.168.1.20", "Apple")
		<-ctx.Done()
	}
	tcpOSProbeFn = func(_ context.Context, ip net.IP) string {
		if ip.String() == "192.168.1.30" {
			return "Windows"
		}
		return ""
	}
	icmpTTLProbeFn = func(_ context.Context, _ net.IP) string { return "" }

	hosts := []Host{
		{IP: net.ParseIP("192.168.1.5").To4(), Hint: "Linux"}, // already hinted -> skipped
		{IP: net.ParseIP("192.168.1.10").To4()},
		{IP: net.ParseIP("192.168.1.20").To4()},
		{IP: net.ParseIP("192.168.1.30").To4()},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var mu sync.Mutex
	got := make(map[string]string)
	WatchOSHints(ctx, "eth0", hosts, func(ip, hint string) {
		mu.Lock()
		got[ip] = hint
		mu.Unlock()
	})

	if ctx.Err() != nil {
		t.Fatalf("WatchOSHints did not exit promptly once all hosts resolved: %v", ctx.Err())
	}
	want := map[string]string{
		"192.168.1.10": "Android 14",
		"192.168.1.20": "Apple",
		"192.168.1.30": "Windows",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for ip, w := range want {
		if got[ip] != w {
			t.Errorf("got[%s] = %q, want %q", ip, got[ip], w)
		}
	}
}

func TestICMPChecksum(t *testing.T) {
	var pkt [8]byte
	pkt[0] = 8
	binary.BigEndian.PutUint16(pkt[4:6], 0x474e)
	binary.BigEndian.PutUint16(pkt[6:8], 1)
	cs := icmpChecksum(pkt[:])
	binary.BigEndian.PutUint16(pkt[2:4], cs)
	if verify := icmpChecksum(pkt[:]); verify != 0 {
		t.Fatalf("checksum verification = %#x, want 0", verify)
	}
}
