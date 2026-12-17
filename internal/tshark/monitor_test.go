package tshark

import (
	"context"
	"fmt"
	"gonetwatch/internal/models"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sample = "1700000000.123456789\t512\t192.0.2.1\t192.0.2.2\t\t\t1234\t53\texample.org\t\t\t00:11:22:33:44:55\t\t\t\t\taa:bb:cc:dd:ee:ff"

var (
	emptyFPTail     = strings.Repeat("\t", len(fpScalarFields)+len(fpRareFields))
	emptyDNSAndTail = strings.Repeat("\t", len(dnsFields)) + emptyFPTail
)

func parseBaseTestLine(line string) (models.PacketData, error) {
	return parseFingerprintPacket([]byte(line+emptyDNSAndTail), nil, nil, nil, nil, false)
}

func TestParsePacket(t *testing.T) {
	p, err := parseBaseTestLine(sample)
	if err != nil || !p.Timestamp.Equal(time.Unix(1700000000, 123456789)) || p.Length != 512 || p.Protocol != "UDP" || p.SrcPort != 1234 || p.DstPort != 53 || p.Hostname != "example.org" || p.SrcMAC != "aa:bb:cc:dd:ee:ff" || p.IsBroadcast {
		t.Fatalf("%+v: %v", p, err)
	}
	// IPv6 addresses are used when the IPv4 fields are empty; uppercase MACs
	// are normalized because the target comparison is lowercase.
	p, err = parseBaseTestLine("1700000000.123456789\t512\t\t\t\t\t1234\t53\texample.org\t\t\t00:11:22:33:44:55\t\t\t2001:db8::1\t2001:db8::2\tAA:BB:CC:DD:EE:FF")
	if err != nil || p.SrcIP != "2001:db8::1" || p.DstIP != "2001:db8::2" || p.SrcMAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("IPv6: %+v: %v", p, err)
	}
	p, err = parseBaseTestLine("100.5\t64\t\t\t\t\t\t\t\t\t\tff:ff:ff:ff:ff:ff\t192.0.2.1\t192.0.2.2\t\t\t00:11:22:33:44:55")
	if err != nil || p.SrcIP != "192.0.2.1" || p.DstIP != "192.0.2.2" || p.Protocol != "OTHER" || p.Timestamp.Nanosecond() != 500000000 || !p.IsBroadcast {
		t.Fatalf("%+v: %v", p, err)
	}
	// Whole-second epoch (no decimal) and uppercase broadcast MAC.
	p, err = parseBaseTestLine("100\t64\t192.0.2.1\t192.0.2.2\t80\t443\t\t\tdns.test\tsni.test\thttp.test\tFF:FF:FF:FF:FF:FF\t\t\t\t\t00:11:22:33:44:55")
	if err != nil || !p.Timestamp.Equal(time.Unix(100, 0)) || p.Protocol != "TCP" || p.SrcPort != 80 || p.DstPort != 443 || p.Hostname != "sni.test" || !p.IsBroadcast {
		t.Fatalf("TCP/SNI/broadcast: %+v: %v", p, err)
	}
	for _, bad := range []string{
		"short",
		sample + emptyDNSAndTail + "\textra",
		strings.Replace(sample, "512", "0", 1) + emptyDNSAndTail,
		strings.Replace(sample, "1234\t", "65536\t", 1) + emptyDNSAndTail,
		strings.Replace(sample, ".123456789", ".invalid", 1) + emptyDNSAndTail,
		strings.Replace(sample, ".123456789", ".", 1) + emptyDNSAndTail,
		strings.Replace(sample, ".123456789", ".1234567890", 1) + emptyDNSAndTail,
		strings.Replace(sample, "1700000000", "99999999999999999999", 1) + emptyDNSAndTail,
	} {
		if _, err := parseFingerprintPacket([]byte(bad), nil, nil, nil, nil, false); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParsePacketBytesDoesNotAliasInputAndCapsInterner(t *testing.T) {
	var ips, hosts, macs, fps stringInterner
	buf := []byte(sample + emptyDNSAndTail)
	p, err := parseFingerprintPacket(buf, &ips, &hosts, &macs, &fps, false)
	if err != nil {
		t.Fatal(err)
	}
	// Overwrite the scanner buffer in place (as bufio.Scanner does on the next Scan).
	for i := range buf {
		buf[i] = 'X'
	}
	if p.SrcIP != "192.0.2.1" || p.DstIP != "192.0.2.2" || p.Hostname != "example.org" || p.SrcMAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("strings aliased mutable input buffer: %+v", p)
	}
	for i := 0; i < maxInternEntries+500; i++ {
		_ = ips.get([]byte(strconv.Itoa(i)))
	}
	if len(ips.m) > maxInternEntries {
		t.Fatalf("interner exceeded cap: %d > %d", len(ips.m), maxInternEntries)
	}
}

func TestCaptureArgs(t *testing.T) {
	args := fingerprintCaptureArgs("eth0", "not ether src aa:bb:cc:dd:ee:ff")
	for _, want := range []string{
		"-i", "eth0",
		"-s", fingerprintSnapLen,
		"-B", captureBufferMiB,
		"-M", captureSessionReset,
		"-l", "-n",
		"-f", "not ether src aa:bb:cc:dd:ee:ff",
		"tcp.desegment_tcp_streams:FALSE",
		"tcp.analyze_sequence_numbers:FALSE",
		"eth.src",
	} {
		if !slices.Contains(args, want) {
			t.Errorf("fingerprintCaptureArgs missing %q in %v", want, args)
		}
	}
	noFilter := fingerprintCaptureArgs("eth0", "")
	if slices.Contains(noFilter, "-f") {
		t.Errorf("unexpected -f flag when filter is empty: %v", noFilter)
	}
}

// Run the test binary as a local stand-in for a live capture process.
func TestCaptureChild(t *testing.T) {
	switch os.Getenv("GONETWATCH_TEST_CHILD") {
	case "fail":
		fmt.Println("malformed")
		fmt.Println(sample + emptyDNSAndTail)
		fmt.Fprintln(os.Stderr, "capture denied")
		os.Exit(2)
	case "oversize":
		fmt.Println(strings.Repeat("x", 2<<20))
	case "cancel":
		fmt.Println(sample + emptyDNSAndTail)
		time.Sleep(time.Minute)
	case "eof":
	default:
		return
	}
	os.Exit(0)
}

func TestStream(t *testing.T) {
	for mode, want := range map[string]string{"fail": "capture denied", "oversize": "read tshark", "eof": "stopped unexpectedly", "cancel": ""} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCaptureChild$")
			cmd.Env = append(os.Environ(), "GONETWATCH_TEST_CHILD="+mode)
			valid, invalid := 0, 0
			err := stream(ctx, cmd, func(models.PacketData) {
				valid++
				if mode == "cancel" {
					cancel()
				}
			}, func() { invalid++ }, false)
			if mode == "cancel" {
				if err != nil || valid != 1 || ctx.Err() != context.Canceled {
					t.Fatalf("cancel: %v, valid=%d, context=%v", err, valid, ctx.Err())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want %q, got %v", want, err)
			}
			if mode == "fail" && (valid != 1 || invalid != 1) {
				t.Fatalf("valid=%d invalid=%d", valid, invalid)
			}
		})
	}
}

var benchSamples = []string{
	"1700000000.123456789\t1514\t192.168.1.10\t142.250.190.46\t54321\t443\t\t\t\t\t\t00:11:22:33:44:55\t\t\t\t\taa:bb:cc:dd:ee:01",
	"1700000000.250000000\t75\t192.168.1.10\t8.8.8.8\t\t\t54322\t53\tdns.example.org\t\t\t00:11:22:33:44:55\t\t\t\t\taa:bb:cc:dd:ee:01",
	"1700000000.5\t130\t192.168.1.10\t1.1.1.1\t54323\t443\t\t\t\tsni.example.net\t\t00:11:22:33:44:55\t\t\t\t\taa:bb:cc:dd:ee:01",
	"1700000000.750123\t1280\t\t\t54324\t443\t\t\t\t\t\t00:11:22:33:44:55\t\t\t2001:db8::1\t2001:db8::2\taa:bb:cc:dd:ee:01",
	"1700000001.000001000\t60\t\t\t\t\t\t\t\t\t\tff:ff:ff:ff:ff:ff\t192.168.1.1\t192.168.1.10\t\t\taa:bb:cc:dd:ee:01",
}

func BenchmarkParsePacketBytes(b *testing.B) {
	lines := make([][]byte, len(benchSamples))
	for i, s := range benchSamples {
		lines[i] = []byte(s + emptyDNSAndTail)
	}
	var ips, hosts, macs, fps stringInterner
	// Warm the interners as in steady-state capture.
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
