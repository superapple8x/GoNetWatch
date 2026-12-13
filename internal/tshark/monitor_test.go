package tshark

import (
	"context"
	"fmt"
	"gonetwatch/internal/models"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const sample = "1700000000.123456789\t512\t192.0.2.1\t192.0.2.2\t\t\t1234\t53\texample.org\t\t\t00:11:22:33:44:55\t\t\t\t"

func TestParsePacket(t *testing.T) {
	p, err := parsePacket(sample)
	if err != nil || !p.Timestamp.Equal(time.Unix(1700000000, 123456789)) || p.Length != 512 || p.Protocol != "UDP" || p.SrcPort != 1234 || p.DstPort != 53 || p.Hostname != "example.org" {
		t.Fatalf("%+v: %v", p, err)
	}
	v6 := strings.Replace(sample, "192.0.2.1\t192.0.2.2", "\t", 1)
	p, err = parsePacket(strings.TrimSuffix(v6, "\t") + "2001:db8::1\t2001:db8::2")
	if err != nil || p.SrcIP != "2001:db8::1" || p.DstIP != "2001:db8::2" {
		t.Fatalf("IPv6: %+v: %v", p, err)
	}
	p, err = parsePacket("100.5\t64\t\t\t\t\t\t\t\t\t\tff:ff:ff:ff:ff:ff\t192.0.2.1\t192.0.2.2\t\t")
	if err != nil || p.SrcIP != "192.0.2.1" || p.DstIP != "192.0.2.2" || p.Protocol != "OTHER" || p.Timestamp.Nanosecond() != 500000000 {
		t.Fatalf("%+v: %v", p, err)
	}
	for _, bad := range []string{"short", strings.Replace(sample, "512", "0", 1), strings.Replace(sample, "1234\t", "65536\t", 1), strings.Replace(sample, ".123456789", ".invalid", 1)} {
		if _, err := parsePacket(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Run the test binary as a local stand-in for a live capture process.
func TestCaptureChild(t *testing.T) {
	switch os.Getenv("GONETWATCH_TEST_CHILD") {
	case "fail":
		fmt.Println("malformed")
		fmt.Println(sample)
		fmt.Fprintln(os.Stderr, "capture denied")
		os.Exit(2)
	case "oversize":
		fmt.Println(strings.Repeat("x", 2<<20))
	case "cancel":
		fmt.Println(sample)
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
			}, func() { invalid++ })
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
