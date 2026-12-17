package tshark

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const questionFields = "\t0x0000\tFalse\t0\tFalse\t\t1\t1\t0x0001"

func TestPassiveLayout(t *testing.T) {
	for _, tc := range []struct {
		name, line     string
		invalid, reply bool
	}{
		{"query", sample + questionFields, false, false},
		{"ipv6 tcp reply", "100.1\t64\t\t\t53\t1111\t\t\tApp.Example.\t\t\t\t\t\t2001:db8::1\t2001:db8::2\t\t0x0000\t1\t0\t0\t0\t1\t1\t1", false, true},
		{"bad id", sample + strings.Replace(questionFields, "0x0000", "oops", 1), true, false},
		{"missing code", sample + strings.Replace(questionFields, "False", "True", 1), true, false},
		{"multi", sample + strings.Replace(questionFields, "\t1\t1", "\t2\t1", 1), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := []byte(tc.line + emptyFPTail)
			p, err := parseFingerprintPacket(buf, nil, nil, nil, nil, false)
			clear(buf)
			if err != nil || p.DNSInvalid != tc.invalid || (p.DNS == nil) != tc.invalid || p.Length == 0 {
				t.Fatalf("%+v %v", p, err)
			}
			if tc.invalid {
				return
			}
			m := p.DNS
			if m.Response != tc.reply || m.ID != 0 || m.Class != 1 || m.Type != 1 || m.Code != 0 {
				t.Fatal(m)
			}
			if tc.reply && (m.Name != "App.Example." || p.Protocol != "TCP" || p.SrcIP != "2001:db8::1") {
				t.Fatal(p)
			}
		})
	}
	if _, err := parseFingerprintPacket([]byte(sample), nil, nil, nil, nil, false); err == nil {
		t.Fatal("short passive row")
	}
	line := strings.Replace(sample, "example.org", "\tsite.example", 1)
	line = strings.Replace(line, "site.example\t\t", "site.example\t", 1)
	p, err := parseFingerprintPacket([]byte(line+emptyDNSAndTail), nil, nil, nil, nil, false)
	if err != nil || p.SNI != "site.example" || p.DNS != nil || p.DNSInvalid {
		t.Fatal(p, err)
	}
}

// Exercise the installed dissector without an interface or network access.
func TestOfflineDNSFields(t *testing.T) {
	for _, tool := range []string{"tshark", "text2pcap"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool)
		}
	}
	for _, reply := range []bool{false, true} {
		ports, flags := "40000,53", "01 00"
		if reply {
			ports, flags = "53,40000", "81 83"
		}
		file := filepath.Join(t.TempDir(), "fixture.pcapng")
		cmd := exec.Command("text2pcap", "-q", "-u", ports, "-", file)
		cmd.Stdin = strings.NewReader("0000 00 00 " + flags + " 00 01 00 00 00 00 00 00 03 61 70 70 07 65 78 61 6d 70 6c 65 00 00 01 00 01\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
		args := fingerprintCaptureArgs("unused", "")
		for i, arg := range args {
			if arg == "-T" {
				args = append([]string{"-n", "-r", file}, args[i:]...)
				break
			}
		}
		out, err := exec.Command("tshark", args...).Output()
		if err != nil {
			t.Fatal(err)
		}
		p, err := parseFingerprintPacket(bytes.TrimRight(out, "\r\n"), nil, nil, nil, nil, false)
		if err != nil || p.DNS == nil || p.DNS.Response != reply || p.DNS.Name != "app.example" || reply && p.DNS.Code != 3 {
			t.Fatalf("%q %+v %v", out, p.DNS, err)
		}
	}
}

func TestDNSCaptureArgsFilter(t *testing.T) {
	args := fingerprintCaptureArgs("eth0", "not ether src aa:bb:cc:dd:ee:ff")
	if len(args) < 2 || args[len(args)-2] != "-f" || args[len(args)-1] != "not ether src aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected trailing -f filter, got %v", args)
	}
	joined := strings.Join(args, " ")
	for _, field := range dnsFields {
		if !strings.Contains(joined, field) {
			t.Errorf("missing DNS field %q in %v", field, args)
		}
	}
}

func BenchmarkPassiveDNS(b *testing.B) {
	buf := []byte(sample + questionFields + emptyFPTail)
	var ips, hosts, macs, fps stringInterner
	for b.Loop() {
		if _, err := parseFingerprintPacket(buf, &ips, &hosts, &macs, &fps, false); err != nil {
			b.Fatal(err)
		}
	}
}
