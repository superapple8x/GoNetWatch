package discovery

import (
	"strings"
	"testing"
)

const routeHeader = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"

func TestParseRouteTable(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		iface string
		want  string
	}{
		{
			name:  "default route",
			body:  "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
			iface: "eth0",
			want:  "192.168.1.1",
		},
		{
			name:  "picks lowest metric",
			body:  "eth0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\neth0\t00000000\t0201A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
			iface: "eth0",
			want:  "192.168.1.2",
		},
		{
			name:  "ignores other interface and non-default routes",
			body:  "wlan0\t00000000\t0101A8FE\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t0001A8C0\t0101A8C0\t0003\t0\t0\t10\t00FFFFFF\t0\t0\t0\n",
			iface: "eth0",
			want:  "",
		},
		{
			name:  "ignores route without gateway flag",
			body:  "eth0\t00000000\t0101A8C0\t0001\t0\t0\t100\t00000000\t0\t0\t0\n",
			iface: "eth0",
			want:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := parseRouteTable(strings.NewReader(routeHeader+tc.body), tc.iface)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("expected an error, got %s", addr)
				}
				return
			}
			if err != nil || addr.String() != tc.want {
				t.Fatalf("got %s, %v; want %s", addr, err, tc.want)
			}
		})
	}
}

func TestParseRouteTableEmpty(t *testing.T) {
	if _, err := parseRouteTable(strings.NewReader(""), "eth0"); err == nil {
		t.Fatal("accepted an empty routing table")
	}
}
