package models

import "testing"

func TestSanitizeText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain ascii", "pixel-7.local 192.168.1.5", "pixel-7.local 192.168.1.5"},
		{"csi color", "hello \x1b[31mred\x1b[0m world", "hello red world"},
		{"osc52 clipboard", "host\x1b]52;c;SGVsbG8=\x07name", "hostname"},
		{"terminal reset", "before\x1bcafter", "beforeafter"},
		{"c0 and c1 controls", "a\nb\rc\td\u0085e\x7ff", "a b c d e f"},
		{"utf8 preserved", "café-phone", "café-phone"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeText(tc.in); got != tc.want {
				t.Fatalf("SanitizeText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
