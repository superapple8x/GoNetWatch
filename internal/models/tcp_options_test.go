package models

import (
	"encoding/hex"
	"testing"
)

func TestDecodeTCPOptions(t *testing.T) {
	// Windows-style SYN: MSS(1460), NOP, WS(7), NOP, NOP, SACK
	raw, err := hex.DecodeString("020405b40103030701010402")
	if err != nil {
		t.Fatal(err)
	}
	s := DecodeTCPOptions(raw)
	if s.Invalid || !s.HasMSS || s.MSS != 1460 || !s.HasWS || s.WScale != 7 || !s.SACKPerm || s.HasTS {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if got := s.Layout(); got != "MSS,NOP,WS,NOP,NOP,SACK" {
		t.Fatalf("Layout = %q, want %q", got, "MSS,NOP,WS,NOP,NOP,SACK")
	}

	// Linux-style SYN: MSS(1460), SACK, TS, NOP, WS(7)
	linuxRaw, err := hex.DecodeString("020405b40402080a010203040000000001030307")
	if err != nil {
		t.Fatal(err)
	}
	ls := DecodeTCPOptions(linuxRaw)
	if ls.Invalid || !ls.HasMSS || ls.MSS != 1460 || !ls.SACKPerm || !ls.HasTS || !ls.HasWS || ls.WScale != 7 {
		t.Fatalf("unexpected linux summary: %+v", ls)
	}
	if got := ls.Layout(); got != "MSS,SACK,TS,NOP,WS" {
		t.Fatalf("Layout = %q, want %q", got, "MSS,SACK,TS,NOP,WS")
	}

	// EOL stops parsing before trailing padding, and unknown kind renders numerically.
	eolRaw := []byte{34, 2, 0, 2, 4, 5, 0xb4}
	es := DecodeTCPOptions(eolRaw)
	if es.Invalid || es.HasMSS || es.Layout() != "34,EOL" {
		t.Fatalf("unexpected EOL summary: %+v layout=%q", es, es.Layout())
	}

	// Malformed inputs must never loop or panic.
	for name, bad := range map[string][]byte{
		"truncated_len": {2},
		"zero_len":      {2, 0, 0, 0},
		"len_one":       {2, 1, 0, 0},
		"len_overflow":  {2, 10, 5, 0xb4},
		"oversize":      make([]byte, 41),
	} {
		if got := DecodeTCPOptions(bad); !got.Invalid {
			t.Errorf("%s: expected Invalid=true, got %+v", name, got)
		}
	}
}

func BenchmarkDecodeTCPOptions(b *testing.B) {
	raw, _ := hex.DecodeString("020405b40103030701010402")
	var buf [64]byte
	b.ReportAllocs()
	for b.Loop() {
		s := DecodeTCPOptions(raw)
		_ = s.AppendLayout(buf[:0])
	}
}
