package models

import (
	"encoding/binary"
	"strconv"
)

// TCPOptionSummary holds the decoded order and key parameters of TCP header options
// (RFC 793, RFC 2018, RFC 7323) without heap allocation.
type TCPOptionSummary struct {
	Kinds    [16]uint8
	Count    uint8
	MSS      uint16
	HasMSS   bool
	WScale   uint8
	HasWS    bool
	SACKPerm bool
	HasTS    bool
	Invalid  bool
}

// DecodeTCPOptions parses raw TCP option bytes (at most 40 bytes) into a fixed-size summary.
func DecodeTCPOptions(raw []byte) TCPOptionSummary {
	var s TCPOptionSummary
	if len(raw) > 40 {
		s.Invalid = true
		return s
	}
	for i := 0; i < len(raw); {
		kind := raw[i]
		if int(s.Count) < len(s.Kinds) {
			s.Kinds[s.Count] = kind
			s.Count++
		}
		if kind == 0 { // EOL terminates option parsing
			break
		}
		if kind == 1 { // NOP is a single byte
			i++
			continue
		}
		if i+1 >= len(raw) {
			s.Invalid = true
			break
		}
		optLen := int(raw[i+1])
		if optLen < 2 || i+optLen > len(raw) {
			s.Invalid = true
			break
		}
		switch kind {
		case 2: // MSS
			if optLen == 4 {
				s.MSS = binary.BigEndian.Uint16(raw[i+2 : i+4])
				s.HasMSS = true
			}
		case 3: // Window Scale
			if optLen == 3 {
				s.WScale = raw[i+2]
				s.HasWS = true
			}
		case 4: // SACK Permitted
			if optLen == 2 {
				s.SACKPerm = true
			}
		case 8: // Timestamps
			if optLen == 10 {
				s.HasTS = true
			}
		}
		i += optLen
	}
	return s
}

// AppendLayout appends the canonical comma-separated option-order label
// (e.g. "MSS,NOP,WS,NOP,NOP,SACK") into dst without allocating when dst has capacity.
func (s TCPOptionSummary) AppendLayout(dst []byte) []byte {
	for i := 0; i < int(s.Count); i++ {
		if i > 0 {
			dst = append(dst, ',')
		}
		switch k := s.Kinds[i]; k {
		case 0:
			dst = append(dst, "EOL"...)
		case 1:
			dst = append(dst, "NOP"...)
		case 2:
			dst = append(dst, "MSS"...)
		case 3:
			dst = append(dst, "WS"...)
		case 4:
			dst = append(dst, "SACK"...)
		case 5:
			dst = append(dst, "SACKDATA"...)
		case 8:
			dst = append(dst, "TS"...)
		default:
			dst = strconv.AppendUint(dst, uint64(k), 10)
		}
	}
	return dst
}

// Layout returns the canonical option-order string.
func (s TCPOptionSummary) Layout() string {
	var buf [64]byte
	return string(s.AppendLayout(buf[:0]))
}
