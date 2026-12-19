package models

import (
	"strings"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

// IsPlainASCII reports whether s consists exclusively of printable 7-bit ASCII
// bytes (0x20..0x7E).
func IsPlainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// IsPlainASCIIBytes reports whether b consists exclusively of printable 7-bit
// ASCII bytes (0x20..0x7E).
func IsPlainASCIIBytes(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// SanitizeText strips ANSI terminal escape sequences (CSI/OSC/DCS/ESC) and
// replaces any remaining Unicode control characters (C0/C1/DEL) with spaces.
// Printable ASCII strings return unchanged with zero allocations.
func SanitizeText(s string) string {
	if IsPlainASCII(s) {
		return s
	}
	s = ansi.Strip(s)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}
