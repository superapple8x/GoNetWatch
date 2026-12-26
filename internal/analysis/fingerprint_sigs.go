package analysis

import (
	"fmt"
	"strings"

	"gonetwatch/internal/models"
)

// inferInitialTTL returns the nearest standard stack default ({32, 64, 128, 255})
// at or above observed, the estimated hop decrement, and whether the inference is ambiguous.
func inferInitialTTL(observed uint8) (initial, hops uint8, ambiguous bool) {
	if observed == 0 {
		return 0, 0, false
	}
	switch {
	case observed <= 32:
		return 32, 32 - observed, true
	case observed <= 64:
		return 64, 64 - observed, observed < 64
	case observed <= 128:
		return 128, 128 - observed, observed < 128
	default:
		return 255, 255 - observed, observed < 255
	}
}

type tcpStackMatch struct {
	family    string
	class     string
	layout    string
	initTTL   uint8
	ambiguous bool
	sigHash   uint64
	matched   bool
}

// fnv1a64 hashes fields into a deterministic uint64 without allocating.
const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

func fnvByte(h uint64, b byte) uint64 {
	h ^= uint64(b)
	return h * fnvPrime64
}

func fnvBytes(h uint64, b []byte) uint64 {
	for _, c := range b {
		h ^= uint64(c)
		h *= fnvPrime64
	}
	return h
}

// classifyTCPStack matches an initial TCP SYN (SYN=1, ACK=0) against a curated
// signature table and computes a stable stack hash for mid-session drift detection.
func classifyTCPStack(ttl uint8, df bool, window uint16, opts models.TCPOptionSummary) tcpStackMatch {
	initTTL, _, ambiguous := inferInitialTTL(ttl)
	var layoutBuf [64]byte
	layoutBytes := opts.AppendLayout(layoutBuf[:0])

	// Stable stack hash: initial TTL, DF flag, option order, and window scale.
	// Deliberately omits exact MSS so IPv4/IPv6 or VPN MTU differences do not
	// trigger false stack-change alerts for the same OS.
	h := uint64(fnvOffset64)
	h = fnvByte(h, initTTL)
	if df {
		h = fnvByte(h, 1)
	} else {
		h = fnvByte(h, 0)
	}
	h = fnvBytes(h, layoutBytes)
	h = fnvByte(h, '|')
	if opts.HasWS {
		h = fnvByte(h, opts.WScale)
	} else {
		h = fnvByte(h, 0xff)
	}

	layout := string(layoutBytes)
	res := tcpStackMatch{
		layout:    layout,
		initTTL:   initTTL,
		ambiguous: ambiguous,
		sigHash:   h,
	}
	if initTTL == 0 || opts.Invalid {
		return res
	}

	// Curated table ordered by specificity.
	switch initTTL {
	case 128:
		switch layout {
		case "MSS,NOP,WS,NOP,NOP,SACK",
			"MSS,NOP,NOP,SACK",
			"MSS,NOP,WS,NOP,NOP,TS,SACK,EOL",
			"MSS,NOP,WS,NOP,NOP,TS,SACK",
			"MSS,NOP,WS,NOP,NOP,SACK,TS",
			"MSS,NOP,NOP,TS,NOP,WS",
			"MSS,NOP,WS,NOP,NOP,SACK,NOP,NOP,TS":
			res.family, res.class, res.matched = "Windows", "workstation", true
			return res
		}
		if opts.HasMSS && (opts.HasWS || opts.SACKPerm) {
			res.family, res.class, res.matched = "Windows", "workstation", true
			return res
		}

	case 64:
		switch layout {
		// Apple XNU / Darwin (macOS, iOS, iPadOS, tvOS)
		case "MSS,NOP,WS,NOP,NOP,TS,SACK,EOL",
			"MSS,NOP,WS,NOP,NOP,TS,SACK,EOL,EOL",
			"MSS,NOP,WS,NOP,NOP,TS,SACK",
			"MSS,NOP,WS,NOP,NOP,TS,SACK,EOL,EOL,EOL",
			"MSS,NOP,WS,NOP,NOP,SACK,TS":
			res.family, res.matched = "Apple", true
			return res

		// Linux / Android kernels
		case "MSS,SACK,TS,NOP,WS",
			"MSS,SACK,TS,NOP,WS,34",
			"MSS,NOP,NOP,TS,NOP,WS",
			"MSS,SACK,NOP,WS",
			"MSS,SACK,NOP,NOP,NOP,WS",
			"MSS,NOP,NOP,SACK,NOP,WS",
			"MSS,TS,SACK,NOP,WS",
			"MSS,NOP,WS,SACK,TS":
			if layout == "MSS,NOP,WS,SACK,TS" && window == 65535 && opts.WScale == 6 {
				res.family, res.matched = "BSD", true
				return res
			}
			res.family, res.matched = "Linux", true
			return res

		// OpenBSD / FreeBSD
		case "MSS,NOP,NOP,SACK,NOP,WS,NOP,NOP,TS",
			"MSS,NOP,WS,NOP,NOP,SACK,NOP,NOP,TS",
			"MSS,NOP,WS,NOP,NOP,TS":
			if layout == "MSS,NOP,WS,NOP,NOP,TS" && window == 65535 {
				res.family, res.matched = "Apple", true
				return res
			}
			res.family, res.matched = "BSD", true
			return res

		// Minimal embedded / IoT TCP stacks (lwIP, uIP, ESP32, printers)
		case "MSS", "MSS,NOP,NOP,SACK":
			if window <= 16384 {
				res.family, res.class, res.matched = "Embedded", "embedded", true
				return res
			}
		}
		if layout == "MSS,NOP,WS" {
			if window == 65535 {
				res.family, res.matched = "BSD", true
			} else {
				res.family, res.matched = "Linux", true
			}
			return res
		}
		if df && opts.HasMSS && opts.HasTS && opts.HasWS && opts.SACKPerm {
			res.family, res.matched = "Linux", true
			return res
		}

	case 255:
		// Network appliances, routers, Solaris, embedded stacks
		if opts.HasMSS {
			res.family, res.class, res.matched = "Embedded", "embedded", true
			return res
		}

	case 32:
		if opts.HasMSS {
			res.family, res.class, res.matched = "Embedded", "embedded", true
			return res
		}
	}

	return res
}

type osEvidence struct {
	baseFamily string // Canonical family bucket: Android, Windows, Linux, iOS, macOS, Apple, BSD, Embedded, ChromeOS
	label      string // Display label (includes verbatim version only when DHCP or UA states it)
	class      string // phone, tablet, workstation, printer, embedded
	weight     int
	source     string // DHCP, stack, JA4, UA
}

const maxDHCPVersionLen = 16

// sanitizeVersionToken extracts a safe leading version token ([A-Za-z0-9._-])
// bounded to maxDHCPVersionLen bytes so attacker-controlled DHCP option bytes
// can never be embedded verbatim into display labels.
func sanitizeVersionToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	end := 0
	for end < len(raw) && end < maxDHCPVersionLen {
		c := raw[end]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			break
		}
		end++
	}
	return strings.Trim(raw[:end], "._-")
}

// classifyDHCPVendorClass parses DHCP option 60 (Vendor Class Identifier).
func classifyDHCPVendorClass(vc string) (osEvidence, bool) {
	s := strings.TrimSpace(vc)
	if s == "" {
		return osEvidence{}, false
	}
	lower := strings.ToLower(s)

	if strings.HasPrefix(lower, "android-dhcp-") {
		ver := sanitizeVersionToken(s[len("android-dhcp-"):])
		label := "Android"
		if ver != "" {
			label = "Android " + ver
		}
		return osEvidence{baseFamily: "Android", label: label, class: "phone", weight: 40, source: "DHCP"}, true
	}
	if strings.Contains(lower, "android") {
		return osEvidence{baseFamily: "Android", label: "Android", class: "phone", weight: 40, source: "DHCP"}, true
	}
	if strings.HasPrefix(lower, "msft ") || lower == "msft" {
		return osEvidence{baseFamily: "Windows", label: "Windows", class: "workstation", weight: 40, source: "DHCP"}, true
	}
	if strings.Contains(lower, "udhcp") || strings.Contains(lower, "busybox") ||
		strings.Contains(lower, "lwip") || strings.Contains(lower, "openwrt") ||
		strings.Contains(lower, "espressif") || strings.HasPrefix(lower, "esp") ||
		strings.Contains(lower, "mikrotik") || strings.Contains(lower, "ubnt") ||
		strings.Contains(lower, "roku") || strings.Contains(lower, "sonos") ||
		strings.Contains(lower, "chromecast") {
		return osEvidence{baseFamily: "Embedded", label: "Embedded", class: "embedded", weight: 40, source: "DHCP"}, true
	}
	if strings.Contains(lower, "hp ") || strings.HasPrefix(lower, "hp_") ||
		strings.Contains(lower, "hewlett-packard") || strings.Contains(lower, "canon") ||
		strings.Contains(lower, "epson") || strings.Contains(lower, "brother") ||
		strings.Contains(lower, "xerox") || strings.Contains(lower, "lexmark") {
		return osEvidence{baseFamily: "Embedded", label: "Embedded", class: "printer", weight: 40, source: "DHCP"}, true
	}
	if strings.Contains(lower, "dhcpcd") || strings.Contains(lower, "linux") ||
		strings.Contains(lower, "dhclient") || strings.Contains(lower, "systemd") ||
		strings.Contains(lower, "networkmanager") {
		return osEvidence{baseFamily: "Linux", label: "Linux", weight: 40, source: "DHCP"}, true
	}
	if strings.Contains(lower, "freebsd") || strings.Contains(lower, "openbsd") || strings.Contains(lower, "netbsd") {
		return osEvidence{baseFamily: "BSD", label: "BSD", weight: 40, source: "DHCP"}, true
	}
	if strings.Contains(lower, "apple") || strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") {
		return osEvidence{baseFamily: "Apple", label: "Apple", weight: 40, source: "DHCP"}, true
	}
	return osEvidence{}, false
}

// classifySSDPServer extracts OS family/class from an SSDP SERVER: header
// observed on UDP/1900 (e.g. "Linux/5.15 UPnP/1.0 MiniDLNA/1.3", "Android/14
// UPnP/1.0 ...", "Microsoft-Windows/10.0 UPnP/1.0 ..."). Callers must only
// invoke this on UDP/1900 frames so remote HTTP web servers are never misread.
func classifySSDPServer(server string) (osEvidence, bool) {
	s := strings.TrimSpace(models.SanitizeText(server))
	if s == "" {
		return osEvidence{}, false
	}
	lower := strings.ToLower(s)

	switch {
	case strings.Contains(lower, "android"):
		label := "Android"
		if idx := strings.Index(lower, "android/"); idx >= 0 {
			if ver := sanitizeVersionToken(s[idx+len("android/"):]); ver != "" {
				label = "Android " + ver
			}
		}
		return osEvidence{baseFamily: "Android", label: label, weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "windows") || strings.Contains(lower, "winnt"):
		return osEvidence{baseFamily: "Windows", label: "Windows", class: "workstation", weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "ios/") || strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad"):
		return osEvidence{baseFamily: "iOS", label: "iOS", class: "phone", weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "mac os") || strings.Contains(lower, "macos") || strings.Contains(lower, "os x"):
		return osEvidence{baseFamily: "macOS", label: "macOS", class: "workstation", weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "darwin"):
		return osEvidence{baseFamily: "Apple", label: "Apple", weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "tizen") || strings.Contains(lower, "webos") ||
		strings.Contains(lower, "roku") || strings.Contains(lower, "sonos") ||
		strings.Contains(lower, "freertos") || strings.Contains(lower, "threadx") ||
		strings.Contains(lower, "vxworks") || strings.Contains(lower, "ecos") ||
		strings.Contains(lower, "lwip") || strings.Contains(lower, "esp32") ||
		strings.Contains(lower, "openwrt") || strings.Contains(lower, "dd-wrt") ||
		strings.Contains(lower, "mikrotik") || strings.Contains(lower, "chromecast") ||
		strings.Contains(lower, "playstation") || strings.Contains(lower, "xbox") ||
		strings.Contains(lower, "nintendo"):
		return osEvidence{baseFamily: "Embedded", label: "Embedded", class: "embedded", weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "freebsd") || strings.Contains(lower, "openbsd") || strings.Contains(lower, "netbsd"):
		return osEvidence{baseFamily: "BSD", label: "BSD", weight: 20, source: "SSDP"}, true

	case strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") ||
		strings.Contains(lower, "debian") || strings.Contains(lower, "fedora") ||
		strings.Contains(lower, "alpine") || strings.Contains(lower, "posix"):
		return osEvidence{baseFamily: "Linux", label: "Linux", weight: 20, source: "SSDP"}, true
	}
	return osEvidence{}, false
}

// classifyUserAgent extracts verbatim OS family/version from HTTP User-Agent.
func classifyUserAgent(ua string) (osEvidence, bool) {
	s := strings.TrimSpace(ua)
	if s == "" {
		return osEvidence{}, false
	}
	lower := strings.ToLower(s)

	if idx := strings.Index(lower, "android "); idx >= 0 {
		ver := extractVersionToken(s[idx+len("android "):])
		label := "Android"
		if ver != "" {
			label = "Android " + ver
		}
		class := ""
		if strings.Contains(lower, "mobile") {
			class = "phone"
		}
		return osEvidence{baseFamily: "Android", label: label, class: class, weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "dalvik/") {
		return osEvidence{baseFamily: "Android", label: "Android", class: "phone", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "iphone") {
		label := "iOS"
		if idx := strings.Index(lower, "iphone os "); idx >= 0 {
			if ver := strings.ReplaceAll(extractVersionToken(s[idx+len("iphone os "):]), "_", "."); ver != "" {
				label = "iOS " + ver
			}
		}
		return osEvidence{baseFamily: "iOS", label: label, class: "phone", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "ipad") {
		label := "iOS"
		if idx := strings.Index(lower, "cpu os "); idx >= 0 {
			if ver := strings.ReplaceAll(extractVersionToken(s[idx+len("cpu os "):]), "_", "."); ver != "" {
				label = "iPadOS " + ver
			}
		}
		return osEvidence{baseFamily: "iOS", label: label, class: "tablet", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "cros ") {
		return osEvidence{baseFamily: "ChromeOS", label: "ChromeOS", class: "workstation", weight: 15, source: "UA"}, true
	}
	if idx := strings.Index(lower, "windows nt "); idx >= 0 {
		ver := extractVersionToken(s[idx+len("windows nt "):])
		label := "Windows"
		switch ver {
		case "10.0":
			label = "Windows 10/11"
		case "6.3":
			label = "Windows 8.1"
		case "6.2":
			label = "Windows 8"
		case "6.1":
			label = "Windows 7"
		}
		return osEvidence{baseFamily: "Windows", label: label, class: "workstation", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "windows") {
		return osEvidence{baseFamily: "Windows", label: "Windows", class: "workstation", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "mac os x") || strings.Contains(lower, "macintosh") {
		label := "macOS"
		if idx := strings.Index(lower, "mac os x "); idx >= 0 {
			if ver := strings.ReplaceAll(extractVersionToken(s[idx+len("mac os x "):]), "_", "."); ver != "" {
				label = "macOS " + ver
			}
		}
		return osEvidence{baseFamily: "macOS", label: label, class: "workstation", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") || strings.Contains(lower, "debian") || strings.Contains(lower, "fedora") {
		return osEvidence{baseFamily: "Linux", label: "Linux", class: "workstation", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "freebsd") || strings.Contains(lower, "openbsd") {
		return osEvidence{baseFamily: "BSD", label: "BSD", weight: 15, source: "UA"}, true
	}
	if strings.Contains(lower, "esp32") || strings.Contains(lower, "esp8266") {
		return osEvidence{baseFamily: "Embedded", label: "Embedded", class: "embedded", weight: 15, source: "UA"}, true
	}
	return osEvidence{}, false
}

func extractVersionToken(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && i < 16; i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '.' || c == '_' {
			b.WriteByte(c)
		} else {
			break
		}
	}
	return strings.Trim(b.String(), "._")
}

type ja4Match struct {
	baseFamily string // empty for cross-platform browsers/clients
	client     string
	matched    bool
}

// Curated JA4 entries for common TLS clients. Cross-platform browsers set
// baseFamily="" so they corroborate an OS without inventing one on their own.
var knownJA4 = map[string]ja4Match{
	// Chromium / Chrome / Edge (TLS 1.3 ALPN h2, 15 ciphers, 16 extensions)
	"t13d1516h2_8daaf6152771_e5627efa2ab1": {client: "Chrome", matched: true},
	"t13d1516h2_8daaf6152771_02713d6af862": {client: "Chrome", matched: true},
	"t13d1516h2_8daaf6152771_b0da82dd1658": {client: "Chrome", matched: true},
	"t13d1517h2_8daaf6152771_b0da82dd1658": {client: "Chrome", matched: true},
	// Firefox
	"t13d1715h2_5b57614c22b0_5c2c66f702b0": {client: "Firefox", matched: true},
	"t13d1716h2_5b57614c22b0_3d5424432f57": {client: "Firefox", matched: true},
	// Safari / Apple CFNetwork (OS-specific)
	"t13d2014h2_a09f3c656075_14788d8d241b": {baseFamily: "Apple", client: "Safari", matched: true},
	"t13d2016h2_a09f3c656075_14788d8d241b": {baseFamily: "Apple", client: "Safari", matched: true},
	"t13d2013h2_a09f3c656075_14788d8d241b": {baseFamily: "Apple", client: "Safari", matched: true},
	// Common CLI / library clients (cross-platform)
	"t13d1312h2_f57a46bbacb6_d57713838470": {client: "Go", matched: true},
	"t13d3112h2_e8f1e7e78f70_43b306f3e45f": {client: "curl", matched: true},
	"t13d3113h2_e8f1e7e78f70_43b306f3e45f": {client: "curl", matched: true},
}

func classifyTLSJA4(ja4 string) ja4Match {
	if ja4 == "" {
		return ja4Match{}
	}
	if m, ok := knownJA4[ja4]; ok {
		return m
	}
	// Structural prefix fallback for Chrome-family JA4 hashes whose extension
	// hash varies slightly by minor version while sharing the exact cipher hash.
	if strings.Contains(ja4, "_8daaf6152771_") {
		return ja4Match{client: "Chrome", matched: true}
	}
	if strings.Contains(ja4, "_5b57614c22b0_") {
		return ja4Match{client: "Firefox", matched: true}
	}
	if strings.Contains(ja4, "_a09f3c656075_") {
		return ja4Match{baseFamily: "Apple", client: "Safari", matched: true}
	}
	return ja4Match{}
}

// classifyOSEndpoint matches strictly OS-exclusive connectivity, telemetry, push,
// update, and mDNS service names (never generic sites like google.com or youtube.com).
func classifyOSEndpoint(raw string) (osEvidence, bool) {
	name := normalizeDomainName(strings.TrimSpace(raw))
	if name == "" {
		return osEvidence{}, false
	}

	// mDNS service announcements (broadcast/multicast plane on local Wi-Fi/LAN).
	if strings.HasSuffix(name, ".local") {
		switch {
		case strings.Contains(name, "_ipp._tcp"),
			strings.Contains(name, "_ipps._tcp"),
			strings.Contains(name, "_printer._tcp"),
			strings.Contains(name, "_pdl-datastream._tcp"):
			return osEvidence{baseFamily: "Embedded", label: "Embedded", class: "printer", weight: 25, source: "mDNS"}, true
		case strings.Contains(name, "_companion-link._tcp"),
			strings.Contains(name, "_apple-mobdev2._tcp"),
			strings.Contains(name, "_airplay._tcp"),
			strings.Contains(name, "_raop._tcp"):
			return osEvidence{baseFamily: "Apple", label: "Apple", weight: 25, source: "mDNS"}, true
		case strings.Contains(name, "_androidtvremote"):
			return osEvidence{baseFamily: "Android", label: "Android", class: "embedded", weight: 25, source: "mDNS"}, true
		}
		return osEvidence{}, false
	}

	// Android-exclusive endpoints (refines Linux SYN -> Android).
	switch {
	case name == "android.clients.google.com",
		name == "android.googleapis.com",
		name == "play.googleapis.com",
		name == "play-fe.googleapis.com",
		name == "fcm.googleapis.com",
		name == "mtalk.google.com",
		strings.HasSuffix(name, "-mtalk.google.com"),
		name == "connectivitycheck.android.com",
		name == "connectivitycheck.gstatic.com",
		name == "ota.googlezip.net",
		strings.HasSuffix(name, ".samsungcloud.com"),
		strings.HasSuffix(name, ".samsungosp.com"),
		strings.HasSuffix(name, ".miui.com"):
		return osEvidence{baseFamily: "Android", label: "Android", class: "phone", weight: 25, source: "SNI/DNS"}, true

	// iOS-specific endpoints.
	case name == "iosapps.itunes.apple.com",
		name == "iphone-ld.apple.com":
		return osEvidence{baseFamily: "iOS", label: "iOS", class: "phone", weight: 25, source: "SNI/DNS"}, true

	// Apple (iOS / macOS) endpoints.
	case name == "captive.apple.com",
		name == "gateway.icloud.com",
		name == "bag.itunes.apple.com",
		name == "mesu.apple.com",
		name == "init.itunes.apple.com",
		strings.HasSuffix(name, ".push.apple.com"),
		strings.HasSuffix(name, ".ls.apple.com"):
		return osEvidence{baseFamily: "Apple", label: "Apple", weight: 25, source: "SNI/DNS"}, true

	// Windows-exclusive endpoints.
	case name == "www.msftconnecttest.com",
		name == "www.msftncsi.com",
		name == "dns.msftncsi.com",
		name == "settings-win.data.microsoft.com",
		name == "ctldl.windowsupdate.com",
		strings.HasSuffix(name, ".windowsupdate.com"),
		strings.HasSuffix(name, ".delivery.mp.microsoft.com"):
		return osEvidence{baseFamily: "Windows", label: "Windows", class: "workstation", weight: 25, source: "SNI/DNS"}, true

	// Desktop Linux-exclusive endpoints.
	case name == "connectivity-check.ubuntu.com",
		name == "nmcheck.gnome.org",
		name == "networkcheck.kde.org",
		name == "archive.ubuntu.com",
		name == "security.ubuntu.com",
		name == "deb.debian.org",
		name == "mirrors.fedoraproject.org",
		name == "archlinux.org":
		return osEvidence{baseFamily: "Linux", label: "Linux", class: "workstation", weight: 25, source: "SNI/DNS"}, true
	}

	return osEvidence{}, false
}

// familiesCompatible reports whether two OS family claims describe the same OS
// lineage (e.g. Android runs the Linux kernel; iOS and macOS share Apple's XNU stack).
func familiesCompatible(a, b string) bool {
	if a == b {
		return true
	}
	if a == "" || b == "" {
		return true
	}
	pair := func(x, y string) bool {
		return (a == x && b == y) || (a == y && b == x)
	}
	return pair("Android", "Linux") ||
		pair("ChromeOS", "Linux") ||
		pair("Embedded", "Linux") ||
		pair("iOS", "Apple") ||
		pair("macOS", "Apple")
}

// moreSpecificFamily returns the narrower OS family when two families are compatible.
func moreSpecificFamily(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	rank := func(f string) int {
		switch f {
		case "Android", "ChromeOS", "iOS", "macOS", "Embedded":
			return 2
		default:
			return 1
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func formatConflictNote(ev []osEvidence, winner string) string {
	parts := make([]string, 0, len(ev))
	for _, e := range ev {
		if e.baseFamily != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", e.source, e.baseFamily))
		}
	}
	return "conflict: " + strings.Join(parts, ", ")
}
