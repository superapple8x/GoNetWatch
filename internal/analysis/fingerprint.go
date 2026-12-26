package analysis

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gonetwatch/internal/models"
)

const (
	maxFingerprintDevices    = 4096
	maxFingerprintIPBindings = 8192
	maxDeviceIPs             = 16
	maxDeviceJA4             = 8
	maxDeviceJA3             = 8
	maxDeviceNames           = 32
	counterFlushInterval     = 30 * time.Second
)

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Device represents one observed on-link device in a capture session.
type Device struct {
	MAC           string
	IP            string
	IPs           []string `json:",omitempty"`
	Hostname      string
	VendorClass   string
	OSFamily      string // Best display label (verbatim version only when DHCP/UA states it; empty when unknown)
	BaseFamily    string // Canonical OS family bucket for aggregation
	Class         string // phone, tablet, workstation, printer, embedded
	Client        string // TLS client label (e.g. Chrome, Firefox, Safari) when identified
	JA4           string
	JA3           string
	Confidence    int
	RandomizedMAC bool
	IsRouter      bool
	Conflict      bool
	MinTTL        uint8
	MaxTTL        uint8
	StackHash     uint64 `json:",omitempty"`
	FirstSeen     time.Time
	LastSeen      time.Time
	Bytes         int64
	Packets       int64
	Evidence      []string `json:",omitempty"`
}

// FingerprintMeta carries session-level device-inventory quality flags.
type FingerprintMeta struct {
	Partial bool  `json:"partial"`
	Skipped int64 `json:"skipped"`
	IPOnly  bool  `json:"ip_only"`
}

// FingerprintSummary holds lightweight session device counts without cloning
// or sorting the full device table.
type FingerprintSummary struct {
	Enabled  bool
	Count    int
	Families int
	IPOnly   bool
}

// FingerprintSnapshot is an immutable view of observed devices for UI and reports.
type FingerprintSnapshot struct {
	Devices    []Device
	Families   map[string]int
	Routers    int
	Conflicts  int
	Randomized int
	Start, End time.Time
	Partial    bool
	Skipped    int64
	IPOnly     bool
}

type ipBinding struct {
	latestMAC string
	conflict  bool
}

type deviceRecord struct {
	key           string // MAC in normal mode, IP in IP-only mode
	mac           string
	ip            string
	ips           []string
	hostname      string
	names         []string
	vendorClass   string
	ja4s          []string
	ja3s          []string
	randomizedMAC bool
	isRouter      bool

	// Per-source evidence (latest winning observation per source).
	hasDHCP     bool
	dhcpEv      osEvidence
	hasStack    bool
	stackEv     osEvidence
	stackKey    uint64
	hasTTL      bool
	ttlEv       osEvidence
	hasEndpoint bool
	endpointEv  osEvidence
	hasUA       bool
	uaEv        osEvidence
	hasSSDP     bool
	ssdpEv      osEvidence
	hasJA4      bool
	ja4Match    ja4Match

	// Computed profile fields.
	osFamily   string
	baseFamily string
	class      string
	client     string
	confidence int
	conflict   bool
	evidence   []string

	// TTL observations for v3 spoofing/NAT spread analysis.
	minTTL uint8
	maxTTL uint8

	firstSeen time.Time
	lastSeen  time.Time
	bytes     int64
	packets   int64
}

type ipv4Subnet struct {
	netVal   uint32
	mask     uint32
	bcastVal uint32
	hasBcast bool
}

type ipClass uint8

const (
	ipClassInvalid ipClass = iota
	ipClassUnbindable
	ipClassOffLink
	ipClassOnLink
)

type fingerprintAnalyzer struct {
	mu           sync.Mutex
	start        time.Time
	localSubnets []netip.Prefix
	ipv4Subnets  []ipv4Subnet
	targetOnly   bool
	targetMAC    string

	devices          map[string]*deviceRecord
	ipBindings       map[string]*ipBinding
	ipClasses        map[string]ipClass
	dirtyProfile     map[string]struct{}
	dirtyCounters    map[string]struct{}
	lastCounterFlush time.Time
	familyCounts     map[string]int

	ipOnly  bool
	partial bool
	skipped int64

	// Atomic loss tracking called from ProcessPacket/RecordParseError without locking mu.
	loss    atomic.Bool
	dropped atomic.Int64
}

// EnableFingerprints activates passive device fingerprinting for a capture session.
// Must be called before the first packet is processed.
func (s *TrafficStats) EnableFingerprints(localSubnets []netip.Prefix) {
	prefixes := make([]netip.Prefix, 0, len(localSubnets))
	v4Subnets := make([]ipv4Subnet, 0, len(localSubnets))
	for _, p := range localSubnets {
		if !p.IsValid() {
			continue
		}
		mp := p.Masked()
		prefixes = append(prefixes, mp)
		if mp.Addr().Is4() {
			bits := mp.Bits()
			var mask uint32
			if bits > 0 {
				mask = ^uint32(0) << (32 - bits)
			}
			p4 := mp.Addr().As4()
			netVal := binary.BigEndian.Uint32(p4[:]) & mask
			v4Subnets = append(v4Subnets, ipv4Subnet{
				netVal:   netVal,
				mask:     mask,
				bcastVal: netVal | ^mask,
				hasBcast: bits < 31,
			})
		}
	}
	s.fp = &fingerprintAnalyzer{
		start:            s.startTime,
		localSubnets:     prefixes,
		ipv4Subnets:      v4Subnets,
		devices:          make(map[string]*deviceRecord, 64),
		ipBindings:       make(map[string]*ipBinding, 64),
		ipClasses:        make(map[string]ipClass, 128),
		dirtyProfile:     make(map[string]struct{}, 64),
		dirtyCounters:    make(map[string]struct{}, 64),
		lastCounterFlush: s.startTime,
		familyCounts:     make(map[string]int, 8),
	}
}

// ScopeFingerprintsToTarget restricts MITM device profiling strictly to frames
// sourced by targetMAC (source-only, never bidirectional). Observed IP-to-MAC
// mappings are still recorded for the supervisor identity guard.
func (s *TrafficStats) ScopeFingerprintsToTarget(targetMAC string) {
	if s.fp == nil {
		return
	}
	s.fp.mu.Lock()
	s.fp.targetOnly = true
	s.fp.targetMAC = strings.ToLower(strings.TrimSpace(targetMAC))
	s.fp.mu.Unlock()
}

func (f *fingerprintAnalyzer) recordLoss() {
	f.loss.Store(true)
	f.dropped.Add(1)
}

func (s *TrafficStats) analyzeFingerprintBatch(items []analysisItem) {
	if s.fp == nil || len(items) == 0 {
		return
	}
	s.fp.observeBatch(items, s)
}

type pendingDevAlert struct {
	kind     AnomalyType
	source   string
	key      string
	severity string
	msg      string
	at       time.Time
	cooldown time.Duration
}

func (f *fingerprintAnalyzer) observe(pkt models.PacketData, srcLocal bool, s *TrafficStats) {
	var devCfg DeviceAlertConfig
	if s != nil && s.anomalyDetector != nil {
		devCfg = s.anomalyDetector.config.Devices
	}
	var alertsBuf [4]pendingDevAlert
	alerts := alertsBuf[:0]

	f.mu.Lock()
	alerts = f.observeLocked(pkt, srcLocal, devCfg, alerts)
	f.mu.Unlock()

	for i := range alerts {
		a := alerts[i]
		s.anomalyDetector.reportDeviceAlert(a.kind, a.source, a.key, a.severity, a.msg, a.at, a.cooldown)
	}
}

func (f *fingerprintAnalyzer) observeBatch(items []analysisItem, s *TrafficStats) {
	var devCfg DeviceAlertConfig
	if s != nil && s.anomalyDetector != nil {
		devCfg = s.anomalyDetector.config.Devices
	}
	var alertsBuf [16]pendingDevAlert
	alerts := alertsBuf[:0]

	f.mu.Lock()
	for i := range items {
		alerts = f.observeLocked(items[i].pkt, items[i].srcLocal, devCfg, alerts)
	}
	f.mu.Unlock()

	for i := range alerts {
		a := alerts[i]
		s.anomalyDetector.reportDeviceAlert(a.kind, a.source, a.key, a.severity, a.msg, a.at, a.cooldown)
	}
}

func (f *fingerprintAnalyzer) classifySrcIPLocked(raw string) ipClass {
	if raw == "" {
		return ipClassInvalid
	}
	if cls, ok := f.ipClasses[raw]; ok {
		return cls
	}
	cls := classifyIP(raw, f.localSubnets, f.ipv4Subnets)
	if len(f.ipClasses) < maxFingerprintIPBindings {
		f.ipClasses[raw] = cls
	}
	return cls
}

func (f *fingerprintAnalyzer) observeLocked(pkt models.PacketData, srcLocal bool, devCfg DeviceAlertConfig, alerts []pendingDevAlert) []pendingDevAlert {
	ts := pkt.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}

	var dhcpClient bool
	var dhcpMAC string
	var dhcpMACRand bool
	if pkt.FP != nil && isClientDHCPMsg(pkt.FP.DHCPMsgType) {
		if m, ok, randBit := parseDeviceMAC(pkt.FP.DHCPClientMAC); ok {
			dhcpClient = true
			dhcpMAC = m
			dhcpMACRand = randBit
		}
	}

	// Determine effective source MAC. Fast-path already-known MACs in f.devices
	// to skip per-packet 17-byte hex validation and lowercasing.
	var effMAC string
	var effMACValid, effMACRand bool
	var knownRec *deviceRecord
	if dhcpClient {
		effMAC = dhcpMAC
		effMACValid = true
		effMACRand = dhcpMACRand
	} else if !f.ipOnly && pkt.SrcMAC != "" {
		if rec, ok := f.devices[pkt.SrcMAC]; ok {
			effMAC = rec.mac
			effMACValid = true
			effMACRand = rec.randomizedMAC
			knownRec = rec
		} else {
			effMAC, effMACValid, effMACRand = parseDeviceMAC(pkt.SrcMAC)
		}
	}

	// Classify SrcIP via bounded cache to avoid netip.ParseAddr + subnet loops per packet.
	cls := f.classifySrcIPLocked(pkt.SrcIP)
	bindableIP := cls == ipClassOffLink || cls == ipClassOnLink
	onLinkIP := cls == ipClassOnLink

	// Always record confirmed on-link IP-to-MAC sightings before MITM target scoping
	// so the MITM supervisor guard can detect if another MAC claims the target IP.
	if effMACValid && bindableIP && (onLinkIP || (f.targetOnly && srcLocal)) {
		if prevMAC := f.recordIPBindingLocked(pkt.SrcIP, effMAC); prevMAC != "" && !f.targetOnly && !f.ipOnly && devCfg.Enabled {
			alerts = append(alerts, pendingDevAlert{
				kind:     AnomalyDeviceIdentityConflict,
				source:   pkt.SrcIP,
				key:      "ip:" + pkt.SrcIP,
				severity: "Warning",
				msg:      fmt.Sprintf("IP %s moved from MAC %s to %s", pkt.SrcIP, prevMAC, effMAC),
				at:       ts,
				cooldown: time.Duration(devCfg.ConflictCooldownSecs) * time.Second,
			})
		}
	}

	// MITM mode: source-only target scoping (ignore gateway downlink & LAN broadcasts).
	if f.targetOnly {
		if f.targetMAC != "" {
			if !effMACValid || effMAC != f.targetMAC {
				return alerts
			}
			// Packets sourced by the target MAC itself (including global IPv6) are on-target.
			if bindableIP {
				onLinkIP = true
			}
		} else {
			if pkt.SrcIP == "" || !srcLocal {
				return alerts
			}
			if bindableIP {
				onLinkIP = true
			}
		}
	}

	// Determine device map key: MAC-keyed normally, or IP-only fallback when link-layer MAC is absent.
	var key string
	if effMACValid {
		key = effMAC
	} else if pkt.SrcMAC == "" && !dhcpClient {
		// Only enter IP-only mode if no MAC-keyed devices exist (or already in IP-only mode).
		if len(f.devices) == 0 || f.ipOnly {
			if !onLinkIP {
				return alerts
			}
			f.ipOnly = true
			key = pkt.SrcIP
		} else {
			return alerts
		}
	} else {
		// Invalid/multicast/zero MAC: ignore completely.
		return alerts
	}

	// Router isolation: off-subnet SrcIP arriving from a local MAC marks that MAC as a
	// router/gateway and must NEVER bind the remote IP or pollute OS/stack/TLS/UA profiles.
	if bindableIP && !onLinkIP {
		if f.ipOnly {
			return alerts
		}
		rec := knownRec
		created := false
		if rec == nil {
			rec, created = f.getOrCreateDeviceLocked(key, effMAC, effMACRand, ts)
			if rec == nil {
				return alerts
			}
		}
		wasRouter := rec.isRouter
		rec.isRouter = true
		rec.lastSeen = maxTime(rec.lastSeen, ts)
		rec.bytes += int64(pkt.Length)
		rec.packets++
		if created || !wasRouter {
			f.dirtyProfile[key] = struct{}{}
		} else {
			f.dirtyCounters[key] = struct{}{}
		}
		if created && !f.targetOnly && devCfg.Enabled && ts.Sub(f.start) >= time.Duration(devCfg.WarmupSeconds)*time.Second {
			alerts = append(alerts, pendingDevAlert{
				kind:     AnomalyDeviceNew,
				source:   effMAC,
				key:      effMAC,
				severity: "Info",
				msg:      fmt.Sprintf("New router device observed: %s", effMAC),
				at:       ts,
				cooldown: time.Duration(devCfg.NewCooldownSeconds) * time.Second,
			})
		}
		return alerts
	}

	rec := knownRec
	created := false
	if rec == nil {
		rec, created = f.getOrCreateDeviceLocked(key, effMAC, effMACRand, ts)
		if rec == nil {
			return alerts
		}
	}
	rec.lastSeen = maxTime(rec.lastSeen, ts)
	rec.bytes += int64(pkt.Length)
	rec.packets++

	metadataChanged := created
	// Bind confirmed on-link IP (skipping 0.0.0.0, ::, broadcast, multicast).
	if onLinkIP {
		if rec.ip != pkt.SrcIP {
			rec.ip = pkt.SrcIP
			metadataChanged = true
		}
		if rec.addIP(pkt.SrcIP) {
			metadataChanged = true
		}
	}

	// Record TTL range for on-link packets.
	if pkt.TTL > 0 {
		if rec.minTTL == 0 || pkt.TTL < rec.minTTL {
			rec.minTTL = pkt.TTL
			metadataChanged = true
		}
		if pkt.TTL > rec.maxTTL {
			rec.maxTTL = pkt.TTL
			metadataChanged = true
		}
	}

	profileChanged := false
	wasConflict := rec.conflict

	// 0. Instant OS hint from TTL observed on the first packets. Only exact
	// standard initial TTLs seen on-link are unambiguous; 64 is family-ambiguous
	// (Linux/Android/Apple all use it) so it emits nothing, as do decremented
	// (off-link) observations and initial TTL 32. Initial TTL 255 also emits
	// nothing: it is protocol-mandated on mDNS (RFC 6762) and IPv6 Neighbor
	// Discovery (RFC 4861), not an OS default, so it produced false Embedded
	// evidence and bogus conflict notes on ordinary phones. SYN-flagged packets
	// are skipped: stack classification below already derives the OS family from
	// TTL+options+window for them, so emitting TTL evidence too would
	// double-count TTL and inflate confidence.
	if pkt.TTL > 0 && !pkt.IsSYN() {
		if initial, _, ambiguous := inferInitialTTL(pkt.TTL); !ambiguous {
			var ev osEvidence
			switch initial {
			case 128:
				ev = osEvidence{baseFamily: "Windows", label: "Windows", class: "workstation", weight: 10, source: "ttl"}
			}
			if ev.baseFamily != "" && (!rec.hasTTL || rec.ttlEv != ev) {
				rec.hasTTL = true
				rec.ttlEv = ev
				profileChanged = true
			}
		}
	}

	// 1. TCP stack classification from initial SYNs (SYN=1, ACK=0) and SYN-ACK
	// replies (SYN=1, ACK=1, needed for active probes). SYN-ACKs never override
	// existing stack evidence and never update stackKey or raise stack-change
	// alerts (avoids SYN-vs-SYN-ACK layout drift false positives).
	if (pkt.IsInitialSYN() || pkt.IsSYNACK()) && pkt.TTL > 0 {
		synack := pkt.IsSYNACK()
		if !synack || !rec.hasStack {
			var optSummary models.TCPOptionSummary
			if pkt.FP != nil && pkt.FP.TCPOptionsLen > 0 {
				optSummary = models.DecodeTCPOptions(pkt.FP.TCPOptions[:pkt.FP.TCPOptionsLen])
			}
			m := classifyTCPStack(pkt.TTL, pkt.DF, pkt.TCPWindow, optSummary)
			if !synack && m.sigHash != 0 {
				if rec.stackKey != 0 && rec.stackKey != m.sigHash && !f.targetOnly && !f.ipOnly && devCfg.Enabled {
					oldFamily := rec.stackEv.baseFamily
					newFamily := m.family
					detail := "TCP stack signature changed"
					if oldFamily != "" && newFamily != "" && oldFamily != newFamily {
						detail = fmt.Sprintf("TCP stack changed (%s -> %s)", oldFamily, newFamily)
					}
					alerts = append(alerts, pendingDevAlert{
						kind:     AnomalyDeviceStackChanged,
						source:   effMAC,
						key:      effMAC,
						severity: "Warning",
						msg:      fmt.Sprintf("Device %s: %s", effMAC, detail),
						at:       ts,
						cooldown: time.Duration(devCfg.StackCooldownSeconds) * time.Second,
					})
				}
				if rec.stackKey != m.sigHash {
					rec.stackKey = m.sigHash
					metadataChanged = true
				}
			}
			if m.matched {
				weight := 30
				if m.ambiguous {
					weight = 20
				}
				ev := osEvidence{
					baseFamily: m.family,
					label:      m.family,
					class:      m.class,
					weight:     weight,
					source:     "stack",
				}
				if !rec.hasStack || rec.stackEv != ev {
					rec.hasStack = true
					rec.stackEv = ev
					profileChanged = true
				}
			}
		}
	}

	// 2. Optional handshake/broadcast metadata.
	if pkt.FP != nil {
		fp := pkt.FP

		// Client DHCP only (option 53 in {1,3,4,7,8} + valid chaddr).
		if dhcpClient {
			if host := strings.TrimSpace(models.SanitizeText(fp.DHCPHostname)); validDeviceName(host, 64) && rec.addName(host, true) {
				metadataChanged = true
			}
			if vc := strings.TrimSpace(models.SanitizeText(fp.DHCPVendorClass)); vc != "" {
				if rec.vendorClass != vc {
					rec.vendorClass = vc
					metadataChanged = true
				}
				if ev, ok := classifyDHCPVendorClass(vc); ok {
					if !rec.hasDHCP || rec.dhcpEv != ev {
						rec.hasDHCP = true
						rec.dhcpEv = ev
						profileChanged = true
					}
				}
			}
		}

		// NBNS names (identity only, never an OS claim). Prefer the NBSTAT RDATA
		// names table (nbns.netbios_name → FP.NBNSNetbiosName), which carries the
		// responder's own registered names; fall back to the echoed query name
		// (nbns.name → FP.NBNSName). Both are validated: tshark renders
		// non-printable bytes inside field values as literal "<XX>" text, and an
		// NBSTAT reply echoes the probe's wildcard query name as "*<00><00>...".
		// Multiple names arrive comma-joined from tshark's field aggregator.
		nbnsNames := fp.NBNSNetbiosName
		if nbnsNames == "" {
			nbnsNames = fp.NBNSName
		}
		for _, nbns := range strings.Split(nbnsNames, ",") {
			nbns = strings.TrimSpace(models.SanitizeText(nbns))
			if validNBNSName(nbns) && rec.addName(nbns, false) {
				metadataChanged = true
			}
		}

		// TLS JA4 (primary) and JA3 (secondary reference metadata).
		if ja4 := strings.TrimSpace(models.SanitizeText(fp.JA4)); ja4 != "" {
			if rec.addJA4(ja4) {
				metadataChanged = true
			}
			if jm := classifyTLSJA4(ja4); jm.matched {
				if !rec.hasJA4 || rec.ja4Match != jm {
					rec.hasJA4 = true
					rec.ja4Match = jm
					profileChanged = true
				}
			}
		}
		if ja3 := strings.TrimSpace(models.SanitizeText(fp.JA3)); ja3 != "" && rec.addJA3(ja3) {
			metadataChanged = true
		}

		// HTTP User-Agent.
		if fp.UserAgent != "" {
			if ev, ok := classifyUserAgent(fp.UserAgent); ok {
				if !rec.hasUA || rec.uaEv != ev {
					rec.hasUA = true
					rec.uaEv = ev
					profileChanged = true
				}
			}
		}

		// SSDP SERVER: header (gated strictly to UDP/1900 so remote HTTP
		// servers on TCP/80 are never attributed to a LAN host).
		if fp.HTTPServer != "" && pkt.Protocol == "UDP" && (pkt.SrcPort == 1900 || pkt.DstPort == 1900) {
			if ev, ok := classifySSDPServer(fp.HTTPServer); ok {
				if !rec.hasSSDP || rec.ssdpEv != ev {
					rec.hasSSDP = true
					rec.ssdpEv = ev
					profileChanged = true
				}
			}
		}
	}

	// 3. Client-initiated OS-exclusive SNI / DNS query / mDNS endpoint refinement.
	if name := clientEndpointName(pkt); name != "" {
		if ev, ok := classifyOSEndpoint(name); ok {
			if !rec.hasEndpoint || rec.endpointEv != ev {
				rec.hasEndpoint = true
				rec.endpointEv = ev
				profileChanged = true
			}
		}
	}

	if profileChanged || len(rec.evidence) == 0 {
		metadataChanged = true
		oldBase := rec.baseFamily
		rec.recomputeProfile()
		if rec.baseFamily != oldBase {
			if oldBase != "" {
				f.familyCounts[oldBase]--
				if f.familyCounts[oldBase] <= 0 {
					delete(f.familyCounts, oldBase)
				}
			}
			if rec.baseFamily != "" {
				f.familyCounts[rec.baseFamily]++
			}
		}
	}
	if created && !f.targetOnly && !f.ipOnly && devCfg.Enabled && ts.Sub(f.start) >= time.Duration(devCfg.WarmupSeconds)*time.Second {
		label := effMAC
		if rec.hostname != "" {
			label = rec.hostname + " (" + effMAC + ")"
		} else if rec.ip != "" {
			label = rec.ip + " (" + effMAC + ")"
		}
		alerts = append(alerts, pendingDevAlert{
			kind:     AnomalyDeviceNew,
			source:   effMAC,
			key:      effMAC,
			severity: "Info",
			msg:      fmt.Sprintf("New device observed: %s", label),
			at:       ts,
			cooldown: time.Duration(devCfg.NewCooldownSeconds) * time.Second,
		})
	}
	if !wasConflict && rec.conflict && !f.targetOnly && !f.ipOnly && devCfg.Enabled {
		alerts = append(alerts, pendingDevAlert{
			kind:     AnomalyDeviceIdentityConflict,
			source:   effMAC,
			key:      "mac:" + effMAC,
			severity: "Warning",
			msg:      fmt.Sprintf("Device %s has contradicting OS fingerprints (%s)", effMAC, strings.Join(rec.evidence, ", ")),
			at:       ts,
			cooldown: time.Duration(devCfg.ConflictCooldownSecs) * time.Second,
		})
	}
	if metadataChanged {
		f.dirtyProfile[key] = struct{}{}
	} else {
		f.dirtyCounters[key] = struct{}{}
	}
	return alerts
}

func (f *fingerprintAnalyzer) getOrCreateDeviceLocked(key, mac string, randMAC bool, ts time.Time) (*deviceRecord, bool) {
	if rec, ok := f.devices[key]; ok {
		return rec, false
	}
	// Refuse-at-cap (no LRU eviction): avoids DEVICE_NEW thrashing on quiet devices.
	if len(f.devices) >= maxFingerprintDevices {
		f.partial = true
		f.skipped++
		return nil, false
	}
	rec := &deviceRecord{
		key:           key,
		mac:           mac,
		randomizedMAC: randMAC,
		firstSeen:     ts,
		lastSeen:      ts,
	}
	f.devices[key] = rec
	return rec, true
}

func (f *fingerprintAnalyzer) recordIPBindingLocked(ip, mac string) string {
	if b, ok := f.ipBindings[ip]; ok {
		prev := ""
		if b.latestMAC != "" && b.latestMAC != mac {
			b.conflict = true
			prev = b.latestMAC
		}
		b.latestMAC = mac
		return prev
	}
	if len(f.ipBindings) >= maxFingerprintIPBindings {
		f.partial = true
		f.skipped++
		return ""
	}
	f.ipBindings[ip] = &ipBinding{latestMAC: mac}
	return ""
}

func (r *deviceRecord) addIP(ip string) bool {
	if slices.Contains(r.ips, ip) {
		return false
	}
	if len(r.ips) < maxDeviceIPs {
		r.ips = append(r.ips, ip)
		return true
	}
	return false
}

func (r *deviceRecord) addName(name string, preferPrimary bool) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	changed := false
	if (preferPrimary || r.hostname == "") && r.hostname != name {
		r.hostname = name
		changed = true
	}
	if slices.Contains(r.names, name) {
		return changed
	}
	if len(r.names) < maxDeviceNames {
		r.names = append(r.names, name)
		return true
	}
	return changed
}

// validDeviceName reports whether s is a plausible device name learned from
// NBNS or DHCP metadata. tshark renders non-printable bytes inside field
// values as literal "<XX>" escape text (an NBNS wildcard echo comes through
// as "*<00><00>..."), and such artifacts must never become a device hostname.
// maxLen bounds the name (15 for NetBIOS names, 64 for DHCP hostnames).
func validDeviceName(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '<' || c == '>' {
			return false
		}
	}
	return true
}

// validNBNSName applies NetBIOS naming rules on top of validDeviceName:
// computer names are at most 15 chars and cannot contain \ / : * ? " < > |.
func validNBNSName(s string) bool {
	return validDeviceName(s, 15) && s != "*" && !strings.ContainsAny(s, `\/:*?"|`)
}

func (r *deviceRecord) addJA4(ja4 string) bool {
	if slices.Contains(r.ja4s, ja4) {
		return false
	}
	if len(r.ja4s) < maxDeviceJA4 {
		r.ja4s = append(r.ja4s, ja4)
		return true
	}
	return false
}

func (r *deviceRecord) addJA3(ja3 string) bool {
	if slices.Contains(r.ja3s, ja3) {
		return false
	}
	if len(r.ja3s) < maxDeviceJA3 {
		r.ja3s = append(r.ja3s, ja3)
		return true
	}
	return false
}

func (r *deviceRecord) recomputeProfile() {
	var sources []osEvidence
	if r.hasDHCP {
		sources = append(sources, r.dhcpEv)
	}
	if r.hasStack {
		sources = append(sources, r.stackEv)
	}
	if r.hasEndpoint {
		sources = append(sources, r.endpointEv)
	}
	if r.hasUA {
		sources = append(sources, r.uaEv)
	}
	if r.hasSSDP {
		sources = append(sources, r.ssdpEv)
	}
	if r.hasJA4 && r.ja4Match.baseFamily != "" {
		sources = append(sources, osEvidence{
			baseFamily: r.ja4Match.baseFamily,
			label:      r.ja4Match.baseFamily,
			weight:     15,
			source:     "JA4",
		})
	}
	if r.hasTTL {
		sources = append(sources, r.ttlEv)
	}

	r.client = ""
	if r.hasJA4 {
		r.client = r.ja4Match.client
	}

	if len(sources) == 0 {
		r.osFamily = ""
		r.baseFamily = ""
		r.class = ""
		r.confidence = 0
		r.conflict = false
		r.evidence = r.evidence[:0]
		if r.hasJA4 && r.ja4Match.client != "" {
			r.evidence = append(r.evidence, "JA4 ("+r.ja4Match.client+")")
		} else if len(r.ja4s) > 0 {
			r.evidence = append(r.evidence, "JA4")
		} else if r.ip != "" {
			r.evidence = append(r.evidence, "ARP/IP only")
		} else {
			r.evidence = append(r.evidence, "L2 only")
		}
		return
	}

	// Pick the best agreeing cluster by total weight (tie-break: DHCP > stack > UA > JA4 > ttl).
	bestIdx := 0
	bestWeight := -1
	for i := range sources {
		w := 0
		for j := range sources {
			if familiesCompatible(sources[i].baseFamily, sources[j].baseFamily) {
				w += sources[j].weight
			}
		}
		if w > bestWeight {
			bestWeight = w
			bestIdx = i
		}
	}

	winnerBase := sources[bestIdx].baseFamily
	winnerLabel := sources[bestIdx].label
	winnerClass := sources[bestIdx].class
	totalWeight := 0
	contradicted := false
	evList := make([]string, 0, len(sources)+2)

	for _, e := range sources {
		if familiesCompatible(winnerBase, e.baseFamily) {
			totalWeight += e.weight
			winnerBase = moreSpecificFamily(winnerBase, e.baseFamily)
			// Prefer verbatim versioned labels from DHCP or UA over generic stack names.
			if (e.source == "DHCP" || e.source == "UA") && len(e.label) > len(winnerLabel) {
				winnerLabel = e.label
			} else if winnerLabel == "" || (moreSpecificFamily(winnerLabel, e.baseFamily) == e.baseFamily && !strings.Contains(winnerLabel, " ")) {
				winnerLabel = e.label
			}
			if winnerClass == "" && e.class != "" {
				winnerClass = e.class
			}
			evList = append(evList, e.source)
		} else {
			contradicted = true
		}
	}

	// A recognized cross-platform JA4 client (e.g. Chrome/Firefox) adds +15 supporting
	// confidence when an OS is already established and uncontradicted.
	if r.hasJA4 && r.ja4Match.baseFamily == "" {
		totalWeight += 15
		evList = append(evList, "JA4")
	}

	if contradicted {
		r.conflict = true
		r.confidence = min(40, totalWeight)
		evList = append(evList, formatConflictNote(sources, winnerBase))
	} else {
		r.conflict = false
		r.confidence = min(100, totalWeight)
	}
	r.baseFamily = winnerBase
	r.osFamily = winnerLabel
	r.class = winnerClass
	r.evidence = evList
}

func (r *deviceRecord) snapshot() Device {
	d := Device{
		MAC:           r.mac,
		IP:            r.ip,
		Hostname:      r.hostname,
		VendorClass:   r.vendorClass,
		OSFamily:      r.osFamily,
		BaseFamily:    r.baseFamily,
		Class:         r.class,
		Client:        r.client,
		Confidence:    r.confidence,
		RandomizedMAC: r.randomizedMAC,
		IsRouter:      r.isRouter,
		Conflict:      r.conflict,
		MinTTL:        r.minTTL,
		MaxTTL:        r.maxTTL,
		StackHash:     r.stackKey,
		FirstSeen:     r.firstSeen,
		LastSeen:      r.lastSeen,
		Bytes:         r.bytes,
		Packets:       r.packets,
	}
	if len(r.ips) > 0 {
		d.IPs = slices.Clone(r.ips)
	}
	if len(r.ja4s) > 0 {
		d.JA4 = r.ja4s[0]
	}
	if len(r.ja3s) > 0 {
		d.JA3 = r.ja3s[0]
	}
	if len(r.evidence) > 0 {
		d.Evidence = slices.Clone(r.evidence)
	}
	return d
}

// FingerprintSummary returns lightweight device counts in O(1) without cloning
// device slices or sorting.
func (s *TrafficStats) FingerprintSummary() FingerprintSummary {
	f := s.fp
	if f == nil {
		return FingerprintSummary{}
	}
	f.mu.Lock()
	out := FingerprintSummary{
		Enabled:  true,
		Count:    len(f.devices),
		Families: len(f.familyCounts),
		IPOnly:   f.ipOnly,
	}
	f.mu.Unlock()
	return out
}

// FingerprintSnapshot returns an immutable copy of all observed devices.
// A zero snapshot with Devices == nil indicates fingerprinting is disabled.
func (s *TrafficStats) FingerprintSnapshot(now time.Time) FingerprintSnapshot {
	f := s.fp
	if f == nil {
		return FingerprintSnapshot{}
	}
	f.mu.Lock()
	out := FingerprintSnapshot{
		Devices:  make([]Device, 0, len(f.devices)),
		Families: make(map[string]int, len(f.familyCounts)),
		Start:    f.start,
		End:      now,
		Partial:  f.partial || f.loss.Load(),
		Skipped:  f.skipped + f.dropped.Load(),
		IPOnly:   f.ipOnly,
	}
	for _, rec := range f.devices {
		d := rec.snapshot()
		if d.BaseFamily != "" {
			out.Families[d.BaseFamily]++
		}
		if d.IsRouter {
			out.Routers++
		}
		if d.Conflict {
			out.Conflicts++
		}
		if d.RandomizedMAC {
			out.Randomized++
		}
		out.Devices = append(out.Devices, d)
	}
	f.mu.Unlock()

	sort.Slice(out.Devices, func(i, j int) bool {
		if !out.Devices[i].LastSeen.Equal(out.Devices[j].LastSeen) {
			return out.Devices[i].LastSeen.After(out.Devices[j].LastSeen)
		}
		if out.Devices[i].MAC != out.Devices[j].MAC {
			return out.Devices[i].MAC < out.Devices[j].MAC
		}
		return out.Devices[i].IP < out.Devices[j].IP
	})
	return out
}

// TargetDeviceProfile returns the single device profile when MITM target scoping is active.
func (s *TrafficStats) TargetDeviceProfile() (Device, bool) {
	f := s.fp
	if f == nil {
		return Device{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.targetMAC != "" {
		if rec, ok := f.devices[f.targetMAC]; ok {
			return rec.snapshot(), true
		}
		return Device{}, false
	}
	for _, rec := range f.devices {
		return rec.snapshot(), true
	}
	return Device{}, false
}

// LatestMACForIP returns the most recent MAC observed sourcing confirmed on-link traffic
// for ip. Used by the MITM supervisor guard to detect lease reassignment.
func (s *TrafficStats) LatestMACForIP(ip string) (string, bool) {
	f := s.fp
	if f == nil || ip == "" {
		return "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if b, ok := f.ipBindings[ip]; ok && b.latestMAC != "" {
		return b.latestMAC, true
	}
	return "", false
}

// DrainDirtyDevices returns all devices created or updated since the previous
// drain along with current session fingerprint metadata, clearing both dirty sets.
func (s *TrafficStats) DrainDirtyDevices() ([]Device, FingerprintMeta) {
	return s.drainDirtyDevices(time.Now(), true)
}

// drainDirtyDevices always flushes profile/identity changes immediately, while
// throttling pure byte/packet counter updates to counterFlushInterval on
// periodic checkpoints (and always flushing everything on final shutdown).
func (s *TrafficStats) drainDirtyDevices(now time.Time, final bool) ([]Device, FingerprintMeta) {
	f := s.fp
	if f == nil {
		return nil, FingerprintMeta{}
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	meta := FingerprintMeta{
		Partial: f.partial || f.loss.Load(),
		Skipped: f.skipped + f.dropped.Load(),
		IPOnly:  f.ipOnly,
	}
	flushCounters := final || now.Sub(f.lastCounterFlush) >= counterFlushInterval
	if len(f.dirtyProfile) == 0 && (!flushCounters || len(f.dirtyCounters) == 0) {
		return nil, meta
	}
	capHint := len(f.dirtyProfile)
	if flushCounters {
		capHint += len(f.dirtyCounters)
	}
	out := make([]Device, 0, capHint)
	for key := range f.dirtyProfile {
		if rec, ok := f.devices[key]; ok {
			out = append(out, rec.snapshot())
		}
		delete(f.dirtyCounters, key)
	}
	clear(f.dirtyProfile)
	if flushCounters {
		for key := range f.dirtyCounters {
			if rec, ok := f.devices[key]; ok {
				out = append(out, rec.snapshot())
			}
		}
		clear(f.dirtyCounters)
		f.lastCounterFlush = now
	}
	return out, meta
}

func clientEndpointName(pkt models.PacketData) string {
	if pkt.SNI != "" {
		return pkt.SNI
	}
	if pkt.HTTPHost != "" {
		return pkt.HTTPHost
	}
	if pkt.DNS != nil {
		if !pkt.DNS.Response {
			return pkt.DNS.Name
		}
		return ""
	}
	// mDNS / non-port-53 discovery queries populate Hostname without DNS.
	return pkt.Hostname
}

func isClientDHCPMsg(msgType uint8) bool {
	switch msgType {
	case 1, 3, 4, 7, 8: // Discover, Request, Decline, Release, Inform
		return true
	default:
		return false
	}
}

// parseDeviceMAC validates a 6-octet colon-separated MAC, lowercases it, rejects
// all-zero and multicast/broadcast MACs, and returns the IEEE locally administered bit.
func parseDeviceMAC(raw string) (mac string, valid, randomized bool) {
	if len(raw) != 17 {
		return "", false, false
	}
	var b [6]byte
	allZero := true
	for i := 0; i < 6; i++ {
		if i > 0 && raw[i*3-1] != ':' {
			return "", false, false
		}
		hi, ok1 := hexNibbleVal(raw[i*3])
		lo, ok2 := hexNibbleVal(raw[i*3+1])
		if !ok1 || !ok2 {
			return "", false, false
		}
		v := (hi << 4) | lo
		b[i] = v
		if v != 0 {
			allZero = false
		}
	}
	if allZero || (b[0]&0x01) != 0 {
		return "", false, false
	}
	return strings.ToLower(raw), true, (b[0] & 0x02) != 0
}

func hexNibbleVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func classifyIP(raw string, localSubnets []netip.Prefix, v4Subnets []ipv4Subnet) ipClass {
	addr, ok := parseCleanAddr(raw)
	if !ok {
		return ipClassInvalid
	}
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() || addr == ipv4Broadcast {
		return ipClassUnbindable
	}
	if addr.Is4() {
		a4 := addr.As4()
		ipVal := binary.BigEndian.Uint32(a4[:])
		onLink := addr.IsLinkLocalUnicast()
		for _, sub := range v4Subnets {
			if sub.hasBcast && ipVal == sub.bcastVal {
				return ipClassUnbindable // IPv4 subnet directed broadcast
			}
			if (ipVal & sub.mask) == sub.netVal {
				onLink = true
			}
		}
		if len(localSubnets) == 0 && !onLink {
			onLink = addr.IsPrivate()
		}
		if onLink {
			return ipClassOnLink
		}
		return ipClassOffLink
	}
	if isOnLinkAddr(addr, localSubnets) {
		return ipClassOnLink
	}
	return ipClassOffLink
}

func parseCleanAddr(raw string) (netip.Addr, bool) {
	if raw == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isOnLinkAddr(addr netip.Addr, localSubnets []netip.Prefix) bool {
	if addr.IsLinkLocalUnicast() {
		return true
	}
	if len(localSubnets) > 0 {
		for _, p := range localSubnets {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	return addr.IsPrivate()
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
