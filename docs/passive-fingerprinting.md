# Passive device fingerprinting

Milestone 6 · v1 implemented (passive + scoped MITM) · Baseline `8eec26c`

Today **Passive** and **MITM** are two ways to run the same capture pipeline. MITM
adds an active component: ARP/NDP spoofing, kernel forwarding, target-scoped
statistics, a liveness supervisor and a target badge in the UI. Passive has no
equivalent of its own; it is the same pipeline pointed at a whole interface and
scoped to nothing.

As a result, passive sessions can describe **traffic** but not the **devices**
that produce it. `TrafficStats` is keyed by IP address throughout: `ipBytes`,
`lastSeen`, `localIPs`, `allDomains`. The Ethernet source is already parsed into
[PacketData.SrcMAC](../internal/models/packet_data.go#L10) — it was added to learn
the MITM target's rotating IPv6 addresses — but nothing binds an address to a
device. A passive session can say that `10.0.0.42` transferred 3 MB and resolved
`app.example`; it cannot say that the same address is an Android phone on Wi-Fi,
that it changed identity twice this hour, or that `10.0.0.7` is a printer that
has never spoken TLS.

This document proposes closing that gap with **passive device fingerprinting**: a
session kind that identifies hosts from what they already broadcast and transmit,
without intercepting anything. It is the first passive capability that MITM
cannot replicate, and it makes MITM itself safer.

## Why this is worth building

### MITM answers a question that requires a target already

The MITM workflow starts with `-target` and `-gateway`. Choosing those addresses
is the hard part, and today the only guidance is a byte count. Fingerprinting
turns selecting a target into an informed decision:

```text
device appears -> "Windows 11, Chrome, JA4 t13d1516h2_..." -> worth intercepting?
               -> only now do -target/-gateway make sense
```

### It covers devices that MITM is structurally blind to

MITM sees one host because exactly one host was poisoned. On the broadcast plane
— DHCP, ARP, mDNS, SSDP, NBNS — passive capture sees every device that joins the
segment. Two of those sources are decisive:

- **DHCP option 60 (vendor class)** identifies the OS family of a device before
  it sends a single byte of TCP: `android-dhcp-14`, `MSFT 5.0`,
  `dhcpcd-10.0.1:Linux-6.6.30`, `udhcp 1.36.1`. GoNetWatch captures **no DHCP
  fields at all** today, so this is entirely untapped.
- **ARP** supplies the MAC-to-IP binding that everything else can be keyed to.

Both are broadcast and therefore visible on an ordinary switched port, which is
the deployment most users have.

### It makes unattended monitoring meaningful

`gonetwatch monitor -i eth0 --headless` under systemd is an advertised workflow
([README](../README.md#running-under-systemd)). Nobody wants a daemon that
permanently ARP-poisons one host; passive fingerprinting accrues value for days
with zero disruption, and it lands in the SQLite history and reports that
already exist. "Which devices have I seen this week, and what are they?" is a
question the tool cannot answer today at all.

### Changes are the actionable part

Static labels age quickly; transitions do not:

- a new device on the segment,
- the same IP served by a different MAC,
- the same MAC presenting a different stack signature,

are each consistent with a benign cause (guest joined, DHCP renewal, OS upgrade)
and with a hostile one (ARP spoofing, rogue DHCP, MAC cloning). Passive capture
can see these; MITM cannot, because it watches a single address by construction.

### It reduces the risk of MITM itself

The liveness supervisor ([supervisor.go](../internal/supervisor/supervisor.go))
currently answers "is the target still sending packets?" and, on recovery,
intentionally adopts whatever MAC answers ARP (`UpdateTargetMAC`). Fingerprint
identity lets it answer the sharper question: **is the MAC behind this IP still
the same device?** If the target leaves and the lease is reassigned, today the
supervisor keeps poisoning (or resumes on the new MAC) and the capture silently
attributes a stranger's traffic to the old target — a correctness problem and, on
shared networks, a legal one. A sticky identity check in the guard turns a
heuristic into a constraint.

### It enables per-device profiling without interception

The DNS analyzer already carries the client address in its pending key
([dns_pending.go:8](../internal/analysis/dns_pending.go#L8)) but discards it when
writing rows, so `DomainStats` is keyed by name only. Once MAC-to-IP identity
exists, "this device talks to these names" becomes available for **all** devices
instead of only the MITM target. That is the strongest passive feature available
and it needs no spoofing.

### What it does not buy

No payload and no content, no per-host byte accounting for hosts that never talk
to this machine, and no certainty: TTL, window, options, JA4 and JA3 are all
rewritten by NAT, VPNs, proxies and load balancers, and can be spoofed
deliberately. Every label is a claim with a confidence, never a verdict.

## Relationship to MITM

| Dimension | Passive + fingerprints | MITM |
| --- | --- | --- |
| Scope | every visible on-link device | one device, by force |
| Answers | "what is this device?" | "what is this device doing?" |
| Privileges | capture only | root (spoofing + forwarding) |
| Risk to the network | none | forwarding, ARP/NDP state, target connectivity |
| Duration | days, unattended | minutes, supervised |
| Data plane | broadcast/multicast + traffic to this host | the target's full traffic |
| Alerts | new device, identity conflict, stack drift | target offline/back, target identity mismatch |
| Report | device inventory and OS distribution | bytes, DNS, domains for the target |

The two compose rather than compete: passive finds, MITM inspects. In a MITM
session the feature degrades intentionally — scoped strictly to the target's
source MAC, the analyzer produces a single device profile that becomes
**context** for that session ("Android 14, Chrome, JA4 …") and a safety guard
for the supervisor.

## Scope

**v1 — device inventory.** MAC-keyed on-link devices from DHCP, ARP, NBNS and
TCP SYN + TLS (JA4/JA3) + HTTP UA signatures; locally administered (randomized)
MAC detection; router/gateway isolation for routed traffic; a sixth dashboard
tab; a report section; three alerts; a sticky supervisor guard in MITM sessions.

**v2 — attribution.** Per-device domain/name edges, optional local OUI vendor
lookup (no network access), device-class heuristics from mDNS/SSDP/ports, merge
with [discovery](../internal/discovery/scanner.go) results, device history and
export.

**v3 — behavioural passive detection.** Spoofing inference from TTL/signature
mismatch for one address, passive port-scan detection (SYN without completion),
cleartext-protocol flags, VPN/tunnel heuristics from MSS, QUIC and TTL anomalies.

**Out of scope.** Active probing of any kind, reverse DNS, whois/ASN, geolocation,
JA3/JA4-to-malware feeds, packet storage, and any external enrichment.

The earlier design note [dns-analytics.md](dns-analytics.md) (line 11) states
"No active lookups, device profiling, third-party enrichment". That constraint
belongs to the DNS milestone; this document supersedes the device-profiling part
of it deliberately. The "no active lookups" and "no third-party enrichment" parts
stand.

## Architecture review at baseline

| Current path | Finding | Design consequence |
| --- | --- | --- |
| [main.go:206](../main.go#L206) → `session.Monitor` | Mode is expressed as optional fields (`Target`, `TargetMAC`, `ObserveTargetIPv6`, `OnStart`), set by `MITM.Apply` | Call `EnableFingerprints(localSubnets)` from `session.Run`; in MITM also call `ScopeFingerprintsToTarget(targetMAC)` |
| [tshark adapter](../internal/tshark/monitor.go) | One stream, strict positional layout, `-E occurrence=f` ([monitor.go:72](../internal/tshark/monitor.go#L72)), 2,048-byte snapshot ([monitor.go:42](../internal/tshark/monitor.go#L42)), `tcp.desegment_tcp_streams:FALSE` | Extend the passive layout only, placing always-present L3/L4 fields before rare handshake/broadcast fields so empty tails fast-skip cleanly; decode TCP options from `tcp.options` on SYNs only; raise snapshot length to 4096 |
| [PacketData](../internal/models/packet_data.go) | Carries `SrcMAC` already; value-copied into `analysisChan` and `batch [64]PacketData` | Keep tiny non-pointer scalars (`TTL`, `DF`, `TCPFlags`, `TCPWindow`) inline; put rare strings/options behind `*FingerprintData` (mirroring `DNS *DNSMessage`) so normal frames pay zero allocations and minimal copy/GC cost |
| [TrafficStats](../internal/analysis/stats.go) | Keyed by IP; `maxKeys` 16,384; fast path under `s.mu`; `ScopeDNSToLocalIPs` permits both upload and download | Keep the fast path untouched; fingerprint updates run in `analysisWorker` only; MITM fingerprint scoping is source-only (`SrcMAC`), never bidirectional |
| [dns.go](../internal/analysis/dns.go) | Established pattern: `EnableDNS()`, bounded records (refuse-at-cap), immutable snapshot, partial flags | Mirror the structure: `EnableFingerprints()`, refuse-at-cap device/binding maps, immutable snapshot |
| [Intervals](../internal/analysis/intervals.go) / [run.go](../internal/session/run.go) | `recorder.flush` persists intervals and changed incidents every `FlushSeconds`; `store == nil` builds `Snapshot` in memory | Track dirty devices and upsert changed rows on every `recorder.flush` + final `CloseAt`, and populate `Snapshot.Devices` when `store == nil` |
| [sqlite.go](../internal/storage/sqlite.go) | Schema guard accepts 1–3 ([sqlite.go:126](../internal/storage/sqlite.go#L126)); `Store.Load` gates columns by `s.version` | Schema 4 migration adds `devices` table + `devices_meta` on `sessions`; read-only opens never migrate |
| [view.go](../internal/tui/view.go) / [update.go](../internal/tui/update.go) | Five tabs; `1`–`5` keys ([update.go:209](../internal/tui/update.go#L209)); hard-coded 5-element arrays for compact labels ([view.go:178](../internal/tui/view.go#L178)) and footer hints ([view.go:211](../internal/tui/view.go#L211), [view.go:219](../internal/tui/view.go#L219)) | Sixth tab, sixth key, sixth entry in all three arrays; header badge in passive mode; sanitize untrusted strings via `clean(...)` |
| [anomalies.go](../internal/analysis/anomalies.go) | `AnomalyType` constants, cooldowns, adaptive baselines | Three new types with per-MAC cooldown and a warm-up window |
| [supervisor.go](../internal/supervisor/supervisor.go) | Probes only after `TargetTimeout` silence; paused path calls `UpdateTargetMAC` and auto-resumes on traffic or ARP reply | Add passive MAC check on every tick, compare MAC after active probes, and add a sticky mismatch pause state that calls `HealGateway()` and refuses to adopt a new MAC |

## Toolchain evidence

Verified against TShark 4.6.10 on the development host. Field names come from
`tshark -G fields`; the behaviours come from synthetic pcaps built with a small
Python generator (text2pcap is not usable here because `-T` synthesizes its own
TCP header, which omits options).

| Source | Field | Status |
| --- | --- | --- |
| L2 | `eth.src`, `sll.src.eth` (SLL v1 and SLL2 — SLL2 reuses the `sll.*` namespace, alongside `sll.ifindex`) | present |
| L3 | `ip.ttl`, `ip.id`, `ip.flags.df`, `ipv6.hlim` | present |
| L4 | `tcp.flags`, `tcp.window_size_value`, `tcp.options` (raw option bytes, hex) | present |
| TLS | `tls.handshake.ja4`, `ja4_r`, `tls.handshake.ja3`, `ja3_full`, `ja3s`, `extensions_alpn_str`, `ciphersuite` | present (`t12d010300_…` / `3bfdb2fe…`) |
| DHCP | `dhcp.option.dhcp` (53), `dhcp.hw.mac_addr` (`chaddr`), `dhcp.option.hostname` (12), `dhcp.option.vendor_class_id` (60), `dhcp.option.requested_ip_address` (50) | present |
| Names | `nbns.name`, `dns.qry.name`, `mdns` names via `dns.qry.name` | present |
| Application | `http.user_agent`, `http.server`, `ssh.protocol`, `quic.version` | present |
| Missing | `quic.tls.ja3`, single-field DHCP option 55 parameter request list | not available |

### 1. `occurrence=f` truncates repeated fields

```text
$ tshark -r syn2.pcap -T fields -e tcp.option_kind -e tcp.options
2,1,3,1,1,4	020405b40103030701010402
$ tshark -r syn2.pcap -T fields -E occurrence=f -e tcp.option_kind -e tcp.options
2	020405b40103030701010402
```

The current adapter uses `occurrence=f`, so per-option fields
(`tcp.option_kind`, `tcp.option_len`, `dhcp.option.request_list_item`) collapse
to the first item and cannot express order. **`tcp.options` is the correct
input**: one occurrence, full kind/length/value sequence, complete ordering.
Decode it in Go — TCP options are at most 40 bytes, so this is a fixed-size loop
with no allocation, and it runs **only on initial SYNs** (`tcp.flags & 0x12 == 0x02`).

### 2. The snapshot length silently destroys JA4/JA3 on large handshakes

A synthetic single-frame ClientHello of 2,570 bytes (2,400-byte post-quantum key
share, the shape current browsers send) through `editcap -s 2048`:

```text
full frame:      ja3=dc7b7a7f042fffada6fb967d1279a5c5
truncated 2048:  ja3=(empty)   cap_len=2048 len=2570
```

`captureSnapLen = "2048"` ([monitor.go:42](../internal/tshark/monitor.go#L42))
is at the edge of modern handshakes. A truncated ClientHello is not an error and
produces no diagnostic — the fingerprint is simply absent for the newest clients.
**Raise to 4096** when the fingerprint layout is enabled.

**Important caveat:** raising the snaplen to 4096 recovers post-quantum
ClientHellos when GRO/LRO coalesces them into one >2048-byte super-frame (common
on Linux host RX). On a standard 1,500-byte MTU without GRO (Wi-Fi, mirror
ports, forwarded segments), a 2,570-byte ClientHello arrives as two TCP
segments, which TShark will not reassemble while `tcp.desegment_tcp_streams:FALSE`
and `tls.desegment_ssl_records:FALSE` ([monitor.go:27-31](../internal/tshark/monitor.go#L27-L31))
remain disabled to keep TShark memory bounded. That trade-off is deliberate and
is documented in *Risks and limits*.

### 3. Cost of the extra fields and fast-skip column order

Measured on a synthetic pcap of 40,000 TCP frames (`tshark -r … -T fields -E occurrence=f`)
using an earlier 37-field prototype:

| Layout | Fields | Wall time | Stream bytes |
| --- | --- | --- | --- |
| Legacy | 17 | 0.79 s | 4.13 MB |
| Current passive | 25 | 0.79 s | 4.45 MB |
| 37-field prototype | 37 | 0.87 s | 5.17 MB |

Twelve extra fields cost about +10% dissect/format time and +25% stream bytes on
this machine; the finalized 39-field v1 layout (below) will be re-measured in
milestone 1 before locking in.

On the Go side, `parseLayout` ([monitor.go:198-209](../internal/tshark/monitor.go#L198-L209))
must preserve exact column-count validation so truncated or malformed lines are
still rejected. Because `ip.ttl`, `ip.flags.df`, `ipv6.hlim`, `tcp.flags`,
`tcp.window_size_value`, and `tcp.options` (RFC 7323 TCP timestamps) are
populated on ordinary TCP data frames, placing those **6 per-packet fields
first** and the **8 rare handshake/broadcast fields last** lets the parser check
a single `bytes.Equal(rest, emptyRareTail)` (7 consecutive `\t` bytes) after
column 31. On ~98% of packets that single comparison both validates the exact
column count and skips 8 `IndexByte` scans.

Because `http.user_agent`, `dhcp.option.hostname`, `dhcp.option.vendor_class_id`,
and `nbns.name` carry untrusted device/peer text inside a tab-delimited stream,
milestone 1 must also test TShark's escaping of `\t` and `\n` in `-T fields`
output and sanitize control characters before TUI rendering.

## Measurement contract

### Identity

A device is an **on-link MAC address**. An IP is an attribute that may change;
the MAC is the anchor that survives DHCP renewal, IPv6 privacy addresses and
roaming within the session. `PacketData.SrcMAC` is already lowercase; use it
directly. Rows are keyed by MAC, with a bounded secondary map of IP bindings (an
IP may be seen for several MACs over a session — that is the signal for identity
conflicts).

Four identity boundaries are mandatory:

1. **On-link vs. routed traffic (router isolation).** On a LAN, every inbound
   packet from the internet arrives with `eth.src = <gateway MAC>` and
   `ip.src = <remote server IP>`, carrying remote servers' TTLs, TCP options,
   and TLS/HTTP headers. At session start, capture the interface's local IPv4
   and IPv6 CIDR prefixes (plus `fe80::/10`). A packet whose `SrcIP` falls
   outside all local prefixes identifies `SrcMAC` as a **router/gateway**
   (`IsRouter = true`) and **must never** add `SrcIP` to the IP-binding table,
   update OS/stack/TLS/UA fingerprints for that MAC, or trigger conflict/drift
   alerts. The gateway's own on-link traffic (ARP, DHCP, router-IP packets)
   still profiles the router normally.
2. **Exclude unspecified, broadcast, and multicast addresses.** Ignore frames
   whose `SrcMAC` is empty (handled below), all-zero, or multicast
   (`(b0 & 0x01) != 0`). Never insert `0.0.0.0`, `255.255.255.255`, `::`, or
   multicast IPs (`224.0.0.0/4`, `ff00::/8`) into the IP-binding table —
   otherwise every DHCP DISCOVER (`ip.src = 0.0.0.0`), RFC 5227 ARP Probe
   (`arp.src.proto_ipv4 = 0.0.0.0`), and IPv6 DAD frame (`ipv6.src = ::`) would
   immediately trigger false `DEVICE_IDENTITY_CONFLICT` alerts.
3. **Locally administered (randomized) MAC flag.** Check bit 1 of the first MAC
   octet (`(b0 & 0x02) != 0`). Setting `RandomizedMAC = true` requires no OUI
   table, explains why mobile devices lack a hardware vendor, and gives context
   for `DEVICE_NEW` alerts on Wi-Fi.
4. **Missing link layer (IP-only mode).** If `SrcMAC` is empty (e.g. loopback,
   tun/VPN, or point-to-point interfaces), the capture falls back to **IP-only
   identity**: rows are keyed by on-link IP, labelled "no link layer", and the
   three MAC/IP identity alerts are suppressed rather than guessed. For
   `-i any`, the adapter appends `sll.src.eth` (which TShark 4.6.10 populates
   for both SLL v1 and SLL2) and falls back to `SrcMAC` from `sll.src.eth`
   whenever `eth.src` is empty.

### Capture layout

Keep one stream and one layout per mode, as today, selected together with its
parser the way `dnsCaptureArgs` already pairs DNS fields with their decoder. The
v1 passive layout appends **14 fields** to the existing 25 (39 total), ordered
for the empty-tail fast path:

```text
# Always-present / common L3+L4 scalars (6):
ip.ttl  ip.flags.df  ipv6.hlim  tcp.flags  tcp.window_size_value  tcp.options

# Rare handshake / broadcast tail (8 — skipped in one bytes.Equal when empty):
tls.handshake.ja4  tls.handshake.ja3  http.user_agent
dhcp.option.dhcp  dhcp.hw.mac_addr  dhcp.option.vendor_class_id
dhcp.option.hostname  nbns.name
```

Two fields from earlier exploration are deliberately omitted from v1:

- `dhcp.option.requested_ip_address` (option 50) represents an unconfirmed lease
  request in DISCOVER/REQUEST, not an owned IP; binding it before server ACK
  creates false identity conflicts. Confirmed IPs come from non-zero `ip.src`,
  `ipv6.src`, and `arp.src.proto_ipv4`.
- `quic.version` has no v1 consumer and is deferred until v3 tunnel/QUIC
  heuristics.

When capturing on `-i any`, a third variant appends `sll.src.eth` (40 fields) so
Linux cooked v1/SLL2 captures still bind MACs when link-layer addresses are
present. The legacy 17-field layout stays for existing tests and callers that
have not opted in.

### What counts as an observation

1. A fingerprint observation is a **first-seen or changed value per device per
   source**, not one per packet. A phone sending 400 SYNs in a session
   contributes one TCP signature, one JA4 if its handshake repeats, and a count
   of sightings.
2. **TCP stack signatures read initial SYNs only** (`tcp.flags & 0x12 == 0x02`,
   i.e., `SYN=1, ACK=0`). Non-SYN TCP packets (SYN-ACK, ACK, data, FIN, RST)
   carry dynamic window sizes and trimmed options and must never enter the TCP
   signature classifier or trigger `DEVICE_STACK_CHANGED`.
3. **TLS client fingerprints key primarily on JA4**, not JA3. Modern Chromium
   browsers randomize TLS extension order on every handshake, rotating JA3 on
   nearly every connection while keeping JA4 stable. JA3 is stored as secondary
   reference metadata only.
4. **DHCP reads client messages only**: `dhcp.option.dhcp` in `{1, 3, 4, 7, 8}`
   (Discover, Request, Decline, Release, Inform) with a non-empty valid
   `dhcp.hw.mac_addr`. Server replies (Offer=2, Ack=5, Nak=6) contribute nothing
   to the client profile. Key DHCP client attributes to `dhcp.hw.mac_addr`
   rather than `eth.src` so DHCP relays do not misattribute client vendor class
   or hostname to the relay's MAC.
5. **ARP contributes a MAC-to-IP binding** only when `arp.src.proto_ipv4` is
   non-zero (excluding RFC 5227 ARP probes) and on-link. ARP alone never
   justifies an OS claim.
6. **Rejected frames** (wrong column count, bad epoch, bad length) count as
   skips and set the partial flag. They must never create or update a device.
7. **Whole-session retention with refuse-at-cap.** A device seen in a session is
   retained for the session; there is no rolling eviction window and no LRU
   eviction (evicting quiet devices like printers would cause false `DEVICE_NEW`
   alerts when they next speak). Caps refuse new entries instead (below).

### Initial TTL inference

Observed TTL is decremented by every hop, so it cannot be compared directly to a
stack default. Infer the initial TTL as the nearest of `{32, 64, 128, 255}` at or
above the observed value, and treat unset/zero as unknown. For on-link traffic
(zero hops expected), observed values equal to `{32, 64, 128, 255}` are strong
signals while decremented values lower confidence (and hint at a tethered/NATed
device or hidden hop). Record the ambiguity class, because `64` is consistent
with both "initial 64, zero hops" and "initial 128, 64 hops"; ambiguity lowers
confidence and must never be resolved by picking the more interesting answer.
IPv6 uses the hop limit with the same rule. When a device's observed TTL varies
within a session, record the minimum and the spread — that spread is
spoofing/NAT evidence in v3.

### Confidence

Each source contributes evidence with a weight; confidence is the sum of the
weights of the sources that agree, capped at 100, reported as a percentage with
the evidence listed next to it. Suggested weights: DHCP vendor class 40, TCP
stack signature 30, TLS client family (JA4) 15, HTTP user agent 15, ARP/NBNS/DNS
names 0 (identity only). Contradicting evidence caps confidence at 40 and is
shown explicitly ("DHCP says Windows, stack says Linux"). A single-source guess
above 40% is incorrect by construction.

### Never infer

Do not name a vendor from a MAC prefix without an OUI table (v2); flagging the
locally administered bit as "randomized MAC" is a protocol fact, not a vendor
claim. Do not claim an OS version from a family signature; a version may be shown
only when the DHCP vendor class or an HTTP user agent states it verbatim, and
then it is labelled as that source. Do not treat missing JA4/JA3 as "not a
browser". Do not label a device "unknown OS" as an OS family. Use `—` for absent
and `0%` only for a measured zero, following the presentation rules already used
in [dns-analytics.md](dns-analytics.md#measurement-contract).

## Analyzer design

Extend `models.PacketData` ([packet_data.go](../internal/models/packet_data.go))
without bloating the per-packet fast path:

```go
// Inline on PacketData (6 bytes, zero pointers, zero heap allocation):
TTL       uint8
DF        bool
TCPFlags  uint16
TCPWindow uint16
FP        *FingerprintData // nil unless frame carries SYN options, TLS, UA, DHCP, or NBNS

type FingerprintData struct {
    TCPOptions      [40]byte
    TCPOptionsLen   uint8
    JA4, JA3        string
    UserAgent       string
    DHCPMsgType     uint8
    DHCPClientMAC   string
    DHCPVendorClass string
    DHCPHostname    string
    NBNSName        string
}
```

New file `internal/analysis/fingerprint.go`, modelled on `dns.go`:

```go
// EnableFingerprints must be called before the first packet of a session.
// localSubnets holds the capture interface's local IPv4/IPv6 CIDR prefixes.
func (s *TrafficStats) EnableFingerprints(localSubnets []netip.Prefix)

// ScopeFingerprintsToTarget restricts fingerprinting in MITM mode strictly to
// frames sourced by targetMAC (source-only, never bidirectional).
func (s *TrafficStats) ScopeFingerprintsToTarget(targetMAC string)

// FingerprintSnapshot returns an immutable copy for the given time.
func (s *TrafficStats) FingerprintSnapshot(now time.Time) FingerprintSnapshot

type Device struct {
    MAC, IP, Hostname, VendorClass, OSFamily, Class string
    IPs                                             []string
    JA4, JA3                                        string
    Confidence                                      int
    RandomizedMAC, IsRouter, Conflict               bool
    FirstSeen, LastSeen                             time.Time
    Bytes, Packets                                  int64
    Evidence                                        []string
}

type FingerprintSnapshot struct {
    Devices    []Device
    Families   map[string]int
    Start, End time.Time
    Partial    bool
    Skipped    int64
    IPOnly     bool // link-layer identity unavailable
}
```

**State and caps (refuse-at-cap, no LRU eviction):**

- **Session-wide caps:** 4,096 devices (a profile is ~250 bytes), 8,192 IP
  bindings. Saturating either cap refuses new entries, sets `Partial = true`,
  and increments `Skipped`; totals on existing devices keep counting and no
  synthetic device appears.
- **Per-device caps:** 8 JA4 values, 8 JA3 values, 32 names, and 16 IPs per
  device. Saturating a per-device cap ignores additional distinct values for
  that device without tainting the session-wide `Partial` flag (so a single
  browser rotating JA3 cannot mark the entire inventory incomplete).

**Flow:** `processFingerprint(pkt)` is called from `analysisWorker` next to
`analyzeNames`, never from `ProcessPacket`. On initial SYNs, option decoding
writes into a fixed `[10]optionKV` array and formats a short `[40]byte` layout
buffer hashed with FNV-1a into a `uint64` signature key. The device map is
guarded by its own mutex, disjoint from `s.mu`, so dashboards and snapshots
never contend with the fast path.

**MITM scoping:** Call `ScopeFingerprintsToTarget(m.TargetMAC)` from
[run.go](../internal/session/run.go#L100) alongside `ScopeDNSToLocalIPs()`.
Unlike DNS (which needs both directions to match queries to replies),
fingerprinting scopes strictly to `SrcMAC == targetMAC` (falling back to
`SrcIP` in `localIPs` only in IP-only mode). Gateway downlink frames and
unrelated LAN broadcasts that pass `not ether src <HostMAC>` are ignored, so the
snapshot holds only the target device and renders as session context.

**Periodic flush & shutdown:** The analyzer tracks a `dirty map[string]struct{}`
set of MACs created or modified since the last drain. `recorder.flush`
([run.go:242](../internal/session/run.go#L242)) drains dirty devices alongside
intervals and changed incidents every `FlushSeconds`, so multi-day systemd runs
survive crashes and live read-only `gonetwatch report` commands see up-to-date
inventories. `CloseAt` drains the remaining dirty devices and final metadata
before releasing the store.

## Mode-aware Dashboard (Passive Radar vs. MITM Target Console)

Rather than cramping a sixth tab into the 74-column bar (and leaving a degenerate
1-row tab in MITM), both modes stay at **five tabs** driven by a mode-specific
`[]tabSpec` in [tabs.go](../internal/tui/tabs.go):

- **Passive — Network & Device Radar:**
  - Header badge: `PASSIVE · N devices · M families` (or `IP-only`).
  - `1 Overview`: 4-column Network Radar KPI strip (`Devices`, `OS Families`,
    `Traffic`, `Transferred`), the expandable `"Local traffic"` chart, and
    **Recently active devices** alongside Protocol mix and Recent events.
  - `2 Devices`: MAC-keyed device inventory (`s` cycles Last seen / OS family /
    Confidence / Traffic; `/` searches; `Space` freezes; `Enter` opens full
    details with JA4/JA3, evidence, IP history, and a copyable MITM command
    hint; **`r`** toggles to **Traffic · raw IPs**).
  - `3 Protocols`, `4 Domains`, `5 Alerts`.
- **MITM — Target Inspection Console:**
  - High-visibility amber/red `MITM <target> [· <OS> <conf>%] · <status>`
    header (`online`, `quiet`, `OFFLINE`, or `MISMATCH`).
  - `1 Overview`: 2-line pinned **Target Profile strip** (target name/MAC +
    randomized flag, `Guard: MAC verified` / `MISMATCH — PAUSED`, OS profile +
    confidence + evidence, IPv6 NDP status) above the target throughput
    headline and `"Target traffic"` chart. Full target fingerprint details live
    in the `i` Session overlay; `2 Traffic` stays focused on remote endpoints.

```text
2 Devices                                       Last seen ↓
Families  Android 5   iOS 3   Linux 2   Windows 2      1 router · 1 conflict

Device              IP            OS family      Conf   Last   Evidence
galaxy-a54         10.0.0.44      Android 14      85%     2s    DHCP, stack, JA4
desktop-win        10.0.0.21      Windows 10/11   85%     5s    DHCP, stack, UA
printer-3f         10.0.0.7       Embedded        70%    31s    DHCP, stack
dev-9c             10.0.0.9       —                —     12m    ARP/IP only
```

- At 80×24 drop the evidence column. At 48×15 keep name, IP and confidence and
  move everything else into details. Pass all device-supplied strings
  (`Hostname`, `VendorClass`, `OSFamily`, `Evidence`) through `clean(...)`
  before rendering.
- Honesty rules from DNS analytics apply unchanged: `—` for absent, measured zero
  stays zero, and an empty snapshot with nil devices means analytics are disabled,
  not that the network is empty. Label IP-only captures explicitly.
- **OS-exclusive SNI / DNS / mDNS refinement:** Because Android shares the Linux
  TCP stack and already-connected devices do not re-broadcast DHCP immediately,
  client-initiated OS-exclusive connectivity/push/update endpoints (e.g.
  `mtalk.google.com`, `play.googleapis.com`, `connectivitycheck.gstatic.com`,
  `captive.apple.com`, `www.msftconnecttest.com`, `nmcheck.gnome.org`) and mDNS
  service announcements (`_ipp._tcp.local`, `_companion-link._tcp.local`) refine
  compatible lineage families (`Linux` → `Android` / `workstation`, `Apple`,
  `printer`) with explicit `SNI/DNS` or `mDNS` evidence.

## Persistence

Schema 4, following the migration style of schema 3: the table and session
metadata column are created in a migration, the fresh-database path keeps using
`schema` and migrating upward, and read-only opens never migrate.

```sql
CREATE TABLE devices(
  session_id INTEGER REFERENCES sessions ON DELETE CASCADE,
  mac TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  ips TEXT NOT NULL DEFAULT '[]',
  hostname TEXT NOT NULL DEFAULT '',
  vendor_class TEXT NOT NULL DEFAULT '',
  os_family TEXT NOT NULL DEFAULT '',
  device_class TEXT NOT NULL DEFAULT '',
  confidence INTEGER NOT NULL DEFAULT 0,
  ja4 TEXT NOT NULL DEFAULT '',
  ja3 TEXT NOT NULL DEFAULT '',
  evidence TEXT NOT NULL DEFAULT '[]',
  randomized_mac INTEGER NOT NULL DEFAULT 0,
  is_router INTEGER NOT NULL DEFAULT 0,
  conflict INTEGER NOT NULL DEFAULT 0,
  first_ns INTEGER NOT NULL,
  last_ns INTEGER NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0,
  packets INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(session_id, mac)
) WITHOUT ROWID;
ALTER TABLE sessions ADD COLUMN devices_meta TEXT;
PRAGMA user_version=4;
```

- `ip` holds the most recent on-link address for quick listings; `ips` and
  `evidence` are JSON arrays, mirroring the JSON `dns` column schema 3 added to
  `traffic_samples`.
- `sessions.devices_meta` is `NULL` when fingerprinting was disabled, or a small
  JSON object `{"partial":bool,"skipped":int64,"ip_only":bool}` when enabled, so
  offline `gonetwatch report <id>` reproduces completeness and IP-only warnings
  accurately.
- `Store.Save` upserts only the dirty devices drained in the batch via
  `INSERT INTO devices(...) VALUES(...) ON CONFLICT(session_id, mac) DO UPDATE SET ...`
  and updates `sessions.devices_meta` in the same transaction.
- `Store.Load` gates reading `devices` and `sessions.devices_meta` on
  `s.version >= 4` (matching `s.version >= 3` in [sqlite.go:360](../internal/storage/sqlite.go#L360)).
- When `store == nil` (`storage.enabled = false`), [run.go:210](../internal/session/run.go#L210)
  populates `snap.Devices` and `snap.DevicesMeta` directly from
  `stats.FingerprintSnapshot(end)`.
- The guard at [sqlite.go:126](../internal/storage/sqlite.go#L126) widens to
  `version > 4`. Pruning and session deletion cascade to `devices`, preserving
  the existing 7-day retention. No hostname log and no packet data enter the
  database — same boundary as today.

## Reports

- HTML: an "Observed devices" section after protocols, with family distribution
  and the device table (including Evidence, JA4, and router/randomized-MAC
  badges), marked incomplete or IP-only when `devices_meta` flags them.
- JSON: `Devices []Device`, `DeviceFamilies map[string]int`, and `DevicesMeta`
  on the snapshot; nothing is added to `Intervals`.
- CSV: unchanged. Device rows are not a time series and inventing a second CSV
  shape would break existing consumers; this is documented explicitly in the
  report header when devices are present.

`sessions`/`report` CLI output keeps its current format; device details appear in
exported artifacts only, which keeps the terminal contract stable.

## Alerts

Three `AnomalyType` values, with per-MAC cooldown like the DNS rules:

| Type | Condition | Default |
| --- | --- | --- |
| `DEVICE_NEW` | first sighting of an on-link MAC after the warm-up | on, 60 s warm-up, 1 h cooldown |
| `DEVICE_IDENTITY_CONFLICT` | a confirmed on-link IP moves to a different MAC, or one MAC presents contradicting families | on, 10 min cooldown |
| `DEVICE_STACK_CHANGED` | a known MAC's initial-SYN stack signature changes mid-session | on, 10 min cooldown |

Routed off-subnet `SrcIP`s and special/unspecified IPs (`0.0.0.0`, `::`,
broadcast, multicast) never trigger `DEVICE_IDENTITY_CONFLICT`. The warm-up
window exists because an inventory that starts mid-network would otherwise alert
on every existing device. It is a config value
(`alerts.devices.warmup_seconds`, default 60), validated like the DNS block in
[config.go](../internal/config/config.go).

### MITM supervisor guard

In MITM sessions, passive inventory alerts (`DEVICE_NEW`, `DEVICE_STACK_CHANGED`)
are suppressed and replaced by an identity guard inside
[supervisor.go](../internal/supervisor/supervisor.go):

1. **Passive check on every tick (online and paused):** Query the fingerprint
   analyzer for the most recent MAC seen sourcing on-link frames for `target`
   IP. If a non-empty `SrcMAC != expectedTargetMAC` is observed, trip the guard
   immediately — even if the target IP is actively sending traffic and
   `idle < TargetTimeout` (so active ARP probes would never have fired).
2. **Active check after every ARP probe:** Whenever a liveness probe resolves
   `mac`, compare it against `expectedTargetMAC` (`engine.GetTargetMAC()`). If
   it differs, trip the guard instead of calling `engine.UpdateTargetMAC(mac)`.
3. **Sticky mismatch pause:** Tripping the guard calls `engine.Pause()` and
   `engine.HealGateway()`, raises `DEVICE_IDENTITY_CONFLICT` once, and sets a
   sticky `identityMismatch = true` flag. While `identityMismatch` is set, the
   paused recovery path ([supervisor.go:178-206](../internal/supervisor/supervisor.go#L178-L206))
   must **not** call `UpdateTargetMAC` or `Resume` on traffic or probes from the
   new MAC; it resumes only if the original `expectedTargetMAC` answers again
   (or stays paused until the user restarts the session).

This deliberately replaces the existing "new NIC" auto-adoption comment at
[supervisor.go:180-186](../internal/supervisor/supervisor.go#L180-L186): silently
pivoting MITM onto a new MAC is unsafe on shared networks.

## Delivery plan

**v1 — inventory.** 39-field passive layout (40 on `-i any`) + `captureSnapLen`
4096 + empty-tail fast skip; `PacketData` inline scalars + `*FingerprintData`;
`fingerprint.go` with subnet/router isolation, SYN-only TCP signatures, JA4
primary TLS, client-only DHCP via `dhcp.option.dhcp` + `dhcp.hw.mac_addr`, and
dirty-set drain; `EnableFingerprints`/`ScopeFingerprintsToTarget` in
`session.Run`; Devices tab + key handling + compact labels + footer hints;
schema 4 (`devices` + `sessions.devices_meta`); HTML/JSON sections; the three
alerts; the sticky supervisor guard. Tests: parser and analyzer fixtures
offline, UI tests for tab indices and narrow layouts, storage migration from 3
to 4 and read-only refusal, supervisor mismatch tests.

**v2 — attribution.** Client IP on `DomainStats` and a device-to-name view; local
OUI table (optional, user-supplied `oui.txt`); device-class heuristics from
mDNS/SSDP/port sets; discovery merge; device history and CSV export option.

**v3 — behaviour.** TTL/signature inconsistency per address, passive scan
detection, cleartext protocol flags, QUIC/MSS/TTL tunnel heuristics.

### Acceptance fixtures

Offline, no capture privileges, in the style of `dns_test.go` (text2pcap and
TShark required, skipped when absent; Python-built pcaps where TCP options or
handshakes must be exact):

| Fixture | Expected result |
| --- | --- |
| Two hosts send DHCP DISCOVER (`ip.src=0.0.0.0`, option 53=1, option 60 `android-dhcp-14`, hostname `pixel-7`) | Two devices keyed by `dhcp.hw.mac_addr`, family Android, class phone, confidence ≥ 40, evidence lists DHCP; `0.0.0.0` not bound and no conflict alert |
| Same MAC renews with a new on-link IP | One device, two bindings, no `DEVICE_NEW` alert |
| RFC 5227 ARP probe (`arp.src.proto_ipv4=0.0.0.0`) from unseen MAC | Device row with `—` family, IP `—`, confidence absent, `0.0.0.0` ignored |
| Routed downlink frames (`SrcMAC=gateway`, `ip.src=142.250.x.x` Linux + `52.x.x.x` Windows) | Gateway flagged `IsRouter`, public IPs not bound, no OS contradiction or conflict alert |
| Two hosts with identical SYN signature and different JA4; one rotates JA3 across 12 handshakes with stable JA4 | Two devices, same family, distinct JA4, session `Partial` remains false |
| Initial SYN followed by ACK/data packets with `NOP,NOP,TS` and varying windows | Only SYN enters stack classifier; no `DEVICE_STACK_CHANGED` |
| `10.0.0.9` from MAC A (Windows SYN) then MAC B (Linux SYN) | Two devices, `DEVICE_IDENTITY_CONFLICT` opened once |
| Known MAC changes initial-SYN stack signature mid-session | `DEVICE_STACK_CHANGED` at most once per cooldown |
| Single-frame 2,570-byte ClientHello at `-s 2048` vs `-s 4096` | JA4/JA3 absent at 2048; present at 4096 |
| SYN with `MSS,NOP,WS,NOP,NOP,SACK` | Layout string round-trips exactly; proves the `occurrence=f` decision |
| 4,097th device | Refused at cap (existing devices retained), `Partial` set, `Skipped` incremented, no `DEVICE_NEW` alert for skipped MAC |
| Capture with no link layer | `IPOnly` set, identity alerts suppressed, rows labelled |
| MITM supervisor sees `SrcIP == target` from new MAC while active, or in ARP probe recovery | Pauses spoofing, heals gateway, raises `DEVICE_IDENTITY_CONFLICT`, stays paused without calling `UpdateTargetMAC` |

### Verification commands

```sh
go test ./...
go test -race ./internal/...
go vet ./...
go test ./internal/analysis ./internal/tshark -run '^$' \
  -bench 'Fingerprint|ParsePacketBytes|ProcessPacket$' -benchmem
```

Performance targets, to be confirmed in milestone 1 rather than assumed: the
39-field passive layout costs no more than 15% wall time over the current 25-field
layout on the 40k frame fixture, and the added parser cost stays under 150 ns
per frame for frames that hit the empty-rare-tail fast path. Fingerprint work
must not appear in `ProcessPacket` allocations; `-benchmem` on the existing
benchmarks is the check.

## Risks and limits

- **Visibility is the headline limitation.** On an ordinary switched port the
  reliable plane is broadcast/multicast (DHCP, ARP, mDNS, SSDP, NBNS) plus this
  host's own traffic. Foreign SYNs to the internet appear only with a mirror port,
  a hub, or an interface on a router. This is precisely why MITM exists in this
  tool, and the UI must not imply an inventory it cannot see.
- **Multi-segment post-quantum ClientHellos.** With `tcp.desegment_tcp_streams:FALSE`
  and `tls.desegment_ssl_records:FALSE`, a >1,500-byte ClientHello that is not
  GRO-coalesced into a single frame will lack JA4/JA3 even at `-s 4096`. Enabling
  TCP reassembly would trade away TShark's bounded-memory guarantee; accept the
  gap and rely on DHCP/TCP stack/HTTP signals when TLS is segmented.
- **Everything is spoofable.** Confidence and evidence must stay visible; a single
  hard label invites the wrong conclusion.
- **Randomized Wi-Fi MACs.** Modern phones use per-SSID randomized MACs (and
  some modes rotate periodically). Marking the locally administered bit helps
  explain unfamiliar MACs without suppressing genuine alerts.
- **ECH and encrypted handshakes** remove SNI names, not JA4/JA3; interfaces
  without link-layer headers fall back to IP-only mode.
- **Privacy.** Device rows with hostnames are more personal than traffic counters.
  They inherit the existing retention and stay local; the README should say so in
  one sentence.
- **Tab budget.** Five tabs already need 74 columns for full labels. A sixth must
  degrade cleanly at 48 columns, which the compact-label and footer-hint arrays
  make explicit.
- **p0f-style tables.** A curated ~40-entry signature table is enough for the
  common families and avoids importing an external fingerprint database with its
  own licence terms; the mapping must be written for this project.
- **DHCP option 55** (parameter request list, the strongest DHCP discriminator) is
  not exposed as a single field in this TShark build; if it is wanted, it requires
  `occurrence=a`, which changes the layout contract for every field. Defer.

## Open questions

1. On `-i any`, do loopback or outbound packets emit an empty `sll.src.eth` in
   live TShark 4.6.10 captures, and should mixed-link captures fall back to
   IP-only per frame or for the whole session?
2. Is the device table per session (proposed, keeping clean `ON DELETE CASCADE`
   retention) or global with cross-session first/last seen? (A per-session table
   still allows a v2 "seen in prior retained sessions" query without changing
   pruning.)
3. Should the Devices tab exist in MITM at all, or only as a details overlay on
   the target badge? v1 proposes a degenerate tab for consistency.
4. When the MITM supervisor guard trips on a MAC mismatch, should it auto-resume
   if the original `TargetMAC` reappears, or stay paused for the rest of the
   session until the user explicitly restarts?
5. Do v1 alerts belong in `incidents` (per session) only, or also in a
   cross-session view for repeated rogue devices?
