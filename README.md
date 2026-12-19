# GoNetWatch

**An interactive Linux network monitoring TUI (Terminal User Interface) built with Go and [Bubble Tea](https://github.com/charmbracelet/bubbletea).**
GoNetWatch captures live traffic with [TShark](https://www.wireshark.org/docs/man-pages/tshark.html),
renders real-time Braille bandwidth graphs, passive device fingerprints, DNS health analytics,
and anomaly alerts in the terminal, and saves one-second summaries to local SQLite for
interactive session review or HTML/JSON/CSV export.

**Platform:** Linux · **Language:** Go · **UI:** Bubble Tea / Lip Gloss · **License:** [GPL-2.0-only](LICENSE)

[Features](#features) · [Screenshots](#screenshots) · [Installation](#installation) ·
[Quick start](#quick-start) · [Controls](#controls) · [History](#history) ·
[Reports](#reports) · [systemd](#running-under-systemd)

![GoNetWatch TUI overview dashboard screenshot](docs/screenshots/overview.png)

## Features

- **Keyboard-driven TUI** with a 5-tab launcher (*Live Monitor*, *Record*, *History*, *Export*, *Settings*) and 5 live dashboard views (*Overview*, *Devices / Traffic*, *Protocols*, *Domains*, *Alerts*), adaptable down to 48×15 terminals.
- **Live Braille traffic graphs** tracking local download/upload throughput, total frames, and packet rates with selectable 10 s / 1 min / 5 min spans, 1 s smoothing, pause/freeze, and full-screen expansion.
- **Passive on-link device fingerprinting** keying hosts by MAC address with OS family inference, confidence scores, DHCP/NBNS hostnames, JA4/JA3 signatures, and router/randomized-MAC badges.
- **DNS analytics & domain visibility** combining DNS, TLS SNI, and HTTP hostnames with QPS, matched RTT, error-rate sparklines, response-code breakdowns, and cross-session comparison.
- **Real-time anomaly & DNS health alerts** covering adaptive packet-rate spikes, broadcast storms, plaintext protocols, DNS latency/failure/timeout spikes, and device identity or stack changes.
- **Local SQLite session history & review** storing one-second interval summaries, device inventories, and incidents with interactive zoom/pan review and offline HTML, JSON, and CSV exports.
- **Optional MITM & headless modes** supporting dual-stack IPv4/IPv6 single-target inspection (with target liveness supervision) as well as unattended `--headless` and `systemd` recording.

## Choose a workflow

| Goal | Start here |
|---|---|
| Watch upload, download, packet rates and top talkers | `./gonetwatch` → **Live Monitor** |
| Record a session while you work | `./gonetwatch` → **Tab** → **Record** |
| Find an earlier spike or incident | `./gonetwatch` → **3** → select a session → **Enter** |
| Share a report or analyze the samples | `./gonetwatch` → **4** → choose HTML, JSON or CSV |
| Monitor a server without a terminal | `./gonetwatch monitor -i eth0 --headless` |

Sessions save history by default (both Passive and MITM). SQLite stores aggregate counters,
observed on-link device fingerprints (including DHCP/NBNS hostnames, MACs, and OS evidence),
and incident details for seven days by default; everything stays local on disk and raw frames
and domain logs never enter the database. Use `--no-history` for a one-off live session without persistence.

## Screenshots

| Devices tab | Protocols tab |
|:---:|:---:|
| ![GoNetWatch TUI Devices tab screenshot](docs/screenshots/devices.png) | ![GoNetWatch TUI Protocols tab screenshot](docs/screenshots/protocols.png) |

![GoNetWatch TUI Domains tab screenshot](docs/screenshots/domains.png)

## Requirements

- **Platform:** Linux (required for packet capture privileges, gateway detection, and MITM/IP forwarding)
- **Go:** 1.25.4 or later
- **Runtime:** TShark 4.x in `PATH` for live capture (reviewing and exporting saved sessions requires only the compiled binary and database access)
- **Terminal:** Interactive TUI requires at least **48×15** cells with Unicode and Braille glyph support
- **Privileges:** Run with `sudo`, or configure `dumpcap` for unprivileged capture (MITM always requires root)
- **Build dependencies:** CGO, a C compiler, and `libpcap` development headers (e.g. `build-essential libpcap-dev` on Debian/Ubuntu). The Go SQLite driver bundles SQLite; no database server or `sqlite3` CLI is needed.

## Installation

### Build from source (Go)

```bash
git clone --branch master https://github.com/superapple8x/GoNetWatch.git
cd GoNetWatch
go build -o gonetwatch .
```

Go downloads module dependencies during the build. To check the installation
without starting a capture:

```bash
./gonetwatch --help
```

## Quick start

Run without arguments to open **Live Monitor**:

```bash
./gonetwatch
```

Saved preferences prefill the form. Use `↑`/`↓` to select rows, `←`/`→` to
change selectors (`‹ … ›`), `Enter` or `e` to edit text fields (`[ … ]`) in
place, and `Enter` on **`▶ Start Live Monitor`** or **`● Start Recording`** to
begin. Press **Tab** to switch views and **Shift+Tab** to go back. The startup
screen opens on every no-argument launch, even with saved settings.

| Shortcut | Tab | What to do |
|---|---|---|
| `1` | Live Monitor | Choose an interface, refresh rate, history and report preferences. `q` in the dashboard ends capture and returns here. |
| `2` | Record | Choose Passive or MITM mode, set a duration or choose **Until stopped**, and optionally export on finish. `d` opens the dashboard, `q` or `Esc` returns to recording progress, and `s` stops and saves. |
| `3` | History | `←`/`→` change period, `s` sorts, `/` searches by interface, target or session ID, `r` refreshes, `Enter` reviews, `e` exports and `d` asks to delete. |
| `4` | Export | Choose a saved session and HTML, JSON or CSV. Leave the filename blank for a unique name. |
| `5` | Settings | Change categories with `←`/`→`, select a field with `↓` and save with `Ctrl+S`. |

Use `↑`/`↓` to select fields and `←`/`→` to change values. Press `e` to edit
numbers or paths, `Ctrl+U` to clear, `Enter` to apply or `Esc` to cancel.
Shortcuts are suspended while typing. Press `?` for help or `q` to quit.

**Review a session:** switch between Overview, Protocols, Incidents and
Health with `Tab` or `1`–`4`. For passive sessions with DNS samples, press
`5` for DNS history. Use `+`/`-` to zoom, `←`/`→` to pan and
`Esc` to return to the list. An `!` marks incomplete history. Review and
export work without starting capture. To open a particular database in
the startup interface, run `./gonetwatch --db lab.db`.

### Compare DNS performance

In **History**, open a saved passive session and press **5**. The three
sparklines track queries per second, mean round-trip time and the percentage
of replies with a nonzero response code. Zoom with `+` or `-` and pan with
the arrow keys. Each line scales to its own peak. A dot means zero, a blank
means unavailable, and × marks a gap. Partial ranges may undercount events.

Press `c` to pin the selected range. Return to History with `Esc`, open
another session and press `5` to compare its measurements with the pin.
Press `c` on the same range to clear it or on another range to replace it.
Only the current launcher keeps this comparison.

### Record and review from the CLI

Replace `eth0` with your interface. Run these commands as the same user so
they share a history database:

```bash
./gonetwatch monitor -i eth0 --headless --duration 30m
./gonetwatch sessions
./gonetwatch history --last 24h
./gonetwatch report --session 1 --format html  # replace 1 with a listed ID
```

The exit report prompt is independent of SQLite recording. Omit `--duration`
to monitor until SIGINT or SIGTERM. Both signals drain analysis and flush
the last partial second. Headless logs go to stderr as JSON; a capture,
recording or export failure returns a nonzero exit code.

### Direct launch

```bash
./gonetwatch -i eth0                         # open the live dashboard
./gonetwatch -i eth0 --no-history            # skip SQLite
```

One-off MITM session:

```bash
sudo ./gonetwatch -i wlp147s0 -target 192.168.1.50 -gateway 192.168.1.1
```

Manage saved preferences:

```bash
./gonetwatch -setup   # review/change settings, then exit
./gonetwatch -reset   # remove saved settings and exit
```

`-i` on its own is always passive, even when MITM was saved. It skips the
saved interface, mode and UI choices but reads shared storage, alert and
reporting settings. `monitor` and `--headless` run passively by default, or in
MITM mode when both `-target` and `-gateway` are provided.

## Setup and configuration

The Live Monitor tab covers:

| Setting | Values |
|---|---|
| Network interface | Any interface, including a real adapter or `any` for passive capture |
| Mode | Passive or MITM |
| MITM target / gateway | Validated IPv4 addresses; gateway auto-detected from `/proc/net/route` when available |
| Discover devices | ARP-scan the local subnet and pick a target; cached per interface across Live Monitor and Record |
| Dashboard refresh | 250 ms, 500 ms, 1 s or 2 s (display only) |
| Save session history | Store session aggregates in SQLite, independently of reports |
| Report on exit | Ask, Always or Never |
| Remember settings | Save for the next launch, or apply to this session only |

In MITM mode, **Scan for devices** probes the selected interface's subnet and
opens a picker with IP and MAC addresses. On Linux the gateway is read from
`/proc/net/route`, marked in the list and filled into the form; it cannot be
selected as the target. The scan is an active ARP sweep, requires root, and must
only be used on networks you own or are authorized to test. Typed entry remains
available if the scan is unavailable.

Config is stored at:

```text
$XDG_CONFIG_HOME/gonetwatch/config.json
~/.config/gonetwatch/config.json     # default when XDG_CONFIG_HOME is unset
```

Under `sudo`, this is usually `/root/.config/gonetwatch/config.json`. The
directory is created with user-only permissions.

Example (MITM disabled; stale target values are ignored):

```json
{
  "interface": "wlp147s0",
  "mitm": false,
  "refresh_ms": 250,
  "report_on_exit": "Ask",
  "storage": {
    "enabled": true,
    "retention_days": 7,
    "flush_seconds": 5
  },
  "alerts": {
    "broadcast_pps": 50,
    "source_pps": 500,
    "cooldown_seconds": 10,
    "adaptive": true,
    "baseline_seconds": 30,
    "dns": {
      "enabled": true,
      "latency_ms": 250,
      "failure_percent": 20,
      "timeouts": 5,
      "servfail": 3,
      "queries": 1000,
      "min_samples": 10,
      "cooldown_seconds": 60
    }
  },
  "reporting": {
    "format": "html",
    "directory": "./reports"
  }
}
```

Use Settings or edit the JSON file. `storage.path` overrides the default
database location without moving old sessions. Missing fields use the
defaults above. `flush_seconds` accepts 1–30, `retention_days` 1–36500,
`baseline_seconds` 2–86400 and `cooldown_seconds` 1–86400. Packet thresholds
must be positive. Set `adaptive` to `false` for a fixed source threshold.
`-reset` removes the preferences, not the database.

## Dashboard

Five mode-aware views (**Passive Network Radar** vs. **MITM Target Console**):

| View | Passive mode | MITM mode |
|---|---|---|
| **1 Overview** | Network Radar KPIs (devices, OS families, traffic), local bandwidth chart, recently active devices, protocol mix, recent events | Pinned Target Profile strip (MAC, OS, confidence, IPv6, guard state), target bandwidth chart, top endpoints, recent events |
| **2 Devices / Traffic** | **Devices**: MAC-keyed on-link inventory (OS, confidence, evidence, JA4/JA3, router/randomized badges); press `r` for raw IP talkers | **Traffic**: Top 100 endpoints communicating with the target, two-way rate, share |
| **3 Protocols** | Transport protocol distribution and top service ports; unknown ports collapsed | Same, scoped to capture |
| **4 Domains** | DNS health, query types, response codes and grouped DNS/SNI/HTTP names | Target-scoped DNS health and domains |
| **5 Alerts** | Security, DNS, and device alerts (`DEVICE_NEW`, `DEVICE_IDENTITY_CONFLICT`, `DEVICE_STACK_CHANGED`) | Target liveness, sticky MAC-mismatch guard, and security/DNS alerts |

### Controls

| Key | Action |
|---|---|
| `1`–`5`, Tab, ←/→ | Switch view |
| `g` | Graph: local down/up, all frames, packet rate |
| `w` | Time span for Overview or Domains independently (10 s, 1 min, 5 min) |
| `f` | Expand the graph or Domains table; `Esc` returns |
| `m` | Toggle one-second smoothing |
| `Space` | Freeze/resume the display; capture and analysis continue |
| ↑/↓ or `j`/`k`, PgUp/PgDn | Select rows or page |
| `Home` / `End` | Jump to first/last row |
| `Enter` | Row details, or expand/collapse a port group |
| `Esc` | Clear selection/filter or leave expanded graph |
| `/` then Enter | Filter the current list; `Esc` clears |
| `s` | Devices sort (last seen, OS family, confidence, traffic). Traffic sort (sent bytes or IP). Domains sort (last seen, observations, DNS queries, average RTT) |
| `a` | Traffic: active (non-zero rate) sources only |
| `o` | Protocols: expand unknown ports |
| `r` | Passive Devices: toggle raw IP talkers. Domains: raw recent log, including repeated entries |
| `d` / `l` | Domains: include reverse lookups / local discovery |
| `?` | Keyboard shortcut overlay |
| `i` | Session details and capture health |
| `q` | **Live Monitor:** end capture using the report preference. **Record dashboard:** return to progress while recording continues. |

### Reading the Domains tab

Press **4** during passive monitoring. The default 60-second summary covers
all observed traffic. Search and the reverse/local toggles only filter the
table. **Seen** combines name observations from DNS, SNI and HTTP. **DNS Q**
counts standard DNS requests alone. On narrow screens D, S and H identify
the three sources. Press **Enter** for a name’s response codes and RTT sample
count. **r** switches to the most recent 50 observations, independent of the
selected window.

Average RTT uses matched exchanges. Error rate counts nonzero codes among
observed replies, including NXDOMAIN. Unanswered requests are separate.
A dash means no measurement is available. **Partial** indicates loss or
limited detail. On tall screens the sparklines show per-second activity
within the selected window. Other capture modes retain the grouped log.
See [DNS analytics](docs/dns-analytics.md) for counting and retention details.

By default the graph starts with a one-second moving average. Press `m` to see the
original 250 ms samples. Numeric rates always average the last completed
second.

## MITM mode

MITM is an active network operation and requires root. GoNetWatch:

1. Saves the original kernel settings and enables IPv4 forwarding
   (`net.ipv4.ip_forward=1`).
2. Resolves target and gateway MAC addresses and, when the interface has an
   IPv6 default route, the router's IPv6 next hop (usually `fe80::1`).
3. Sends periodic ARP replies plus ICMPv6 Neighbor Advertisements to redirect
   both stacks through this host. Target IPv6 addresses are learned from
   frames sourced by the target MAC, so Android's rotating RFC 8981 privacy
   addresses are handled without extra setup.
4. Sets `accept_ra=2` before enabling IPv6 forwarding and drops locally
   generated ICMPv6 Redirects on the interface, so forwarding does not undo
   the NDP poison. Without an IPv6 default route, the run stays IPv4-only.
5. Captures everything except frames sourced by this host to avoid
   double-counting forwarded packets.
6. Restores the original ARP/NDP mappings, firewall rule, and kernel
   forwarding settings when it exits.

### Target liveness supervisor

A quiet target is not assumed dead. After **15 s** without source traffic from
any of its addresses (IPv4 or learned IPv6), the supervisor begins active ARP
probes (one every **5 s**, **2 s** timeout). After **two consecutive
failures** it:

- pauses ARP spoofing,
- sends a corrective ARP burst so the gateway stops forwarding the dead
  target's traffic,
- raises one `TARGET_OFFLINE` alert.

Spoofing resumes when the original target's traffic reappears or an ARP probe
confirms its MAC. If a **different MAC** claims the target IP (observed
passively on live traffic or returned by an ARP probe, such as after a DHCP
lease reassignment), the sticky identity guard pauses spoofing, heals the
gateway, raises `DEVICE_IDENTITY_CONFLICT`, and refuses to auto-adopt the new
MAC. The dashboard shows `online`, `quiet`, `OFFLINE`, or `MISMATCH` next to
the MITM target.

Use MITM only on networks and devices you own or are explicitly authorized to
test. ARP spoofing is disruptive and can break connectivity for other hosts.

## History

The default database is `$XDG_STATE_HOME/gonetwatch/history.db`, falling back
to `~/.local/state/gonetwatch/history.db`. Use the same account and database
path for recording and reading. `--db` explicitly enables storage.

```bash
./gonetwatch monitor -i eth0 --headless --duration 10m --db lab.db
./gonetwatch sessions --db lab.db
./gonetwatch history --db lab.db --session 1
./gonetwatch history --db lab.db --last 1h
```

`sessions` lists the latest committed totals and status. `history` writes
tab-separated UTC intervals, newest session first, chronological within each
session. `--last` filters by interval start. A zero count is an observed idle
interval; missing rows are gaps. Counts are integers. Divide by the actual
duration to get packets/s, or multiply bytes by eight and divide by seconds
for bits/s. The last interval may be shorter than one second.

- **Stored:** totals, directional bytes, packets, parse errors, analysis drops,
  protocol counts, effective options, observed on-link device fingerprints
  (`devices` table + `sessions.devices_meta`), and incidents (including source
  addresses). Passive and MITM sessions also record DNS counts, RTT sums, and
  sample counts per interval. Everything follows normal retention and deletion;
  `--no-history` disables saving them. Raw frames, domain logs, talker rankings
  and port tables stay out of SQLite.
- **Compatibility:** read-only review supports database versions 1–4. The
  first writable open upgrades older databases to version 4. Older builds
  cannot open an upgraded file. Keep a backup if you plan to switch back.
- **Reliability:** one writer per local database, concurrent readers, batched
  WAL transactions. The recorder allows one second for late frames and buffers
  up to 120 seconds. Frames arriving after their interval closes still count
  in session totals. `History gap` signals incomplete recording. A write
  failure during capture is logged and recording is retried on the next batch.
- **Recovery:** an unclean stop shows `interrupted` at the last checkpoint.
  Recent uncommitted samples can be lost. `failed` indicates a capture or
  dashboard failure. Recording completeness is tracked separately.
- **Retention:** startup and hourly cleanup delete whole closed sessions older
  than the retention period. A running session is never pruned. Use timed
  runs to bound the size of individual sessions.

## Reports

At exit, choose **Save Session Report?** when prompted. The report preference
can also be set to Always or Never in setup.

```bash
./gonetwatch report --session 1 --format html
./gonetwatch report --session 1 --format json --output session.json
./gonetwatch report --session 1 --format csv --output samples.csv
./gonetwatch monitor -i eth0 --headless --duration 5m --format json --output run.json
```

Without `--output`, `report` creates a unique file under `reports/` by
default. Explicit output paths must be new files. A `.json`, `.csv` or `.html`
extension selects the format unless `--format` overrides it. Headless monitoring writes
a report only when `--output` is supplied.

| Format | Contents |
|---|---|
| HTML | Summary, bandwidth and packet-rate timelines, peaks, averages, protocol charts, observed devices (OS families, JA4, evidence, flags), capture health and incident recovery. SVG works offline; optional Chart.js enhancements use a CDN. |
| JSON | Session metadata, totals, settings, protocol counts, `Intervals`, `Alerts`, plus `Devices`, `DevicesMeta`, and `DeviceFamilies` when fingerprinting is active. `DurationNS` is nanoseconds. |
| CSV | One row per interval with UTC start, duration in nanoseconds, byte counts, packet counts, health deltas, completeness and status (unchanged when devices are present). |

### Device & DNS exports

Sessions with passive device fingerprinting enabled include an **Observed
devices** section in HTML reports (with OS family distribution, JA4, evidence,
router/randomized/conflict flags, and partial/IP-only notices) and `Devices`,
`DevicesMeta`, and `DeviceFamilies` in JSON exports. CSV remains time-series
only so existing consumers are unaffected. See
[passive device fingerprinting](docs/passive-fingerprinting.md) for details.

Sessions with recorded DNS samples include the following additions.

- **HTML** shows DNS health, query volume, mean RTT and error-rate timelines
  as offline SVG charts. New recordings include query type, response code
  and matched-latency distributions. The alert log lists incident recoveries.
- **JSON** includes a top-level `DNS` summary and per-interval `DNS` objects.
  `RTT` is the total matched time in nanoseconds. Undefined averages are null.
- **CSV** appends `dns_` fields to the original 11 columns. Counts, rates,
  distribution bins and incident transitions share the traffic interval.
  Blank measurements mean unavailable. A measured zero is written as zero.

Rates use recorded duration, mean RTT uses matched replies, and error
percentage uses observed replies. Old sessions without DNS samples keep
the previous layout. See the [field reference](docs/dns-analytics.md#milestone-6--exports).

Interactive exit reports can also include live talker, port and domain
details. With storage disabled, the export timeline covers at most the last
300 intervals and alert history the latest 4,096 events. Session counters
still cover the full run. Exporting a saved report loads the session into
memory; use `history` to stream large time ranges.

## Running under systemd

The [example unit](deployments/gonetwatch.service) starts a fresh passive
session every 24 hours under a dedicated unprivileged `gonetwatch` account.
It grants only `CAP_NET_RAW` (`AmbientCapabilities=CAP_NET_RAW`) and `wireshark`
group membership so `dumpcap` can capture packets, while GoNetWatch clears
ambient capabilities and enables `NoNewPrivs` before spawning `tshark`
dissectors. Set `INTERFACE` in the unit before installation. Optional shared
settings go in `/etc/gonetwatch/config.json` (owned by `root:gonetwatch`, mode
`0640`).

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin -G wireshark gonetwatch
sudo install -m 0755 gonetwatch /usr/local/bin/gonetwatch
sudo install -m 0644 deployments/gonetwatch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gonetwatch
journalctl -u gonetwatch -f
sudo -u gonetwatch /usr/local/bin/gonetwatch sessions --db /var/lib/gonetwatch/history.db
```

## Measurement model

- Rates use four completed 250 ms capture-time buckets, so display refresh or
  pausing cannot distort the numbers.
- The in-memory graph keeps up to five minutes of 250 ms samples.
- Late frames outside the rate window still count toward session totals.
- Local download/upload direction is based on the machine's IPv4/IPv6 addresses
  captured at startup. In MITM mode the target's IPv4 address is the local
  boundary and each IPv6 address it sources is added automatically. Traffic
  with both or neither endpoint local appears only in the total.
- IPv4 and IPv6 addresses are both accounted for, including MITM target traffic
  over either stack.
- **Parse errors** are malformed TShark rows rejected before counting.
- **Analysis drops** are frames counted in traffic totals but skipped by domain
  and anomaly processing because the worker queue was full.
- Neither counter represents kernel or TShark capture loss; that is not measured
  yet.

## Anomaly detection

| Alert | Rule |
|---|---|
| `BROADCAST_STORM` | More than 50 broadcast frames in one second |
| `UNSECURE_PROTOCOL` | HTTP (80), FTP (21) or Telnet (23), throttled to one alert per source/port per 10 s |
| `POSSIBLE_DOS` | A single source exceeds its adaptive packet-rate limit |
| `TARGET_OFFLINE` | MITM target failed liveness checks and spoofing paused |
| `TARGET_RECONNECTED` | MITM target returned and spoofing resumed |
| `DEVICE_NEW` | First sighting of an on-link MAC after the 60 s warm-up (1 h per-MAC cooldown; passive only) |
| `DEVICE_IDENTITY_CONFLICT` | Confirmed on-link IP moved to a different MAC, one MAC presented contradicting OS families, or MITM target MAC changed |
| `DEVICE_STACK_CHANGED` | Known MAC changed its initial TCP SYN stack signature mid-session (10 min cooldown; passive only) |

### DNS health alerts

Open **Settings → Alerts → DNS alerts** to change these defaults.
Press **5** during live monitoring to view alerts. With history enabled,
open the saved session’s **Incidents** section to review recoveries.

| Warning | Trigger in the last 10 seconds |
| --- | --- |
| `DNS_HIGH_LATENCY` | Mean RTT ≥ 250 ms across at least 10 matched replies |
| `DNS_FAILURE_SPIKE` | At least 20% nonzero response codes across at least 10 replies |
| `DNS_TIMEOUT_SPIKE` | At least 5 unanswered requests pass their five-second deadline |
| `DNS_SERVFAIL_SPIKE` | At least 3 SERVFAIL replies |
| `DNS_VOLUME_SPIKE` | At least 1,000 queries |

The checks run once per second even without a dashboard or history.
They allow one second for late packets and skip incomplete windows.
Each rule emits one warning per episode with at least 60 seconds between
warnings of the same type. Volume can recover on silence. Other rules
need new evidence below the threshold. NXDOMAIN counts toward the error
rate and can be expected. An unanswered request may reflect limited
capture visibility. DNS alerts contain aggregate figures only.

### Packet-rate alerts

Packet-rate detection starts with a 500 pps floor. After 30 consecutive active
seconds, the limit becomes the source's moving mean plus the larger of 50% or
four standard deviations, never below 500 pps. Spikes after warm-up do not
raise their own threshold. An idle second restarts training. One alert is
emitted per sustained episode. A full quiet or below-threshold window records
recovery. Stopping the session does not imply recovery.

High packet rates are a signal, not proof of an attack. Correlate alerts with
context before acting.

## CLI reference

| Flag | Description |
|---|---|
| `-i <iface>` | Capture interface; bypasses guided setup |
| `--db <path>` | Use a specific SQLite history database |
| `--no-history` | Disable persistent history for this run |
| `--headless` | Monitoring without prompts or dashboard (passive, or MITM with `-target` and `-gateway`) |
| `--duration <duration>` | Stop headless capture after e.g. `15m` or `2h` |
| `--format <format>` | `html`, `json` or `csv` |
| `--output <path>` | Request an export at shutdown |
| `-discover` | Legacy interactive subnet scan and target/gateway prompt |
| `-target <ip>` | MITM target; requires `-gateway` |
| `-gateway <ip>` | MITM gateway; requires `-target` |
| `-setup` | Edit saved settings and exit |
| `-reset` | Delete saved settings and exit |
| `-scan-timeout <duration>` | Discovery scan timeout (default 20 s) |
| `-scan-idle-wait <duration>` | Wait for late ARP replies after probing (default 1.5 s) |
| `-scan-rate <duration>` | Delay between ARP probes (default 4 ms) |
| `-scan-passes <n>` | Number of ARP probe passes (default 5) |
| `-scan-max-hosts <n>` | Cap probes on large subnets (default 4096; `0`/negative disables cap) |
| `-scan-promisc` | Capture in promiscuous mode during discovery (default true) |
| `-target-timeout <duration>` | Silence before liveness probing (default 15 s) |
| `-probe-interval <duration>` | Minimum gap between probes (default 5 s) |
| `-probe-timeout <duration>` | Per-probe ARP timeout (default 2 s) |

## Architecture

<p align="center">
  <img src="docs/architecture.png" alt="GoNetWatch architecture diagram" width="900">
</p>

## Project layout

```text
GoNetWatch/
├── main.go, history.go      # CLI, setup and dashboard entry points
├── deployments/             # systemd unit
├── internal/
│   ├── analysis/            # rate windows, history, alerts, service names
│   ├── discovery/           # ARP scan and default-gateway parsing
│   ├── models/              # packet data
│   ├── config/              # shared monitoring options
│   ├── reporting/           # HTML, JSON and CSV
│   ├── session/             # capture lifecycle and periodic recording
│   ├── storage/             # SQLite history and retention
│   ├── spoofer/             # ARP/NDP poisoning, forwarding, target resolution
│   ├── supervisor/          # MITM target liveness and pause/resume
│   ├── tshark/              # TShark process and TSV parser
│   └── tui/                 # tabbed launcher, recording, review and live dashboard
├── docs/                    # architecture diagram, design notes, and README screenshots
├── legacy/                  # early prototypes
└── project idea/            # design notes
```

## Development

The test suite is hermetic: scanner and capture paths are injected, so no root,
live network or real TShark process is needed.

```bash
go test ./...
go test -race ./...
go vet ./...
go build -o gonetwatch .
```

New UI work should be checked at 48×15, 80×24 and wide terminals. Keep the
history graphs independent of wall-clock refresh rates; they are built from
capture-time buckets by design.

## Known limitations

- **Passive visibility on switched LANs and Wi-Fi.** On an ordinary workstation
  NIC, passive mode only receives broadcast/multicast frames (ARP, DHCP, mDNS,
  SSDP, NBNS) plus traffic to/from this host; other devices' unicast traffic
  and domains are not delivered to the NIC. Full-network passive visibility
  requires running on the router/gateway, a Linux hotspot, or a wired switch
  mirror (SPAN) port; otherwise use MITM mode for single-target inspection.
- **ARP is link-local.** Device discovery and MITM only work on the selected
  interface's L2 segment. Hosts behind WireGuard, VPNs, routed VLANs or an
  overlapping subnet cannot be discovered with ARP and cannot be spoofed.
- **Discovery can return no devices on some Wi-Fi/driver setups** even when the
  local router answers ARP. Typed target entry remains available. This is a
  known unresolved issue.
- **MITM and gateway auto-detection are Linux-only.** MITM changes the system
  IP-forwarding setting and requires root.
- **No kernel capture-loss accounting.** The dashboard reports parse errors and
  analysis drops, not frames dropped by the kernel or TShark.
- **Bounded live detail.** Host and domain tables are capped at 16,384 keys, and
  device inventories are capped at 4,096 devices and 8,192 IP bindings (refused
  at cap, setting the `partial` flag). Aggregate traffic counters keep running.
- Settings are per-user. A `sudo` run reads root's config, not the invoking
  user's config.

## Roadmap

- Compare saved sessions
- Prometheus metrics
- Optional pcap replay for offline analysis

## License

GoNetWatch is licensed under the [GNU General Public License, version 2 only](LICENSE)
(`GPL-2.0-only`).
