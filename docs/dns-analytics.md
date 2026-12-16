# DNS analytics in Domains

Milestone 6 · DNS analytics and reports implemented (passive + MITM) · Baseline `8fbfa17`

Keep **4 Domains** as the single place to answer two questions. Which names
appeared recently? Did the observed DNS requests receive timely answers?
For example, a TLS connection can expose a hostname even when the DNS lookup
was cached. Show that hostname with an SNI badge and blank DNS measurements.

Run in live passive and MITM sessions. Keep the current capture permissions,
five tabs, and existing export formats. No active lookups, device profiling,
third-party enrichment or stored hostname logs.
The [engine](../internal/analysis/dns.go) runs in both passive and MITM
sessions; MITM sessions call `ScopeDNSToLocalIPs()` so one-sided inbound DNS
replies addressed to the MITM host (whose outbound queries are filtered by
`not ether src <HostMAC>`) do not skew target DNS metrics. The combined
[Domains dashboard](../internal/tui/domains.go) uses rolling snapshots.
The raw view retains the 50-entry log using explicit field sources and omits
question names echoed by DNS replies.

Call `stats.DNSWindow(now, seconds)` for an independent snapshot. The
window includes the current second. Its end timestamp is exclusive.
Use `len(snapshot.Rows)` for the number of observed names. Divide RTT by
Samples only when Samples is positive. Check Partial before interpreting
counts. An empty snapshot with nil Rows means analytics are disabled or
the requested window is outside 1–300 seconds.

The parser fixtures in [dns_test.go](../internal/tshark/dns_test.go) use
synthetic data. The offline dissector test requires both text2pcap and
tshark and skips when either is absent. No capture privileges are needed.
Run the following from the checkout in Ubuntu.

```sh
go test ./...
go test -race ./internal/...
go vet ./...
go test ./internal/analysis ./internal/tshark -run '^$' -bench 'DNS|ParsePacketBytes|ProcessPacket$' -benchmem
```

## Architecture review at baseline

| Current path | Finding | Design consequence |
| --- | --- | --- |
| [Session runner](../internal/session/run.go) → [TShark adapter](../internal/tshark/monitor.go) | One capture stream, 17 positional fields, strict column count, first occurrence only. The 2,048-byte snapshot and disabled reassembly limit coverage. | Keep one stream. Select a passive DNS field layout and its parser together. Preserve the original layout for other sessions. Test both with trailing empty fields. |
| [PacketData](../internal/models/packet_data.go) | One hostname survives in SNI, DNS, HTTP priority order. DNS direction and result are absent. | Retain the legacy hostname. Carry explicit field provenance and independent optional DNS metadata for passive analysis. |
| [TrafficStats](../internal/analysis/stats.go) | Source labels are inferred from ports. A 2,048-entry nonblocking channel feeds a worker with two receive paths. The UI log retains 50 observations. The session map keeps the first entry per name. | Process both worker paths through one helper. Use a separate window for analytics. Neither existing collection can supply window totals. |
| [Intervals](../internal/analysis/intervals.go) | The history buffer has 120 slots and is optional. | Live five-minute analytics need independent state even with history disabled. |
| [Table](../internal/tui/tables.go) and [controls](../internal/tui/update.go) | Rows group by name and source. Window selection currently belongs to Overview. | Group by normalized name, retain source counts and give Domains its own window selection. |

## Measurement contract

Use capture timestamps for event times and elapsed durations. Accept a standard
single-question unicast DNS message on UDP or TCP port 53 when its header and
question are decoded. Count only the first decoded message per frame. Exclude
local discovery protocols from DNS health. Do not infer lookups from SNI,
HTTP, encrypted DNS connections or port numbers alone.

The adapter needs the question name, question type and class, question count,
transaction ID, opcode, query/response flag, truncation flag and response code.
Use a presence indicator for optional values because ID and response code zero
are valid. The offline fixture verifies field names and encodings with TShark. Invalid optional DNS data increments a skipped counter without
discarding valid traffic totals. Never retain scanner-backed byte slices.

| Display | Definition within the selected window |
| --- | --- |
| DNS queries | Accepted requests including retries. Group types by numeric code with labels for common values. |
| Responses | Accepted replies including unmatched replies. Bucket by header response code. Count truncated replies separately as a subset. |
| DNS error rate | Replies with nonzero header code divided by all accepted replies. Show NXDOMAIN separately. A missing name can be expected. NOERROR does not guarantee an answer record. |
| Average RTT | Sum of eligible round-trip durations divided by matched sample count, attributed to reply time. Display the sample count in details. |
| Seen | One observation per accepted DNS request or observed SNI or HTTP hostname field. A reply echoing the question adds no observation. |
| Unique domains | Distinct retained observed names across sources, lowercased with one trailing dot removed. Keep subdomains distinct. Exclude empty names. |

Use **—** for an undefined ratio, missing sample or DNS columns on a name
seen only via SNI/HTTP. A measured zero remains zero. If no DNS messages
appear, show “No DNS observed” alongside the domain table. Never infer a
website visit, resolver outage or healthy connection from missing data.

### Matching and limits

1. Match on transport, client and resolver IP/port pairs, transaction ID,
   normalized question name, type and class. Reverse endpoints for replies.
2. Hold a request for five seconds inclusive. A repeated pending key counts
   as another query. Mark the key ambiguous until five seconds after the last
   request and omit RTT for that exchange. Consume a match once. Unmatched,
   late, duplicate or negative-time replies cannot contribute RTT.
3. Count expired pending keys as unanswered observations at expiry. Keep
   these separate from response errors. Capture loss can explain them.
   Discard unresolved keys at shutdown without manufacturing timeouts.
4. Start with 16,384 pending keys, 16,384 names and 65,536 sparse name/second
   records as independent caps. Expire old data first. At capacity skip new
   detail, continue global counters, and flag partial results. Eviction or a
   failed insertion must never count as a timeout. Bound type and code bins
   with an Other bucket. Benchmark these provisional limits in milestone 2.

### Data flow and snapshots

Enable analytics explicitly before capture starts, and call
`ScopeDNSToLocalIPs()` in MITM sessions.
The analysis worker owns updates. Use a 300-slot global ring of one-second
buckets and sparse per-name buckets. At second T include seconds T−N+1
through T for N = 10, 60 or 300. Advance on idle ticks as well as packets.
Reject stale events outside retention and protect newer slots from reuse.
Pending matches survive display-window changes. A reply can match a request
just outside the visible window.

Expose an immutable snapshot containing window bounds, global counters,
distributions, quality flags and rows with name, source counts, last seen,
query count, RTT sum and sample count. Copy under a short lock and perform
sorting and rendering outside it. Snapshot on UI refresh, never per packet.
Mark affected windows partial on analysis drops, parse loss or skipped DNS
detail. Keep packet accounting independent and drain the worker on close.

## One dashboard

Example for a 60-second window with four queries and four replies, one NXDOMAIN.

```text
4 Domains                                              60s
Queries 4    Unique 3    Avg RTT 18 ms    DNS errors 25%
Types  A 3  AAAA 1          Replies  NOERROR 3  NXDOMAIN 1

Name                 Sources    Seen    DNS Q    RTT    Last
app.example          DNS SNI       4        3   16ms      2s
missing.example      DNS           1        1   24ms      5s
cached.example       SNI           1        —      —      8s
```

Keep the table dominant. At 80×24 use compact distributions. At 48×15
retain a one-line health summary, name, source and last seen. Move hidden
metrics to Enter details. Use text labels even when color is available.

- **w** cycles 10 s, 60 s (default), 5 min independently of Overview.
  **f** expands the table. **Esc** returns to the dashboard.
- **s** cycles last seen, observations, query count and average RTT, descending
  with missing values last and hostname as a stable tie-breaker.
- **/** searches rows. **d** and **l** retain reverse and local visibility
  controls. Filters affect the table only. Label the summary as all traffic.
- **Enter** shows source counts, types, response codes and RTT sample count
  for the selected name. Keep selection by name across refreshes.
- **r** switches to the recent 50-entry chronological log, explicitly labeled
  separately from the window. **Space** freezes the visible snapshot while
  collection continues. Do not refresh frozen data when changing views.

## Delivery and acceptance

**Milestone 2 — analyzer (implemented).** Use synthetic offline fixtures and a controlled
clock. Verify the passive and legacy field layouts, IPv4 and IPv6, UDP and
TCP, malformed metadata, absent DNS, zero IDs and unknown types. Exercise
both worker paths, saturation, shutdown and race checks. Compare allocations
and throughput with the existing parser and analysis benchmarks.

| Fixture | Expected result |
| --- | --- |
| One A query, its NOERROR reply 12 ms later and SNI for the same mixed-case name | One row, two observations, one query, one response, 12 ms RTT, 0% errors |
| SNI only | One row, zero global queries, undefined error rate and RTT |
| Two requests with the same key followed by one NXDOMAIN | Two queries, one reply, 100% nonzero codes, no RTT sample |
| Two clients reuse the same ID for the same name | Independent matches and durations |
| Reply arrives after six seconds | One expired key, one unmatched reply, no RTT sample |
| 51 distinct requests in one second | 51 rows, 50 raw entries, no silent clipping of totals |
| Idle for 10 seconds after a burst | Burst leaves the 10-second view and remains in the 60-second view |
| Detail cap reached | Partial indicator, global query totals continue, no synthetic errors |

**Milestone 3 — UI (implemented).** Test the example above, narrow layouts, search, sorting,
freeze, raw view, selection stability and tab shortcuts. Verify that history
disabled still allows analytics and that no new names enter SQLite. Run
`go test ./...` and `go test -race ./internal/...` in Ubuntu with the project
[build prerequisites](../README.md#requirements). Use offline fixtures only.

## Milestone 4 — saved session review

The [recorder](../internal/analysis/dns_history.go) aligns DNS counters to
session-relative traffic intervals. A query belongs to its request second.
Replies, response errors and matched RTT sums belong to the reply second.
Unanswered keys belong to the deadline second. Pending requests that have
not expired at shutdown are discarded. A late update to a closed interval
marks history incomplete. No names or addresses enter the DNS payload.

SQLite schema 3 adds a nullable `dns` column to `traffic_samples` in a
transaction. NULL preserves the distinction between unavailable history
and an observed idle interval (`{}`). Read-only opens do not migrate older
databases. The same transaction saves traffic and DNS. Pruning and deletion
remove both together. The history CLI format remains unchanged.

The [review page](../internal/tui/dns_review.go) divides query counts by
recorded duration, sums RTT before dividing by matched samples, and divides
errors by replies. Zoom and pan select whole intervals. The last interval
can be fractional. Comparison pins retain only a range identifier and its
aggregate values for the lifetime of the launcher.

## Milestone 5 — DNS health alerts

The [rules](../internal/analysis/dns_alerts.go) read aggregate buckets once
per second. The ten-second horizon is independent of the Domains display
span, UI freeze and SQLite checkpoint frequency. The final drain includes
the last completed second. It does not force an incident to recover.
The first seconds of a session use the available observations. A rule
can trigger as soon as its absolute count or sample minimum is met.

See [the alert defaults](../README.md#dns-health-alerts). The
cooldown starts when a warning opens. A sustained breach does not repeat.
An episode that clears and recurs during cooldown can open again if it
still exceeds the threshold at cooldown expiry. Latency and error rate
require the same sample floor for recovery as for triggering. Timeout
recovery needs at least one matched reply and SERVFAIL recovery needs a
reply. Neither condition can clear on a fully silent window.

## Milestone 6 — exports

The [exporter](../internal/reporting/dns.go) summarizes recorded intervals.
Missing DNS intervals do not increase the duration denominator. Partial
coverage is flagged. The HTML plots preserve peaks per time slice and show
gaps for undefined values. The incident count covers the exported alert log.

In JSON, `DNS.DurationNS` is the covered duration. `QueriesPerSecond`,
`MeanRTTMS` and `ErrorPercent` are weighted session statistics. The raw
`Queries`, `Responses`, `Errors`, `Unanswered`, `Skipped`, `Samples` and summed
`RTT` counters also appear in `Intervals[].DNS`. Distributions are optional.

| Distribution array | Bin order | CSV fields |
| --- | --- | --- |
| Types | Other, A, AAAA, HTTPS, MX, TXT | `dns_type_*` |
| Codes | Header RCODE 0 through 15 in numeric order | `dns_rcode_*` |
| Latency | Up to 10, 50, 100, 250 ms, then above 250 ms | `dns_rtt_le10ms` through `dns_rtt_gt250ms` |

Each matched exchange contributes to one latency bin. Upper bounds are
inclusive. DNS alert names in `dns_alerts_opened` and `dns_alerts_recovered`
are pipe-separated and appear on the corresponding recorded second.
Use JSON for exact timestamps and incidents outside the CSV timeline.

The added counters use the existing schema 3 payload. No hostnames are
stored. Recordings made before these bins existed retain their measured
totals without inferred distributions. With history off, exit exports
use the same bounded interval buffer as the traffic timeline.
