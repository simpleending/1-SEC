# Terminal monitoring in 1-SEC v0.6.1

> Historical release note: the local browser UI described here was retired in the v0.6.6 source. The replacement binary release is v0.6.7. See the [terminal and hosted dashboard migration guide](../dashboard-migration.md).

20 December 2026

## Choose the view

| Command | Result |
| --- | --- |
| `1sec dashboard` | Read-only terminal overview, refreshed every three seconds by default. Ctrl+C cancels pending reads. |
| `1sec dashboard --refresh 1s` | Target one second between poll starts. Slow polls never overlap. |
| `1sec dashboard --once` | A single plain snapshot. There is no previous sample for a rate. |
| `1sec dashboard --plain` | Append snapshots without redraws or colors. |
| `1sec dashboard --once --full` | Include extended module, delivery, approval, archive and other operator details. Use a private terminal. |
| `1sec dashboard --web` | Print the local dashboard URL and exit. |
| `1sec console` | Offline command reference. It makes no monitoring requests. |

The default display is now the shorter overview. For the previous extended sections add `--full`. Redirected output uses plain text. It may include sensitive alert titles, addresses, identifiers and paths, especially in the full report. Use an authorized read-only profile and keep captured output private. The wide help banner now uses a split-lens ASCII mark. Narrow consoles keep the compact identity. The redirected help banner remains unchanged.

## What the readings establish

- Status must succeed before the other reads start. A failed status read hides old numbers and reports how long ago a successful status was received, when known. An unavailable optional source is reported separately. A partial snapshot can exit successfully with `--once` if status is available. It does not certify the whole system.
- The clock is local observation time in UTC. Read time measures one poll. The engine's reported uptime, preset, bus connection and module enablement are snapshots. Enabled modules need separate evidence of operation. Neither configured live response nor a successful receipt proves an effect on the host.
- The rate measures the change in published events over the observed interval. The graph shows up to 24 recent rates against their peak. A new bus lifetime, unavailable sample or decreasing counter breaks the series. The additive integer `bus_epoch_ms` in metrics identifies the bus lifetime independently of observer configuration. Older engines can supply the observer epoch. With neither, the rate remains unknown.
- The registry counts events with no eligible routing destination as unmatched. The current registry exports a dropped counter without an increment path. The dashboard therefore shows unknown for a zero or missing value. A positive upstream value is displayed. Receipt errors and terminations are distinct bus counters.
- The engine provides a retained alert count in status. The alert list is a separate read of the latest ten. Open high and critical counts refer only to that page. The overview displays up to five rows. A change is counted only ahead of a known previous first row. If the page no longer overlaps, the new count is unknown. Multiple records may arrive between reads, age out or be cleared.
- All reads share a five-second deadline, with a four MiB response limit per endpoint. The overview makes three reads with response disabled, four with it enabled. The extended report requests additional sections, including pending details only when present. It can omit unavailable or disabled sections. A terminal smaller than 33 columns by nine rows gets a resize hint.

## Verification limits

The Windows CLI read synthetic data from a temporary loopback fixture. Tests also exercised terminal bounds, restart and gap handling, blocked reads and cancellation. The checks did not exercise live response, provider access, production credentials, physical terminal emulators or real incident traffic. No background subscription was introduced. For the cancellation and timing semantics see the [Go HTTP request documentation](https://pkg.go.dev/net/http#NewRequestWithContext) and [monotonic clock documentation](https://pkg.go.dev/time#hdr-Monotonic_Clocks).
