# What did this engine actually observe?

The existing terminal dashboard’s detailed view lists configured embedded file readers. The same read-only evidence is returned as `file_source_coverage` in `GET /api/v1/status`. A reader can be healthy even if it has not seen a single event. **Neither a quiet input nor a broker acknowledgment proves that a detector processed an event, a receiver got an alert, or a system is safe.**

For nginx, auth/authlog, pfSense and JSON files, match the one-based slot to the corresponding entry in this engine’s configuration. No pathname, tag, logfile contents, or event values are returned by this projection. Disabled configuration and no declared sources are separate. Other collector types are not measured by this file-reader view. The API shows at most 128 configured slots, with the exact omission count. The detailed terminal view shows only the first 12. Older engines have no such field; that is not the same as zero sources.

* **Readable, no lines since startup** means the existing reader checked the configured file but has not consumed a complete line. The reader starts at the end; this says nothing about older content.
* **No reader evidence yet**, **could not start**, **reader stopped**, and **read failed** mean different things. Check the configured slot, the operating-system file permissions, or the embedded collector’s lifecycle accordingly. Starting one bad source can cause that startup batch to roll back.
* The last reader check is taken on the read path, not when a dashboard is opened. A check older than 15 seconds is overdue. A quiet but functioning reader continues checking the existing file. File mtimes are not observation timestamps.
* **Not read: records and files** counts input over a limit, or damaged, of a reader that splits lists or reads complete files. It is shown only when it is not zero.
* **Line not confirmed** includes unparsable input and failed handling. It is not an exact event-drop count. Records and events have different units; this view does not fill pipeline-stage counters with unrelated process-wide totals.

Where individual sensor enrollment is already enabled, the existing sensor listing accepts `GET /api/v1/sensors?coverage=1` under the same permissions as the original listing; individual ingest credentials cannot use it. Each current grant has a process-local count of HTTP events that were authenticated, within scope, and acknowledged by the broker. Last receipt time and optional **supplied** event time are separate. The age is unknown when the timestamp was omitted, future-dated at receipt, or inconsistent with the local clock. A fresh receipt does not make an old observation fresh. Replacing a credential or restarting the engine starts a new accounting period. Running with individual sensors disabled does not enable enrollment.

This is an intake diagnostic. The sensor row applies to one authenticated grant, **not** every scope it may submit, every asset on the host, or a tenant in Fleet. There is no per-sensor heartbeat cadence promised here. Unknown production, downstream processing, emission, delivery, backlog and drop counts intentionally stay null. This change neither publishes source-level data to Fleet nor changes authority, enforcement or data retention.

## Optional expected signals for one enrolled asset

The grant-level `?coverage=1` view above intentionally has no cadence. To track expected signals, an operator can add an `expected_signals` list **at enrollment** of a read-only grant. Existing grants and defaults are unchanged; rotation alone does not add a profile. Never infer expectations from the events that happen to arrive. An empty declaration means **no denominator**, not zero missing events.

Each signal and its separate exporter pulse must be two different, exact scopes already present in that grant. No scope may serve two roles. This feature does not grant access, create a sensor, install a collector, poll a device, or send data to Fleet. It cannot be enabled on a grant with local response authority. A single engine and registry are the isolation boundary; independent tenants use independent registries. An event's tenant, sensor or host labels are not a way to select someone else's record.

For example, the following is the **configuration portion** of an observation-only grant for an exporter you control:

```json
{
  "id": "warehouse-export",
  "host_id": "warehouse-demo",
  "scopes": [
    {"module": "sample", "type": "inventory"},
    {"module": "sample", "type": "inventory_pulse"}
  ],
  "expected_signals": [{
    "signal": {"module": "sample", "type": "inventory"},
    "pulse": {"module": "sample", "type": "inventory_pulse"},
    "cadence_seconds": 15,
    "ttl_seconds": 45,
    "owner_ref": "ops"
  }]
}
```

Use an opaque owner reference, not personal information. The maximum is 16 signal/pulse pairs per grant. Cadence is one second to one day; TTL must be at least the cadence and at most one day. These are **declared** intervals, not evidence of a working exporter.

The existing authenticated sensor HTTP intake accepts an event for the pulse scope. Its `details.coverage_window` describes one cadence interval ending at the exporter's UTC `end`. For format `1sec.signal-window.v1` use exactly six fields:

```json
{"format":"1sec.signal-window.v1","end":"2026-01-01T12:00:15Z","running":true,"produced":"0","dropped":"0","backlog":"0"}
```

The example time is intentionally fixed: **do not replay it as evidence of current health**. Use counts for the specific configured signal only: produced and dropped in that interval; backlog at its end. Counts must be canonical unsigned decimal strings up to 9,007,199,254,740,991; strings avoid JSON numeric rounding at intake. A producer unable to report all three must not supply invented zeroes. Unknown format, malformed counts, missing fields or a future end leave the pulse unconfirmed. Unknown source material is not echoed.

With the same permission previously required to read sensor grants, use `GET /api/v1/sensors?coverage=signals&sensor=warehouse-export`. The response has one enrolled asset and one row per declared signal. The grant-level `grant_state` is separate from coverage: `active` means the stored grant is within its lifecycle, not that a source is online or a specific credential is currently presenting valid evidence. Other values are `revoked`, `expired`, `registry_unavailable` or `unknown` (inconsistent clock). `grant_profile` reports stored `observation_only` or `local_response_configured` configuration, not present authorization to act. The top-level `next_action` remains useful even when `denominator` is `no_denominator` and there are no rows: review a missing enrollment profile, a legacy local-response configuration, grant validity, registry availability or clock as appropriate. With declared signals and an active grant, inspect the individual rows; never turn the grant label into a source-health result. The added fields are local, read-only and additive to schema 1. The source's window, local broker receipt time, actual per-scope signal ACK count, and the three unknown downstream stages are separate. A signal ACK is a count of broker acknowledgments, **not** a count of unique source events. Two grants for the same host do not share an accounting period. Excess/missing sensor selectors are refused; a sensor credential cannot read this view.

| Result | What it means and what to do |
|---|---|
| Unreported | A signal is expected, but this engine has no witness yet. Check enrollment and exporter configuration. |
| Fresh quiet | The enrolled exporter explicitly reported a recent, running window with zero production, losses and backlog; no recent local signal ACK contradicts it. No-pulse silence cannot produce this result. It is **not** an all-clear. |
| Reporting | The exporter reported a nonempty recent window. Compare the separate signal ACKs; end-to-end delivery remains unknown. |
| Stopped / dropped / backlogged | The source explicitly reported stopping, losses or waiting records. Check the exporter and its transport. Counts remain producer-reported. |
| Unconfirmed / unknown | Counters, timing or evidence do not agree. Inspect the indicated next action. Unknown is not healthy. |
| Stale | At the next read after TTL the last usable evidence is too old. A replay, UI refresh or a recent broker ACK for an old producer window does not freshen it. |
| Revoked / expired / unavailable | Check the grant or registry. A historical receipt cannot override these states. |

Declarations use the existing private enrollment journal. Receipts are bounded in memory and reset on restart or credential rotation. There is no per-event disk write here. Turning off the exporter does not remove its original files; revoke just that grant with the existing operator workflow to stop further intake for it, then remove its local credential. Other sources are unaffected. The source ledger neither deletes underlying logs nor changes the engine's independent event-bus retention.

The included HTTP walkthrough uses a fictional exporter, a local broker and no modules, syslog listener, sidecar, provider key, real device, or enforcement. It exercises enrollment, a quiet window, loss, a stop report, an out-of-order repeat, a separately acknowledged signal, rotation, and revocation. It tests Linux in this environment, not a platform or operator pilot.
