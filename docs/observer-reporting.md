# Local decisions and observer reporting

1-SEC can process an already-admitted ordinary input while publishing an
alert or response record to the broker is slow. Its local alert and configured
response handlers do not wait for that publication. Alerts and response records
use the existing `SECURITY_ALERTS` and `SECURITY_RESPONSES` streams. The reporting
worker never submits a detector event, replays an action, or settles an input
receipt. Go event intake and the Rust match-to-alert durable receipt have not
changed. This change does not provide brokerless event intake or yet remove
the publication wait from detector code that sends a follow-up
`SECURITY_EVENTS` input.

The running engine owns one private observation spool under the bus data
directory per configured broker endpoint (the embedded broker has its own
namespace). It accepts up to 1,024 waiting records or 16 MiB, whichever is
reached first, with at most 1 MiB of encoded data per record. Records are
written to the local spool before reporting, FIFO by admission. One publisher
retries the head with a bounded broker deadline and capped backoff; it removes
the file only after the broker acknowledges storage. The source record and the
report's receipt have independent lifecycles. A skipped, invalid, full, or
unavailable report does not undo the local decision or cause input redelivery.
Spool access is restricted like other local engine state, but the spool is not
a substitute for the audit journal and does not encrypt its payloads at rest.

Restart reopens locally committed records. Retries keep the same message
identifier; if the broker accepted a message but did not return its receipt,
deduplication depends on the stream's retained duplicate window. A replay after
that window can create a duplicate report; consumers can retain the record's
stable ID. Neither Windows power-loss behavior nor monotonic bounds on a stalled
local filesystem are assumed. On a normal shutdown the reporting wait has a
separate deadline; committed records that did not receive a confirmed receipt
remain for the next run. This is not a deadline on full engine teardown.

Inspect the existing metrics endpoint's `bus.observer_reports_*` fields.
`available` means the engine opened the reporting directory; `pending`,
`pending_bytes`, and `oldest_seconds` show backlog. `durable` counts newly
locally committed reports, `recovered` counts records found when opening the
queue, and `confirmed` counts broker-confirmed receipts, including recognized
duplicates. `rejected` is separate from successful reporting; `blocked` and
`retry_errors` show unresolved publication or spool failures. These counters
are process-local. Pending reports are not aged out silently; repair broker
delivery or recover the original private directory if reports remain pending.
