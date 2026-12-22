# Investigate returning files and pause a workload

> Historical release note: the local browser UI described here was retired in the v0.6.6 source. The replacement binary release is v0.6.7. See the [terminal and hosted dashboard migration guide](../dashboard-migration.md).

Use 1-SEC v0.6.5 and the matching Rust binary for the optional index. Verify both before use.

Suppose a service removes a generated report and a minute later the same name returns. A scheduled export can explain that sequence. So can a fresh write by a different process. Check the observed removal, the next creation, the digest comparison and any linked alerts before changing the service.

## Review the evidence on one engine

Use `1sec correlator`, `1sec correlator --json`, `1sec dashboard --once --full` or **Correlations** in the local web dashboard. The API is `GET /api/v1/correlator`. A sequence number is local to this run. Look up linked alerts on the same engine and preserve the source records separately. The compact views show only a selection.

- The engine retains up to 4,096 eligible observations for 15 minutes of local receipt time. Events can belong to several groups. They can also carry no usable relationships. The 32 displayed groups favor linked alerts. These are shared attributes, not incident counts.
- For supplied telemetry, populate `tenant_id`, `host_id` and `workload_id` in event details. Keep identifiers stable and distinct across customers. Authenticated sensor identity, credential, host and observation mode further separate sources. Missing scope and ambiguous identity reduce coverage. A producer can report incorrect data.
- Process links require both `process_id` and an RFC 3339 `process_start_time`. A process event may include the corresponding `parent_` fields. A PID alone is insufficient. Session links need `principal_id` and `session_id`. Agent links need `agent_id` and `run_id`. Conflicting top-level and nested `request_id` values are excluded from request links.
- For file observations send an exact `path`, change type and SHA-256 hex digest when available. Removal uses `old_hash`, creation uses `new_hash`. A reported execution can supply `executable_path` and `executable_hash`. No event-supplied path is opened by the correlation logic.
- A return needs a removal followed by creation at the same scoped path with increasing source timestamps. The comparison is same, different or unknown. Review ordering and loss warnings. Even matching digests cannot identify who wrote a file. A reported writer change requires distinct process identities. Local polling, real-time file monitoring and supplied records stay separate.
- Missing scope, early displacement, repeated identifiers, unlinked alerts and source queue drops are cumulative since startup. The separate IP correlation queue can hold 512 pending entries. A quiet report cannot establish that the host is clean. Check input and file monitor coverage, including failed reads, missing roots and log rotation.

## Optional Rust file hunter

The Rust worker consumes the existing observations. It has no file crawler. Enable the runtime watcher's `watch_paths` on a small dedicated directory or supply scoped file changes from a trusted producer. The polling monitor takes a baseline before reporting changes and may miss short-lived files. Check monitor coverage first. Unchanged baseline files are outside the index.

Merge these settings into the existing `rust_engine` mapping. Use the absolute, administrator-controlled path to the matching local Rust binary. A relative binary name fails validation for this feature. Keep capture off. The separate Rust pattern scanner can remain disabled.

```yaml
rust_engine:
  enabled: false
  file_hunt: true
  binary: "/opt/1sec/bin/1sec-engine"
  capture:
    enabled: false
```

Validate the edited configuration and preview startup before scheduling a restart. Check the actual paths on the target machine. Only use a reviewed, trusted binary. Like other children of the engine it executes with the service account's OS permissions.

The worker starts with `--file-hunt` and receives numeric observation and relationship references over private pipes. It has no need for file contents, raw names, API keys, a provider or a broker connection. Its rolling index receives additions and expiry boundaries about every three seconds. The parent checks sample references, scope, distinct paths and reported relationships before display.

- **Same reported digest** flags at least two distinct paths. **Shared reported writer** flags at least three distinct paths with the same reported process identity. These are review thresholds. A normal build or backup can qualify. A moved-to observation can contribute a digest but cannot identify the writer.
- The index considers creation, modification, close-write and moved-to observations with suitable evidence. It excludes deletions, incomplete observations, explicit loss and missing source time. Check indexed and excluded totals, observation number and report time. Up to 16 groups and eight recent examples per group are returned.
- Disabled, starting, unavailable, stopped and stale results give no current assurance. The readout expires after 15 seconds. A failed worker is retried after 30 seconds and rebuilt from remaining history. The Go detectors continue independently. Restarting the engine clears the history.
- To verify on a staging server, create two plain text files with identical ordinary content after the initial baseline. Wait for a complete polling pass and an index refresh. Compare the two linked alerts to your files. Remove and recreate one file across separate observed scans to check return history. The index describes past observations, including files that may have disappeared.

## Pause new operations safely

Give one workload a dedicated operator identity and keep an independent administrative route. Follow the [gateway setup guide](2026-12-22-automatic-defense.md). The example below assumes the shell variable `EXPIRY` contains a future UTC timestamp in RFC 3339 format. Replace the documentation address and operation names with the reviewed scope. Use a new private draft path.

```sh
1sec protect --profile agent --operator calendar --source 192.0.2.8 \
  --target catalog --action read --expires "$EXPIRY" --per-minute 2 \
  --hold-name calendar --hold-seconds 60 --config calendar.yaml
1sec config --validate --config calendar.yaml
1sec up --dry-run --config calendar.yaml
```

The draft alone changes no gateway. After review, the enforcing gateway must verify the caller and source, request a decision at dispatch, and refuse forwarding on denial or error. The engine's IoT shield must be running. Use `POST /api/v1/access/check` for a trusted gateway. A telemetry event or the static policy check cannot authorize dispatch. Forwarding decisions affect actual requests even when host response actions are in dry run.

**Workload holds** shows enrolled identities by label. An authorized policy manager can pause or release one. Every grant of that operator shares its pause. Holds last 1 to 300 seconds. Manual control is the default. An optional `--rate-denials 2` through `100` triggers a hold at that many rate-budget denials in one rolling minute across the identity's grants. Set the threshold from normal traffic, including retries. Unverified requests and unrelated observations do not contribute. A release does not refill the budget, renew an expired grant or undo previous work.

For API clients, read `GET /api/v1/access/holds`. Submit the current `name`, `revision` and `operation` of `pause` or `release` to the same path with POST. A conflict returns 409. Fetch current state before deciding again. If delivery is uncertain, reconcile before any retry. A state change confirms policy only. Verify an ordinary staging request is denied, the backend received no call, and the separate administrative route still works. After release, verify an eligible request again. Pauses, counters and rate windows are local to the running instance and reset on restart.

For an application using `pkg/guard.NewWithHolds`, retain the Guard in the trusted supervisor. `Protect` gates new calls. `ProtectInterruptible` requires an enrolled workload and a handler that honors cancellation. Read `Holds()` on that same instance. Cancellation requested, canceled before dispatch and a handler returning normally after cancellation are separate observations. A return cannot verify downstream cleanup. The engine's dashboard cannot control an independent application Guard.

A gateway pause cannot stop a host process, isolate a machine, remove files, block a route that bypasses the gateway or roll back database changes. Neither a file match, an AI response nor a relationship group can automatically pause a workload. Use independent operator-approved response and recovery procedures for those decisions.
