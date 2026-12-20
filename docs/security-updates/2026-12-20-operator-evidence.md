# Local operator evidence checks

Private candidate, 20 December 2026. No release or deployment. This change adds independent checks for a planned restart. The normal file reader still begins at the end of the current log, and the original startup notice remains unchanged. Neither readiness nor a successful recovery implies continuous detection.

## Plan a dry-run change

Keep the current configuration and an independent copy of current and rotated logs. Record each revision, the expected source, a UTC interval and unique benign test request paths in advance. Use an isolated test source that contains no customer traffic. Keep enforcement in dry-run mode and external integrations disabled for the rehearsal. Validate each complete configuration with `1sec up --config FILE --dry-run`. That command exits before checking runtime state.

After a separately approved test start, check `/live` and `/health`, then take a fresh `1sec status --config FILE --json` snapshot in a private directory. Use a closed, unsampled local archive snapshot from the same engine. Repeat for the candidate and for the restored configuration. Compare revision identity separately. A preset name alone cannot identify every setting.

For example, use the following marker plan for an isolated source with one enabled module. Choose the actual test interval and unique paths before each phase.

```json
{
  "from": "2026-12-20T09:00:00Z",
  "until": "2026-12-20T10:00:00Z",
  "source": "collector:rehearsal",
  "preset": "safe",
  "modules": ["injection_shield"],
  "paths": ["/catalog/initial", "/catalog/rotated"]
}
```

```sh
1sec archive verify-window --plan markers.json --status status.json --dir ./snapshot
```

The command requires a running, connected dry-run snapshot matching the expected preset and enabled modules. The status timestamp and both the event creation and archive times for each marker must fall in the half-open window from `from` through, but excluding, `until`. Each expected HTTP request must have a distinct event ID and occur once for the named source. A mismatch, unreadable input or missing evidence returns a nonzero result. Stop expansion and review the original evidence. A successful check only accounts for the supplied markers and snapshot. It cannot authenticate the inputs, confirm other feeds or move a rollout forward. Use trusted, closed snapshots. Plan and status inputs are each limited to 256 KiB, plans to 1,024 paths and archive rows to 4 MiB.

## Preserve a verified file interval offline

To opt in on Linux, prepare a separate owner-only directory for each NGINX source. Keep the checkpoint directory and offline destination outside watched directories. Use private local storage with file synchronization and hard-link support. Add `checkpoint_dir` to that source in the complete configuration.

```yaml
collectors:
  enabled: true
  sources:
    - type: nginx
      tag: rehearsal
      log_path: ./source.log
      checkpoint_dir: ./boundary
```

The collector records a session start at the initial seek or a rotation reopen. It advances an in-memory offset only for complete lines after all derived events have been admitted to the bus. The stop checkpoint is written on clean shutdown or rotation. Checkpoint files use unique session names and are never replaced. They contain source references, file identity, offset, prefix digest and timing, without raw lines. Protect them and retain them with the original logs. They are local evidence, not independently signed receipts. A broker admission is separate from an archive write.

Select the immediately preceding `SESSION-stop.json` and the next `SESSION-start.json` for the same collector and file generation. Confirm their order and session IDs against the operator timeline. Set `--source` to the retained file, including the renamed original if appropriate. Select an unused destination ending in `.offline`.

```sh
1sec archive recover-gap --source ./source.log --before ./boundary/FIRST-stop.json --after ./boundary/NEXT-start.json --output ./private/gap.offline
```

This reads only the selected local records and file. It checks the identity and both prefixes and writes the exact intervening bytes to an owner-only file. An empty interval produces no output file. It neither dispatches events nor changes the live archive. Never route the recovered copy through `archive restore`, a live collector or an enforcement workflow. Treat the copy as sensitive raw log data. The local copy is not encrypted by 1-SEC. Arrange secure storage, access controls and retention before use.

Use one reader per source and keep its private checkpoint directory intact, including the hidden reader index. A new reader records the previous session ID only when its stop was available at startup. The recovery command now requires this link. Older unlinked receipts and missing index state cannot authorize recovery. Keep those files for independent review. This check cannot detect a second collector, a start with checkpoints disabled or an inaccessible directory. Reconcile independently. A missing stop after a crash, unreadable or changed generation, partial starting or pending final line, rejected derived event, oversized or unrecognized line, or prefix above 64 MiB can leave coverage unknown. Checkpoint failures warn without starting a replay. Linux file identity plus prefix checks cannot reconstruct deleted bytes or establish continuity through every copy/truncate pattern. Other collectors do not support this opt-in setting.

## Read the evidence

- NGINX request and response details carry `source_time_status` and, when parseable, a UTC `source_timestamp`. Event creation and alert creation keep their own clocks. Standard event-derived alerts retain their event ID and timing metadata. A reported clock does not grant action authority.
- The terminal dashboard shows observer depth, capacity, age, blocked state, broker confirmations, rejections and retries. Deltas reset when the reported bus epoch changes or counters decrease. Absent measurements are unknown. `1sec archive status` also shows current-process write failures. Verify downstream receipt independently.
- A rollback receipt accompanies the original in-memory response record. The API returns HTTP 202 for an unverified command return, 500 for a command failure and 409 for a repeat request against the retained record. The effect remains unknown without independent verification. The cloud command path retains its IP-only scope. No external verification adapter is installed. Keep independent evidence before the response history expires or the engine restarts.

See [rollback client migration and evidence interpretation](2026-12-20-operator-compatibility.md) for changed HTTP results, retained receipts and dashboard units.

## Verification scope

Local Go package tests cover the boundary files, partial admissions, rotation and replacement, marker accounting, timing, dashboard counters and simulated rollback outcomes. A separate CLI rehearsal uses a synthetic log, a temporary embedded broker, an unsampled local archive and a dry-run A/B/A configuration change. It checks that the two offline copies match the missing lines while the full live marker plan stays on hold. No real host rollback, production installation, external provider, live traffic, fleet integration or release artifact was tested.
