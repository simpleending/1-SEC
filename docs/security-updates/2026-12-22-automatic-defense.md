# Local defense candidate · December 22, 2026

**Unreleased.** The website installer still selects the approved v0.6.1 archive. Check `1sec version` and the help for your actual executable. These changes apply to a build of this candidate. Installing a binary does not start a service or enable live host actions.

For the follow-up candidate, see [Investigate returning files and pause a workload](2026-12-22-activity-and-holds.md). It covers the optional Rust file index, new dashboard evidence and time-limited gateway controls.

## Start with one observable source

On a VPS, the quickest useful check is whether one ordinary event reaches the engine from the service you care about. Start with a preview.

```sh
1sec protect --profile agent
1sec self-test --json
```

The plan checks standard Linux authentication and NGINX log locations without reading records. It cannot discover a journal-only service, establish the service account's read access or identify every running agent. A successful offline self-test covers sample routing and startup. It says nothing about traffic on this host.

If the suggested authentication source is correct, write a new draft in a private local directory.

```sh
1sec protect --profile agent --auth-log auto --config agent.yaml
1sec config --validate --config agent.yaml
1sec up --dry-run --config agent.yaml
```

Use an explicit absolute path if there is more than one candidate. Add `--web-log` for an NGINX access log. A web access log arrives after the request reached the service. The planner refuses to overwrite a file. The profile changes advice. All three profiles default to the safe preset, local rules, loopback and simulated host actions. The draft has no API credentials. Provision a private engine write key through the service's protected environment before startup. Without keys, loopback reads may be open and writes are blocked. Use a separate read-only credential for routine monitoring.

To evaluate the existing VPS response rules, use `--preset vps-agent` on a new draft. Review account, process, IP and connection effects separately. On the balanced, strict and VPS agent presets, eligible file moves require review by default. An operator can explicitly choose `--quarantine auto-critical` or `--quarantine auto-high`. That choice changes the approval requirement at or above the threshold, subject to existing rule eligibility. It does not arm host responses. Other actions have their own rules. Keep independent administrator access, inspect dry-run decisions on representative benign work and rehearse recovery before considering live mode.

## Control a tool before it runs

For a scoped gateway plan, supply all six options together. Use your own verified source, scoped principal and short future UTC expiry. The following is a preview using documentation addresses and a placeholder variable.

```sh
1sec protect --profile agent --operator team/reporter --source 192.0.2.8 \
  --target team/catalog --action read --expires "$EXPIRY_UTC" --per-minute 6
```

Add `--config` with a new path to save the plan. With `management_access.require_grants: true`, only listed operator, target and action combinations are eligible. An empty grant set denies all. Each grant needs an allowed operator, a nonzero expiry and a positive per-minute ceiling. The engine also checks the source allowlist and verified identity. Existing configurations without grants keep their previous behavior.

A trusted gateway must establish the peer, check identity and current revocation, select the operation from its own routing table and use its own protected write credential for `POST /api/v1/access/check`. Require HTTP 200 and an explicit positive decision before forwarding. Deny on missing, late, malformed or negative responses. Keep the service unreachable through other routes. Never give the agent the engine key. In gateway mode an allowed decision consumes one slot even if forwarding fails. A denial returns 403. Observed events consume no slots.

A Go application can instead wrap a route with `pkg/guard`. Bind one method, tenant-specific target and operation to one handler. Recheck object ownership and allowed arguments in the application. The middleware answers 429 when the local budget is full. Reuse the same guard in the process. Each policy instance maintains its own rolling minute window, reset on replacement or restart. Replicas do not share counters. A grant expires at its stated instant and never renews automatically. **These admission rules apply independently of host dry run.** Try them with an isolated handler before routing real traffic.

The optional summary sender uses a separate exact HTTPS URL grant with action `report_counts`. It sends only allowed, denied and unavailable counts through an explicitly supplied trusted transport. No engine setting wires it in automatically. Enable it only with owner consent. A successful HTTP response cannot establish retention. This integration does not restrict other processes, connections or outbound traffic.

## Decide what the evidence supports

After starting a reviewed configuration, check `1sec dashboard --once --full` against a newly generated ordinary event. The terminal shows selected input gaps, missing samples and module-specific checks. Last receipt is a local observation time. Compare source clocks independently. No samples means the selected input has yet to be observed. It does not establish that a module is broken or a machine is clean.

The local Overview and terminal report aggregate file reader counts from this manager. Waiting means the reader has yet to finish a line since opening or reopening. An impaired reader observed a read or path problem. Interruptions count transitions into that state. Unconfirmed includes filtered or incomplete lines and publish errors. A line can produce multiple events. An accepted publish says nothing about downstream handling. These counters reset on process restart. A reader can miss writes between polls. Preserve rotated logs and retain an independent archive. File readers still start at EOF. Never replay recovered history into live rules.

Optional browser notices require a secure context, a supported browser and permission. The first successful page of up to 100 high and critical alerts establishes a baseline. Later refreshes coalesce newly observed identifiers into a generic notice. No alert body or identifier goes to the desktop. A sleeping tab, a busy stream or a closed window can miss alerts. Use a separately monitored delivery channel for unattended operations.

## Reconcile a file move

Direct and approved responses with a positive cooldown now reserve the same module lane, action and target while an executor runs. An error releases the reservation. A successful return begins the cooldown. This applies within one running engine. It does not coordinate different engines or external controllers.

For local quarantine, choose stable, operator-controlled directories on one volume. Use a dedicated private directory. The move rejects unsupported file types and linked paths. A move observation checks file identity, metadata and absence at the original path. It cannot establish that no handles or other links remain. An operator still decides whether the contents are safe to restore.

The engine retains recovery evidence in memory with the action record. Automatic rollback is never scheduled. An explicit rollback requires unchanged identity and a matching content digest, a vacant original path and hard-link support. Files over 32 MiB, interrupted measurements, unavailable receipts and older records require manual reconciliation. Do not assume restart recovery. If either location changes or a step fails, preserve both locations for review.

A verified restore receipt covers a matching file at the original path and absence of its quarantine name at readback time. It does not verify service health. Read the receipt even on HTTP 202. HTTP 409 means inspect the earlier attempt. On HTTP 500 or a lost response, inspect both locations and the original record before acting. Other command returns still leave their external effects unknown.

## Boundaries

No hosted provider, model or severity score gains enforcement authority. No automatic process isolation, global outbound firewall, background push, independent malware classification, credential recovery service or general protection rate is implied by these changes.
