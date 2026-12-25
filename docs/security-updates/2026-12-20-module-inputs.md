# What the module counters measure

1-SEC v0.6.1

Run `1sec dashboard --once --full` or open **Modules** in the local engine UI. The existing status and module endpoints return an optional `input_summary` for each supporting module. An older engine can omit it. Expand a row for exact counts.

**A sample is one selected input to one running module.** The same request can count for several modules. Counters reset with the module instance. Zero samples means no corresponding receipt in this instance. It says nothing about threats, uptime or the number of assets. A handler can receive a sample and still report an error. Check the separate routing, delivery and handler metrics.

The reported fraction is `reported / samples`. The remaining outcomes are missing information, unavailable assessment, truncation, stale data and inconsistent evidence. The counts are mutually exclusive, so each sample contributes one outcome even when several problems apply. `last_receipt` is engine UTC time, independent of source time. A reported field can be inaccurate. A well-formed scan can contain findings.

## Inputs by module

| Module | Selected events and meaning of reported |
|---|---|
| Network | A network connection or established connection includes both address fields. A special-use address alone produces an observation-only reputation alert. Explicit local lists and accumulated scores keep their prior handling. |
| API | HTTP or API request includes a tenant, request ID, method and path. The route baseline separates tenants while grouping request IDs. |
| Authentication | Successful sign-in includes source IP, username, method and session reference. Session history separates supplied tenants and sensors. Session-change descriptions omit the session reference. |
| Identity | Service-account activity or API-key usage includes tenant, account, stable principal, action and resource. Replace the principal ID when an account is reassigned. |
| AI containment | A delegation report includes a current expiry, attestation claim, tenant and specific operation context as described below. |
| AI analysis | Medium or higher events reaching local correlation include a tenant and at least one address. External advisory paths are outside this count. |
| Supply chain | A build or deployment report carries signature and provenance references, the four build fields below, artifact name and a passed policy result. A failed result remains a separate advisory. Absent signature or provenance metadata alone cannot establish the artifact is unsigned. |
| IoT | Firmware report includes device ID, the four device fields below and a recent observation. |
| Cloud posture | A completed configuration scan or posture check includes provider, region, scope ID, positive resource count, nonnegative critical and high counts and a recent observation. |
| Runtime | Process start or execution includes host ID, process, parent and explicit zero dropped events. Silence cannot establish watcher coverage. |
| Ransomware | A `backup_status` receipt associates an asset and backup with a recent, successful restore test for that exact backup. See below. |
| Injection | One or more selected string fields from a web request or query. Summary text alone is insufficient. Structured values in selected fields and reported body truncation limit assessment. Existing scanning continues. |
| LLM firewall | Explicit prompt or user input fits within the 32 KiB scan limit. Of a longer text, the first 24 KiB and the last 8 KiB are read. The counter excludes fallback summary text from reported prompts. |
| Data poisoning | Dataset update includes dataset ID, source, lineage ID, hash reference, nonnegative record count and a recent observation. |
| Deepfake | Audio has enough supported signal for the local screen. Unavailable and partial analysis are distinct. This does not authenticate a speaker. |
| Quantum readiness | Submitted inventory includes an asset ID, owner ID, recent observation and counts that reconcile with no unclassified remainder. This is migration inventory only. |

## Compare firmware and builds with a local list

Merge these settings into the corresponding existing modules. Replace every example value with a locally approved value. Quote all versions and identifiers. Each optional list accepts 1 to 4,096 entries. Invalid entries cause that module to report a startup error. Without a list, the dashboard has no inventory denominator.

```yaml
modules:
  iot_shield:
    enabled: true
    settings:
      firmware_expectations:
        office:
          vendor: example
          model: branch
          release_train: stable
          firmware_version: "1.5"
  supply_chain:
    enabled: true
    settings:
      build_expectations:
        calendar:
          issuer: example
          workflow_id: build
          source_revision: "revision-1"
          artifact_digest: "digest-reference"
```

The event's `device_id` or `artifact_name` selects a slot. Use globally unique IDs within each module instance. The event must carry the corresponding fields from the list and `observed_at` in RFC 3339. Reports outside the list never increase the denominator. Each configured item starts unknown. A fresh differing value can prompt an observation-only advisory. An older observation cannot replace a newer one. Conflicting outcomes at the same time remain unknown until a newer observation. The dashboard recomputes the 24-hour age limit for the inventory on read. Stale items are a subset of unknowns.

A match is an exact comparison of reported metadata with these settings. Independently authenticate the reporting pipeline and verify the actual artifact signature, digest, publisher and provenance at installation. This monitor cannot approve an update, determine patch applicability or prove a device is safe.

## Supply trustworthy observations

Send event-specific fields in `details`. Use `tenant_id` from a trusted integration, with the same label on related events. It is an additional grouping dimension, never an access-control boundary. Missing labels retain legacy unscoped behavior. Use distinct engine instances for isolation where the producer cannot supply authenticated labels. Keep `request_id`, `source_ip` and `dest_ip` on the event itself.

For high-value agent operations, report the same `tenant_id`, `agent_id`, `grant_id`, `owner_id`, `purpose`, `policy_version`, `tool`, `action` and `target` on the delegation and action. The owner must match `delegated_by`, and comma-separated scopes must include the exact action. Expiry and existing 24-hour delegation freshness checks still apply. A scoped, grant-bound or observation-only delegation is excluded from the legacy unscoped account tracker. One latest grant is retained per agent and scope. Missing or mismatched evidence on a high-value action prompts review. A trusted runner must authenticate identity and check grant validity, revocation and policy before execution.

For recovery receipts provide `asset_id`, `backup_id`, `restore_test_backup_id`, `backup_at`, `restore_test_at` and `restore_test_result`. A reported pass requires identical backup IDs, a `passed` result and RFC 3339 times in order within 24 hours. No backup or restore runs here. In other dated checks, recent means an explicit `observed_at` no more than 24 hours old at receipt. Future timestamps are inconsistent. Adjust monitoring cadence to your own recovery targets separately.

## Operator checks

1. Start with an isolated configuration and synthetic reports. Confirm the expected count before trusting the fraction.
2. Compare an old and a recent report for one asset. Inspect the original event referenced by an advisory before considering a change.
3. Confirm independent source authentication, notification delivery and recovery. Keep verified earlier software and configuration available. To remove comparisons, remove only the optional lists and restart the relevant instance.

The checks draw on [ASD guidance on system access](https://www.cyber.gov.au/ism/2026-12/guidelines-for-system-access), [Google Cloud guidance on identities](https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover) and [GitHub guidance on artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). Local checks do not establish real-world detection accuracy, automatic containment or independent verification of upstream claims.
