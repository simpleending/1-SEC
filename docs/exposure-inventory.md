# Exposure inventory
Answer two separate questions: which *enrolled assets have reported*, and which observed versions match the advisories the operator supplied? A zero count with no reports or an out-of-date feed is not an all-clear. No probe, exploit, remote discovery, automatic patch or quarantining is performed.

## Local inventory support

| System | What the local reader covers |
| --- | --- |
| Debian and Ubuntu | Installed packages recorded by dpkg |
| Alpine Linux | Installed packages recorded by apk |
| Windows | Machine-wide installed products in the registry. Per-user software is outside this view. |
| Red Hat, Rocky Linux, AlmaLinux, SUSE and openSUSE | Installed packages recorded by RPM, read from its database without running `rpm`. The report counts as incomplete when a record is damaged or a log file holds newer changes. |
| Other RPM-based Linux, such as Fedora and CentOS Stream | Not covered. The public data used here has no advisories for them. |
| macOS | The version of macOS, the programs in `/Applications`, also Safari, by their bundle identifier, such as `com.google.chrome`, and the packages of Homebrew. Programs in a user's own folder are outside this view. The public data used here has no advisories for them, so supply a feed with the ecosystem `macOS` or `Homebrew`. |
| Other systems | Supply a supported inventory export. Automatic local collection is unavailable. |

An imported file describes the time it was produced. A missing or stale report means coverage is unknown. A server connection alone provides no inventory.

The v0.7.1 terminal shows the oldest report age and current state for each listed device independently of the finding page. The summary may show up to 200 devices. The total includes devices outside the list. Use `1sec help find:exposure` for local help. The JSON reader accepts `--profile` and `--api-key`. Prefer the environment or a named profile to avoid secrets in shell history.

Fleet counts are optional and require an enrolled device key and instance ID. If counts are enabled with Fleet and the ID is missing or blank, startup warns and omits the counts. If the server rejects counts because an account key was used, the client warns and retries the heartbeat without counts. Restart with a device key to resume sharing counts. Local details stay on the engine.

## What a connection tells you

A connection to the server does not establish which software a device runs. The report describes enrolled assets, versions supplied by the inventory and the advisory snapshot in use. Runtime Watcher is a separate module. A recent engine check-in does not date either snapshot.

| Label in a findings export | What to check next |
|---|---|
| Fixed version published | Compare the reported build with the vendor notice for that edition and support channel. A backported repair may keep an older version number. Confirm installation separately. |
| Vendor mitigation published | Read the current vendor notice. Keep the workaround and the repair status separate. |
| No known fix | This snapshot contains no known fix. Review any vendor workaround and record who will recheck the notice and when. |
| Fix unknown | Information is missing. Verify the source record before concluding that a patch is unavailable. |

An outdated version alone cannot establish that a specific advisory applies. If the version is absent, the evidence is stale or the sources disagree, preserve that uncertainty. An empty page after the last result still has a reported total.

### Read the terminal labels

In the 0.7.2 development build, the brief and full views show stale or disputed evidence before the version. A device's open count and the number of matches on a filtered page can differ.

| Terminal text | Meaning |
| --- | --- |
| `0 open` | The snapshot explicitly reports zero open findings for that device. Coverage may still be incomplete. |
| `open count unknown` | The device count is absent or null. Other devices can still have reported counts. |
| `age unknown` | The timestamp is missing, zero or too far from the snapshot to measure. A timestamp after the snapshot has a separate warning. |
| `Fix availability unknown.` | The snapshot does not establish whether a fix exists. |
| `A fix is listed, but the version is missing.` | The source reports a fix without a usable version number. |
| `Vendor mitigation reported.` | The source lists a workaround. Patch availability remains unconfirmed. |
| `Inconsistent fix details.` | The same record lists a version and says there is no known fix. |

A vendor version is a reference for comparison. Confirm the installed version separately. The terminal reads the supplied snapshot and makes no changes to the device.

## Enable on one engine
Add the following section to that engine's existing configuration, using credentials and an operating-system-private state directory. Disabled by default. A second tenant must use a separately credentialed engine and a separate state directory; report tags cannot switch its tenant.
```yaml
exposure:
  enabled: true
  tenant: demo-team
  assets:
    - {id: sample-host, kind: host}
    - {id: sample-image, kind: image}
    - {id: sample-device, kind: device, sensor_id: enrolled-sensor}
  feeds:
    - {name: vendor, authority: vendor, ecosystems: [npm]}
  share_fleet_counts: false
```
Restart the instance under your normal deployment process. The terminal inventory view requires a configured engine credential even on a loopback connection when other pages allow open reads. Read credentials can inspect; alert-triage operators can review; policy administrators import. The UI does not purport to inventory every physical device attached to a server.

### Read it in the terminal or paid fleet dashboard

Run `1sec dashboard --exposure --once` for a plain snapshot. Omit `--once` to refresh. Add `--full` for vendor evidence, fix instructions when known, and finding/revision IDs. Filter a page with `--query`, `--asset` or `--status`; choose `--sort` and use `--limit`/`--offset` for the next page. Example: `1sec dashboard --exposure --once --full --status affected --sort severity --limit 5`. There is no automatic inference or remediation. A fresh inventory is not proof of advisory coverage.

For machine-readable local output use `1sec exposure --view findings --limit 5` or `--view components`. Keep exports private; they may identify your infrastructure. On the paid website the enrolled-device instance card can show aggregate counts only when explicitly shared and recently reported. No component, version, source link, asset identifier from the inventory, vendor diagnosis or local review note is sent by this feature. If coverage is missing or expired, check the engine from your terminal.



## Look up a package in saved inventory

In the 0.7.2 development build, `1sec exposure versions` reads saved JSON from standard input. It works offline without a profile or an engine. Use a component page previously saved from `1sec exposure --view components`, or a JSON array of those pages. Keep the input and output private because they include asset labels and software versions.

For example, look for the fictional package `sketch` in any scope. Then check its npm records against a version specified by your team.

```sh
1sec exposure versions --name sketch < components.json
1sec exposure versions --name sketch --scope npm --expect 2.0 --json < components.json
```

In PowerShell, use `Get-Content -Raw -Encoding utf8 components.json | 1sec exposure versions --name sketch` with UTF-8 pipeline output.

Names, scopes and versions use exact, case-sensitive text. A comparison requires `--scope` to keep identically named packages from different ecosystems apart. For example, `2.0` and `2.0.0` differ. The command does no version ordering, advisory lookup or device discovery.

| Result | Meaning at the time of export |
| --- | --- |
| `reported` | The record supplies a version and no comparison was requested. |
| `same`, `different` | The recorded version matches or differs from the supplied text. |
| `unknown` | The record supplies no version. |
| `stale` | The export already marked the observation stale. |
| `time_conflict` | The observation time falls after the page time. |

A page shows the number of rows read, the result total before paging and the offset. The total can reflect earlier filters. The lookup preserves each observation and keeps pages separate because they lack a shared snapshot identifier. A partial page can omit a match. An empty result says nothing about software outside the supplied rows. No output establishes the current installation or patch status.

Use UTF-8 JSON, up to 8 MiB and 128 pages per lookup. Each page must contain the number of rows its offset, limit and total specify. If any page is malformed, the lookup fails before printing results. With `--json`, read `pages[].matches[].result`. A difference is a successful lookup. An input or output error fails the command.

### Check an expected rollout

Use `--check` when you know which assets should have a specific package version. For example, you expect both `studio` and `annex` to report `sketch` version `2.0` in the `npm` scope. Save this fictional input as `rollout.json`.

```json
{
  "as_of": "2026-12-28T10:30:00Z",
  "max_age": "2h",
  "assets": ["studio", "annex"],
  "pages": [
    {
      "state": "ready",
      "as_of": "2026-12-28T10:00:00Z",
      "total": 1,
      "offset": 0,
      "limit": 100,
      "items": [
        {
          "asset": "studio",
          "observed_at": "2026-12-28T09:15:00Z",
          "stale": false,
          "component": {"scope": "npm", "name": "sketch", "version": "2.0"}
        }
      ]
    }
  ]
}
```

```sh
1sec exposure versions --name sketch --scope npm --expect 2.0 --check < rollout.json
```

This example returns exit code 2. Only `studio` matches. The supplied rows cannot confirm `annex`. Keep the expected list independent of the observed inventory so a missing record stays visible.

- Put 1 to 4,096 unique asset labels in `assets`. Labels are case sensitive. Only the named assets count.
- Use the same engine, tenant and filters for all pages. Include the entire query in offset order from zero. A gap, overlap or changed total prevents a successful check. The tool cannot verify a shared snapshot or identify an asset outside the supplied labels.
- Use RFC 3339 for the plan and page `as_of` times and for each row's `observed_at`. Write a two-digit hour, a period before any fraction and at most nine fractional digits. Use `Z` or a numeric offset such as `+05:30`. An invalid timestamp stops the whole lookup before output, even on a later page or a row outside the selected package. Check the page number and row in the error.
- Set `as_of` to your review time in RFC 3339 format. Use a positive duration such as `2h` or `30m` for `max_age`. An observation exactly at the age limit qualifies. A future page, a conflicting observation time, a stale record or an unknown version cannot confirm a match.
- The check considers every matching record for the requested package and scope, including different architectures and release trains. Repeated rows cannot stand in for an absent asset. If both the expected version and a different version appear in eligible rows, the result is `mixed`.

#### Check a staged rollout

Suppose `studio` should move to version `2.0` while `annex` stays on `1.9`. Replace the `assets` array in the example above with the following list and save the full object as `staged.json`. Use the planned versions from your rollout schedule.

```json
[
  {"asset": "studio", "expected_version": "2.0"},
  {"asset": "annex", "expected_version": "1.9"}
]
```

```sh
1sec exposure versions --name sketch --scope npm --check --per-asset --exceptions < staged.json
```

Only `studio` has an observation in the example, so the command lists `annex` with its expected version and returns 2. A timely observation for `annex` at `1.9` in a complete export would confirm both labels. Swapping the two versions would leave both unresolved.

Use `--scope` and choose either `--expect VERSION` or `--per-asset`. In per-asset mode every entry needs a unique `asset` and one literal `expected_version`. The checker applies that version to all matching records for the label across architectures and release trains. It cannot infer a platform from an asset name.

With `--json`, `per_asset` is true and the expected version appears in `assets[].expected_version`. Add `--exceptions` to omit matched rows. Page, age and exit-code rules stay the same.

#### Require observations from the rollout

A recent observation can still predate the change you want to verify. In the example above, the 09:15 UTC observation for `studio` meets the two-hour age limit. If its rollout started at 09:30 UTC, that observation came too early.

To try this with `staged.json`, replace the `assets` array with the following list.

```json
[
  {"asset": "studio", "expected_version": "2.0", "observed_since": "2026-12-28T09:30:00Z"},
  {"asset": "annex", "expected_version": "1.9"}
]
```

```sh
1sec exposure versions --name sketch --scope npm --check --per-asset --exceptions < staged.json
```

The result is `before_window` for `studio` and `unconfirmed` for `annex`. The check returns 2. An observation exactly at 09:30 UTC meets the start time. Check the time the software version was observed, even when the page was exported later.

- For one shared start, put `observed_since` next to `as_of` in the plan. This works with either `--expect` or `--per-asset`. For different starts, add it to individual `--per-asset` entries. When both apply, the later start wins.
- Use an RFC 3339 timestamp with a time zone and up to nine fractional digits. The start cannot be later than `as_of`. Omit the field when there is no start requirement. A null value is invalid.
- The original age limit and stale flags still apply. Conflicting or stale observations keep those classifications. Among the remaining observations, an early one cannot confirm a version or fill a required platform. Even a later match cannot cancel the early row in the same input.
- With `--json`, `assets[].before_window` counts early observations when present. Check this count even when a different issue sets the asset result. For a short explanation, use `1sec help find:before_window`.

A match confirms only what the saved records show. It cannot establish when a change took effect or whether the software is running.

#### Require platform coverage

If an asset needs the same version on more than one architecture, list the platforms in its rollout plan. For example, `studio` needs version `2.0` on ARM64 in the spring release train and on AMD64 in any train.

Start with `rollout.json` above. Replace the value of `assets` with this list.

```json
[
  {
    "asset": "studio",
    "expected_version": "2.0",
    "required_platforms": [
      {"arch": "arm64", "release_train": "spring"},
      {"arch": "amd64"}
    ]
  }
]
```

Replace the value of the observed `component` with this object and save the full file as `platforms.json`.

```json
{"scope": "npm", "name": "sketch", "version": "2.0", "arch": "arm64", "release_train": "spring"}
```

```sh
1sec exposure versions --name sketch --scope npm --check --per-asset --exceptions < platforms.json
```

The check returns 2 and lists `studio` with `platform_gap` and `No timely match for arch "amd64"`. Duplicating the ARM64 observation cannot fill that gap. To see a successful check, copy the item into the same page, change the copy's `arch` to `amd64` and set the page's `total` to 2. The check returns 0 with no unresolved assets.

For a short explanation in the terminal, use `1sec help find:platform_gap`.

- Use `required_platforms` only with `--per-asset`. Omit it on assets that need only the existing version check. If supplied, the list must contain at least one entry. The roster can contain up to 25,600 platform entries in total.
- Each entry needs an exact, case-sensitive `arch`. Omit `release_train` to accept any train, including a missing label. To require several trains on one architecture, list each train by name. Duplicate or overlapping entries are invalid.
- The list adds requirements. Every matching package record for that asset and scope still counts, including records from other platforms. Stale, unknown, conflicting or different versions can still prevent a match.
- With `--json`, each entry in `assets[].required_platforms` includes `expected_seen`. It records whether a timely observation matched the planned version on that platform. Read `satisfied` for the whole rollout. An asset with no matching package records remains `unconfirmed`.

#### Review only unresolved assets

Add `--exceptions` to hide matching labels after the full check. With the original single-version `rollout.json`, the command shows only `annex`, counts one match out of two and returns exit code 2.

```sh
1sec exposure versions --name sketch --scope npm --expect 2.0 --check --exceptions < rollout.json
```

Text shows up to three distinct differing versions per asset in exact text order, with a count of any others. Stale records, missing versions and conflicting observation times do not contribute version strings. Add `--json` to read the full list in `assets[].different_versions` when present. The field `different` counts observations, so repeated versions can count more than once.

In this mode, `exceptions_only` is true. Use `expected_assets` and `matched_assets` for the full totals. An empty `assets` list can still accompany an incomplete page sequence or a future page. Always check `satisfied` or the exit code.

#### Rollout exit codes

| Exit code | Meaning with `--check` |
| --- | --- |
| 0 | The page sequence is complete. Each expected asset has only timely matches and covers every required platform. |
| 1 | The command could not validate the input or write the result. |
| 2 | The check ran and the supplied evidence did not confirm the rollout. |

Add `--json` for `satisfied`, `matched_assets`, `page_sequence_complete`, `page_time_conflict` and individual asset results in roster order. Check the exit code even when the JSON parses successfully. The check uses saved observations and the supplied review time. It does not verify live installations.

## Supply evidence
Post an authenticated JSON request to `/api/v1/exposure/inventory`. Include `tenant`, enrolled `asset`, `format`, UTC `observed_at`, the evidence `document` and whether this is a `complete` report. An incomplete report cannot prove an earlier component was removed.
```json
{"tenant":"demo-team","asset":"sample-host","format":"npm-lock","observed_at":"2026-12-22T12:00:00Z","complete":true,"document":{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}}
```
Use current observations; the timestamp above is illustrative. Supported inputs include CycloneDX JSON, SPDX 2 JSON, npm v2/v3 lockfiles, Composer/Cargo lockfiles, pinned pip requirements, supplied Debian/RPM/Alpine package metadata, structured component records, digest-bound OCI inventory, and explicitly reported device firmware. The managed-device path checks the configured sensor/asset binding. An image manifest alone describes layers, not installed packages: that coverage stays partial. Unknown versions and unsupported namespaces remain unknown or unreviewed. Optional platform readers inspect selected local inventory only; no other hosts are queried.

Post a configured feed name and a normalized `onesec.advisory-snapshot/1` envelope to `/api/v1/exposure/advisories`. The envelope contains `format`, configured `feed`, `generated_at`, `complete`, and OSV-style `advisories` (or the catalog format supported by the configured feed). Snapshots are operator-supplied: this is not a feed subscription or a guarantee that every CVE is represented. Use vendor/distribution evidence where available, especially for backported fixes. A CISA KEV listing prioritizes an existing match; it does not prove this asset is affected. HTTP requests, including the envelope, are limited to one MiB; an administrator may configure a local feed file for larger snapshots (32 MiB maximum). Feed paths, enrollment and asset-level findings stay local.

### Fetch public advisories

Off by default. A feed with a `source` fetches whole public files instead of waiting for yours.

```yaml
exposure:
  enabled: true
  feeds:
    - {name: osv, authority: aggregator, source: osv}
    - {name: kev, authority: exploited_catalog, source: kev}
```

`osv` fetches the files of [OSV](https://osv.dev) for the kinds of packages that reports name. `kev` fetches the CISA list of weaknesses that are attacked now. No package name leaves the engine, but the servers see its address. Ubuntu alone has about 1 GB. The files are fetched once a day; `refresh_minutes` can be 60 or more. They are kept in `public` in the state directory. New packages in a report are compared within about a minute. A fetch that fails keeps the older data, and the feed shows its age. Restart the engine after a change of these settings.

To scan a folder or an image once, without an engine, see [project scan](project-scan.md).

## Apply VEX statements
List local OpenVEX or CycloneDX VEX files and the enrolled assets each one speaks for. Paths must be absolute. The files are read when the engine starts, and an unreadable or unrecognized file stops the inventory from opening.
```yaml
exposure:
  vex:
    - {path: /etc/1sec/vendor.openvex.json, assets: [sample-host]}
```
`not_affected` (with a justification) marks a matching finding not affected, and `fixed` marks it remediated. `affected` and `under_investigation` add a note and leave the status alone. When statements disagree, the newest wins; a tie takes the more cautious one. A statement without a usable product, vulnerability or reason is skipped and counted in the summary. Removing a file restores what the advisories say. A VEX statement is the author's claim; 1-SEC does not test it.

## Read and review
Use `1sec exposure` for JSON coverage, `1sec exposure --view findings --asset sample-host` to inspect matching, and `--view components` for reported components. Use `ONESEC_API_KEY` through your existing secret mechanism. Confirmed affected, no known fix, needs review, withdrawn, stale and unsupported evidence are distinct. Fixes and mitigations derive only from available advisory evidence. Acknowledgments and snoozes require a reason and expiration; changed evidence requires a new review. They acknowledge, not repair. A new trusted observation is necessary to mark an earlier problem remediated.

Fleet telemetry is off by default. On an enrolled instance, explicit opt-in adds seven integer totals to its normal heartbeat: enrolled, fresh, partial, stale, not reported, affected assets, and open findings. It does not upload component identities, versions, finding details or feed URLs. Scope, timestamps and counts are validated by the receiving endpoint. A missing or stale heartbeat means unknown coverage, not zero vulnerabilities. No customer or production or provider workflows were used for the candidate tests.

### Review a finding without changing the evidence

In `1sec dashboard --exposure --once --full`, inspect the applicability reasons, source references, decision expiry and current revision. Record an acknowledgement, snooze or reopen using the confirmed local command in the [dashboard migration guide](dashboard-migration.md). The engine enforces identity, role, expiry and current evidence revision. Review decisions do not patch a machine, change the feed or call an AI provider.
