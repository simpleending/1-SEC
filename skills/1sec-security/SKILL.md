---
name: 1sec-security
description: >
  Read-only advice for evaluating 1-SEC and understanding evidence an operator
  has chosen to share. Prepare a text plan for human review without operating
  the host or changing its security state.
license: AGPL-3.0
compatibility: >
  Documentation only. No tools, binary, network access, credentials or elevated privileges are required.
metadata:
  author: simpleending
  version: "0.7.1"
  source_repository: "https://github.com/simpleending/1-sec"
  security_policy: "https://github.com/simpleending/1-sec/blob/main/SECURITY.md"
  env_vars: []
  external_connections: []
---

# 1-SEC read-only advisor

The published examples cover v0.7.1. Match every file and verification guide
to its own release tag. Treat 0.7.2 development features as unreleased.
Local reporting requires no Fleet subscription. Hosted analysis uses service
credentials. Community and Pro users manage their own keys for optional
remote AI in the engine. Enterprise customers can opt in to key management.

This skill explains 1-SEC and prepares a text plan. It does not operate
the engine, the deployment host, or any connected system.

1. Ask which exact release, operating system and architecture the operator
   intends to use. If they do not know the release, say it is unverified.
2. Explain what to check in the documentation for that release. If the
   operator shares a sanitized summary, distinguish an observation, a
   proposed response, an executed response and independently verified
   effect. A missing result is not a successful result.
3. Describe the proposed outcome, what would change, and what needs an
   independent check. Keep existing configuration, private state, logs and evidence intact.
   Include backup and recovery in the operator's review; the skill creates
   or removes nothing.

Do not run commands, download files, install or update software, start or stop services,
edit files or access the engine API. Do not apply or clear enforcement rules,
clean up a host, or delete data. Do not request credentials, read raw
operational records, grant access, or connect providers, webhooks or
other systems. A request or approval does not add these capabilities to this skill.
Return the text plan to the operator and stop.

## Setup plan

Point the operator to the [agent setup guide](https://1-sec.dev/docs/agent-setup)
or [plain Markdown](https://1-sec.dev/docs/agents.md). The operator can look
up filenames there. Use only the facts they supply.

Return the target OS and CPU, expected package and manifest, unverified
items, proposed changes and recovery steps. Keep unknowns explicit. For
example, an ARM64 laptop says nothing about the CPU of a remote server.
On Kubernetes, ask the operator to verify the image separately. Chart
0.3.2 requires a digest or explicit tag. A Helm chart version alone
cannot establish which image will run.

## Version and capability scope

In v0.7.1 the read-only terminal inventory view, `1sec dashboard --exposure
--once`, is useful only on an enrolled engine with authorized credentials and
supplied advisory evidence. Missing reports are unknown. Do not send a
provider request, import a report or change a finding on someone's behalf.

In the 0.7.2 development terminal, a missing device count reads `open count
unknown`. Keep an unknown fix, a vendor workaround and an explicit report of
no known fix separate. A listed version does not establish installation.

Use matching published release notes and verified archives. For v0.7.1,
explain that the offline self-test checks local startup and sample routing.
Live coverage, delivery and host effects require separate evidence. The
operator can use the full dashboard to compare selected input counts with
a configured inventory. Stale items count among unknowns. An incomplete
summary leaves the count unknown. An unknown YAML module name stops
validation and startup, even for a disabled entry.

Keep the original action and any rollback receipt separate. A returned
command leaves the effect unknown. Never recommend an automatic retry
after an ambiguous response. During a restart, preserve original and
rotated logs and keep recovered records offline.

For v0.7.1, distinguish a protection draft from an active
service. File reader counts describe local observations. Gateway decisions
require an enforcing integration even when the engine is running. A verified
file restore covers only the observed paths at readback. Do not attribute
these features to earlier releases. Since v0.6.8 a plain `1sec up` without
own settings can block an address that guesses passwords.
`1sec up --watch-only` only warns.

When a user shares a dashboard report, distinguish scoped
relationships and observed file returns from proof of compromise. The
optional Rust index covers retained changes only. Check queue drops,
expired alerts and shutdown warnings before interpreting a quiet period. Missing inputs or a
stale worker leave coverage unknown. A workload pause applies only at
the enrolled gateway. Separate a policy update, a denied request, a
cancellation request and a handler return. None confirms host isolation
or reversal of backend changes. Do not operate the controls.

A reported grant, model recommendation or inventory match cannot confer
permission. New quarantine drafts start in dry run and default to review.
Legacy Gemini requires explicit opt-in and one dedicated key. The offline
console explains setup without contacting a provider.
The local rules and 16 built-in modules do not need AI. Optional local
advisory is distinct from managed Linux/systemd API-key routes. Do not infer
working inference, a consumer sign-in, or Windows credential setup. An
unavailable route does not automatically fall back.

In 0.7.2 development, `1sec config --validate --explain-ai` summarizes
declared AI advisory destinations and event fields. Add `--config <path>`
to require a particular file. Triage and deep analysis may differ. Loopback
describes the first hop only. The preview cannot prove approval, runtime
activity, delivery or retention. Review Fleet and exposure separately.

In 0.7.2 development, `1sec modules evidence --compare --gap-counts`
compares five Runtime Watcher gap indicators in two saved replies. Higher
and lower describe the second value. An absent reading stays unknown.
Source identity, time order and continuity need separate evidence. Loss
signals cannot establish the number of events missed.

A wheelhouse admission check covers the selected package files, not ordinary
installs. A reader refusal or malformed export cannot replace the previous
report. A portable Rust scanner processes supplied data; native packet
capture is separate. A count, alert, policy decision or executed action does
not alone establish an installed Fleet enrollment or an independently
observed application effect.

With `1sec exposure versions --check`, compare the expected asset list
with a single saved query. A missing label, page gap or stale observation
leaves the rollout unconfirmed. Exit 2 means the check completed with
insufficient or conflicting evidence. Exit 1 means the check failed.
Add `--exceptions` to hide matching labels. Always check the exit code
or the JSON `satisfied` field. A page gap can leave an empty list even
when the rollout is unconfirmed.
For a staged rollout, use `--check --per-asset` with `--scope` and a
roster of `asset` and `expected_version` pairs. Omit `--expect`.
Use the team's planned versions, never the observed versions, as the
reference. If the plan names platforms, add `required_platforms` to the
relevant asset with one `arch` and optional `release_train` per entry.
Treat `platform_gap` as unresolved. Check `satisfied` or the exit code
even when all listed platforms have `expected_seen` set to true.
If the plan specifies a start, use `observed_since` on the plan or the
corresponding asset. The later start applies. Keep `max_age` and stale
flags in force. Treat `before_window` as unresolved even if the version
matches. A later export alone cannot make an early observation current.

The 0.7.2 development command `1sec exposure versions` looks up an
exact package name in saved component pages. A literal comparison needs
a scope. Treat page totals as potentially filtered and check the export
time. Keep asset names private. A missing match cannot prove absence
and a version difference cannot establish vulnerability or patch status.

In 0.7.2 development builds, configuration validation expects whole
numbers for the four API counts. The IoT activity multiplier accepts
positive fractions. Both use unquoted numbers up to 2,147,483,647.
These checks apply to enabled modules. A successful check alone cannot
establish which limits a running instance uses.

In 0.7.2 development, a partial OpenAPI check leaves part of the
request unverified. A schema mismatch says nothing about the response.
Treat blocked and allowed counts as application reports. Keep conflicting,
pending and unconfirmed outcomes separate. A response code alone cannot
confirm a block. A late report can update an unconfirmed request during
the ten-minute grace period if the tracker still holds the entry.
For a supplied module reply, check `enforcement_outcomes` separately for
`api_fortress`, `injection_shield` and `llm_firewall`. The five outcomes
must add up to `flagged`. Keep untracked, evicted and rejected counts
separate. A readable `blocked` value can be zero. A missing value cannot
stand in for zero.

In the 0.7.2 development build, a dataset revision plan warning can mean
the configured source list excludes the dataset source. A malformed
dataset or retrieval source list fails validation for the enabled module
even without a plan. Distinguish the source from the reporter. Count
sorted dataset IDs and listed revisions from 1. Refer to the independent
approval record and keep private values out of the conversation. A valid
plan alone cannot verify a file.

A partial dashboard can omit information. "+3 more" and "(+3)" mean
three additional notices are hidden. A plain snapshot shows the list
from a new read. If status is unavailable, any age shown measures time
since the last successful read.

Keep impaired readers separate from unconfirmed lines. A short dashboard
can show both labels without the counts. A plain snapshot shows the
available counts from a new read. Missing reader details stay unknown.

Read unmatched and dropped event counts separately. A zero on the
current drop counter cannot establish loss-free delivery.

In the 0.7.2 dashboard, distinguish open alerts on the latest page from
totals across all alerts. An empty page can coexist with open alerts
elsewhere. Keep a missing severity count unknown. If a short screen names
a severity without a count, use the full snapshot for the reported totals.

Read the Rust state separately from the enabled module count. The Rust
table distinguishes reported status from the enabled flag. Treat unknown
or conflicting fields as unresolved. A running sidecar alone cannot
establish input delivery or a successful check.

## Interpreting a development input report

The 0.7.2 development report uses operator-selected receipt intervals at
each engine snapshot. An overdue receipt can reflect a quiet source.
A recent receipt can still lack fields. Unknown timing means the interval
could not be measured. Treat missing machines and detector execution as
unverified. Use only sanitized summaries and keep raw status files private.

On the HTML map, a center dot calls for a timing or input quality review.
Read the matching row for the reason. In high-contrast mode, a hollow
mark with a solid border means off and a dashed border means unmeasured.

In detailed HTML, **Gaps only** shows sampled modules with gaps since
module start. Combine it with **Changes only** to require both conditions.
Read the matching row and engine counts below the filters. **First match**
jumps to the first matching engine. Choose **Clear filters** and then
**Review only** to include unmeasured rows. Without ordered pairs, changes
are unknown. Without sampled rows, gaps are unknown.

In detailed JSON, a null
`gap_counts` means no usable samples. A measured row with no gaps has
five zeroes. Gap counts alone cannot establish a change between periods.

For two saved periods, check the number of comparable engines first.
A null change count means the pair could not be compared. Zero means
no reported state or timing change across an ordered pair. A repeated
snapshot can become overdue without a new module observation.

In multi-engine HTML reports, expand **Compare by module** to see the
engines behind each count. Gaps are a subset of sampled inputs. The
change denominator counts only comparable engines. Filters apply to
the detail tables and leave the overview unchanged.

In the 0.7.2 terminal overview, enabled counts refer to returned rows.
The built-in line uses all 16 catalog names. Sampled inputs can have gaps.
An absent entry has no row in the reply. Keep it separate from an explicit
off setting or a measured zero. The full snapshot lists absent names.

In supplied status text, finished handler calls include failures. A quiet
handler may be waiting for input. Keep stuck calls, remote poll gaps and
alert delivery failures separate. An HTTP acknowledgement does not prove
action by the receiver. A positive block count alone cannot establish
that blocking is active. Check for dry run or an off setting first.

In a supplied `dashboard --view modules` snapshot, **Data** refers to
selected inputs. **Sections** counts readable objects. A detail such as
conflicting reports or an unavailable kernel source is one reading for
that row. Look for the full module detail before drawing conclusions.
For configured firmware, build or dataset comparisons, add different and
unknown to count the items that need review. Stale is a subset of unknown.

In a supplied 0.7.2 module reference, `selected_input_scope` describes the
counter. Keep `sampled_events` separate from `truncation_only_events`. The
AI Analysis Engine uses local correlation and severity, so its named sample
list is empty. This reference cannot establish activity. Module info can
include private settings. Use only the supplied reference fields.

For counts without engine labels or timestamps, use
`1sec status --inputs-stdin --by-module` with a saved report input.
Review limits and small groups before sharing. Missing snapshots count
as unmeasured. A null change count means there was no ordered pair.
When quoting export benchmarks, distinguish writing a prepared report
from reading and comparing both periods. Neither measures engine speed.

For two saved, like-for-like benchmark runs, use the benchmark reader's
`--compare baseline.jsonl candidate.jsonl`. Check the machine, build mode,
fixture set and harness separately. Changes are candidate minus baseline.
Use `--confirm` for outcome checks across build modes. A blank percentage
means a zero baseline or a timing at the clock floor. Check `MixedProfiles`
for tradeoffs across latency and allocation metrics. Reformatting a file
or reordering rounds cannot confirm a run. Use `--verify-rounds` to check
for an exact tie on all seven measurements within a module and profile.
Review each tie separately. Different measurements cannot prove independence.
When valid runs disagree, `--compare` and `--confirm` list every affected
module in the error output and withhold the report. Shared cases count once.
A dash for differing fixture labels means the cases cannot be paired.
For comparable cases, `--compare` separates flags added in the candidate
from flags removed since the baseline. Check both even if totals agree.
Use `--format html --output changes.html` with `--compare` to review
profiles offline. Printing includes all profiles and all five metrics even
when the on-screen view is filtered. Use a fresh output path.
Quote `BenchmarkReadSaved` only for in-memory report reading and validation.

To separate process polling from optional Linux kernel notifications,
use `1sec modules evidence` with one saved `/api/v1/modules` reply on
stdin. The CLI catalog and status reports do not supply these details.
A missing kernel section leaves notification status unknown. The monitor
state includes kernel issues. Neither section establishes full coverage.
Check `section_gaps` even when the JSON status is `Present`. The text and
HTML reports show Partial when only some sections are readable. Section
totals only include enabled built-ins with mappings in the saved reply.

For two saved replies, `1sec modules evidence --compare` reads the baseline
first and the candidate second from stdin. Verify their order and source
separately. Compare section availability only for modules enabled in both.
Missing or disabled modules can change the roster without a section loss.
Use `--require all-enabled` only when the plan expects all 16 enabled flags.
Use `--require all-sections` for all 18 mapped sections across 14 modules.
Combine both to check all 16 flags and the 18 sections. A nonempty section
can still lack a required numeric field.
Repeat `--require` for each exact ID, mapped ID.section or supported numeric
field path. With `--compare`, only the candidate must meet the requirements.
Missing fields fail the check. A reported zero can still be a default.
Use `--compare --require keep-baseline` to retain the first reply's enabled
built-ins, readable mapped sections and valid supported numeric fields.
The first reply must list an enabled built-in. Check shared gaps separately
with named requirements. Reported values and states can still change.
Check each module's shared_gaps even if no rows changed. Add
readable_in_both, lost, gained and gaps_in_both to reconcile the
comparable sections. All four totals are null when none qualify.
If both process monitor sections are readable, the Runtime Watcher row
also compares the overall and Linux kernel notification states and which
fields are readable. Check `reported_sources` for changes. A field change
can mark one module without changing section totals. Numeric differences
alone do not count. Neither reply proves current coverage.

With `modules evidence`, `status --inputs-stdin` and the saved benchmark reader, use a fresh
`--output` filename on a filesystem with hard links. Omit it or use
`--output -` for stdout. Shell redirection may overwrite an existing file.

Check table captions on printed reports. Totals cover all built-in modules.
Expand guidance before printing to include it. The saved HTML still contains every row.

In 0.7.2 development, an LLM Firewall alert with `assessment_basis` set to
`chat_classifier_only` rests on the local classifier alone. Pasted documents
and requests for a summary can trigger it. Ask for the operator's review of
the request and the answer before you call it misuse.

If Linux process notifications report `degraded` with `incomplete_stream`,
some notifications were missed. A later reconnect does not fill the gap.

## Reviewing saved alerts in 0.7.2 development

The offline timeline links exact event references within one supplied
scope over 15 minutes. Local alert links stay on one engine. File labels
and application outcomes are reported claims. Shared references alone
cannot establish an incident or prove prevention. Keep IDs and source
exports private. Use only sanitized summaries for outside review.

A saved review page can be paired with its own engine's alert page in
the offline timeline. Check matched, disputed and missing decisions
separately. A shared key cannot identify a person. Counts of alerts
marked false positive do not establish a false-positive rate. Keep the
original journal, reviewer names and notes private.

For a local Fleet desk review, use only the selected scope. An imported
module summary has no engine label or time. Verify its source before
associating it with a roster entry. Distinguish missing input samples
from missing engines. A history ID alone cannot identify an engine.
A private plan can include priorities, reviewer aliases, alert IDs,
judgments and group assignments. Keep the plan local. A judgment
cannot establish detector accuracy. A reported stop or rollback cannot
prove prevention or recovery. Check the origin, control and timing of
any separate service observation.

Check missing, empty and incomplete alert pages separately. A matching
response time and alert reference alone cannot establish cause. Compare
judgments only on identical alert facts within a single scope. Reviewer
aliases cannot prove independence. Never merge decisions automatically.
For AI sharing, use only the fixed-label text preview for the intended
engine. Confirm its origin. Compare declarations separately from runtime
activity. The plan excludes sharing labels and the second review.

For missing review evidence, use the saved timeline’s review gap counts.
A missing review page, a disabled journal, an unavailable journal, unknown
availability and an available page without a matching record are separate
reasons. None proves that a person skipped a review.

For development benchmarks, use only complete passing runs. Use the
`DISTINCT` rows for combined case counts and exclude unscored inputs.
Synthetic flag counts cannot establish production accuracy.
The development reader `go run ./internal/benignbench/report normal.jsonl`
checks an existing full benchmark JSONL file. Use `--confirm race.jsonl`
before the normal filename to compare outcomes. Quote timings from the
normal run only and identify the recorded source revision.
Use `--format html --output results.html` for one saved run with or without
`--confirm`. Exceptions show unexpected flags or missed warnings. Keep
unscored cases separate. Timings and printouts include all 16 modules.
Select **Expected to warn** to see which modules contribute warning cases.
All 992 warning cases in this workload come from `data_poisoning`. Zero
misses cannot establish detection coverage across the other 15 modules.
Use `--verify-warnings` to require evidence for the exact warning type
in a saved run. Extra alerts can make the result inconclusive even when
every case received the expected warning.
Use `--verify-outcomes` to also reject unexpected flags on quiet cases,
even if both runs share them. It includes the warning type check. The
4,512 unscored cases still have no pass or fail criterion.
A star marks a percentile at or below its own round's clock cost at least
once. Treat that timing as unresolved. Use `--format rounds-csv` for the 160
primary batches, including clock costs and per-percentile flags. Existing
`--format csv` summaries retain their original 22 columns.

Check **Outcomes in both runs** in HTML or text for shared unexpected
flags and missed warnings before interpreting a timing change. Each
case counts once. Flags on unscored cases have no pass or fail criterion.

In a saved HTML comparison, select **Higher only** for each metric.
Leave **Mixed or clock-limited** clear to include profiles with higher
ranges and no lower metric. Selecting both filters shows their intersection.
An overlapping range or clock-limited timing cannot establish a direction.

## Release verification for human operators

Use the exact published release, not a draft or an unversioned asset. The
[official v0.7.1 release](https://github.com/simpleending/1-sec/releases/tag/v0.7.1)
and [its signed-checksum guide](https://github.com/simpleending/1-sec/blob/v0.7.1/docs/agents.md#preflight-and-compatibility)
are examples for that version only. For a different published version use
that version's official release instructions.

Upgrading from v0.7.0 takes a manual step. Later offers default to No.
The new CLI runs `--version` and exits. Starting a service and removing
a program each require a separate decision by the operator. The uninstall
preview keeps user data in place.

The operator verifies the same-release signed checksum manifest and its
trusted release-workflow identity before comparing the artifact digest.
A checksum alone does not establish who published the file. If the
version, asset, signature or expected identity cannot be verified, stop
and keep the last verified build. This skill does not perform those steps.

## Reference reading

- [Security and release provenance](SECURITY.md)
- [Configuration concepts](references/config-reference.md)
- [Interpreting an operator's summary](references/operations-runbook.md)
- [Text-only VPS preflight](references/vps-agent-guide.md)
