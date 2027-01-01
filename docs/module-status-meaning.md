# What module status means

A module name, an enabled setting, an input receipt and a hosted event count answer different questions. None alone tells you that the module ran as expected or that the system is safe.

## Read the scope before the value

| View | A reported value means | It does not establish |
|---|---|---|
| Built-in module catalog | This module is listed in the program's catalog. A filtered catalog lists fewer entries. | A live engine has registered, enabled or executed it. |
| Module configuration | Effective configuration says enabled or disabled; defaults may apply when a configuration file is absent. | The running engine is using that configuration or the module completed work. |
| Local selected-input evidence | Where supplied, received selected inputs since module start and the receipt age at the engine snapshot. | Expected execution cadence, complete source coverage, detection quality, or downstream delivery. |
| [Saved module evidence](#read-a-saved-modules-reply) | The saved modules reply included a recognized section or process counter. | Current health, uninterrupted monitoring or prevention. |
| Hosted Events by module | Among loaded results in the selected period, records matched an existing module category. Some results may have no matching category. | The catalog, current module settings, module execution, or a complete history of every connected machine. |

## Quiet, empty and unknown are different

- **No selected samples:** the local reply explicitly reports zero selected samples for that module in its reported scope. Do not read this as zero underlying activity.
- **Summary not reported / evidence unknown:** the local reply omitted the summary or its information cannot establish the result, including inconsistent receipt-time information. This is not a measured zero. Receipt age, when available, is measured at the engine snapshot, not continuously from the time you view it.
- **No loaded events have a timestamp in the selected period:** the hosted view has no eligible loaded results for that period. This does not establish what happened outside the loaded results.
- **No loaded events match a listed module category:** some results were loaded, but none match the listed mapping. This does not mean every module was disabled or failed.
- **Loaded events with a matching category:** the displayed count is of matching loaded rows in that period. It is not a per-module execution count.

For example, these fictional observations can coexist without contradiction:

| Fictional observation | Reading |
|---|---|
| Built-in catalog: 16 listed | The application lists definitions. |
| Sample module: configured on | Its effective local configuration is enabled. |
| Sample module: no selected samples | The selected-input summary reported zero samples in its own scope. |
| Hosted overview: no matching category | Loaded events in that selected period did not match a listed category. |

These four observations use different evidence and denominators. Do not add or subtract the counts, infer an all-clear, or substitute missing data with zero. There is no independently measured detector execution or health result in this example.

## Read dashboard status notices

The 0.7.2 development dashboard distinguishes a failed status read from a partial reply.

| Display | What it means |
|---|---|
| `STATUS UNAVAILABLE` | The dashboard has no current status. Check access and engine status. |
| `No successful status read yet.` | This session has no earlier successful read to time. |
| `STALE` | The dashboard shows the age of the last successful read when it can calculate it. If that read appears to be in the future, the age is unknown. |
| `PARTIAL` | Some information is missing. Read the named sections before relying on their values. |
| `+3 more` or `(+3)` | Three additional notices are hidden to keep other rows visible. |

On short screens, `read/size` or `read/size err` means a read failed or the response exceeded the size limit. `conn err` means the connection failed. The terminal expands a long list when the entire list fits. Use `1sec dashboard --once` for a new plain snapshot with wrapped notices. Use `1sec dashboard --once --full` for extended detail. Both commands make a new read, so the notices may change.

## Read the terminal event counts

The 0.7.2 development dashboard keeps each number with its label where it fits. At the narrowest widths, a long value can sit on an indented line immediately below its label.

- Read `published` and `publish failures` separately from the rate. A rate marked `sampling` or `reset` has no current numeric value.
- `Unmatched` and `drops` report separate counters. The current drop counter cannot establish loss-free delivery from a zero reading. The dashboard shows `unknown` for that case and preserves positive values.
- `Receipt errors` and `terminated` describe different counts. Adding the six values together would not give a count of distinct events.

If the terminal runs out of lines, `1sec dashboard --once --full` gives a new snapshot without the terminal height limit. The displayed counts can change between reads.

## Read file reader counts

The 0.7.2 development dashboard shows four counts when the reply supplies file reader details. Long lines wrap between fields. A short screen may show only the highest priority fields. For example, **Readers impaired 1 unconfirmed 4** means one impaired reader and four unconfirmed lines. The two counts use different units.

- **Impaired**, **waiting** and **active** count readers. The waiting and impaired counts can overlap. Do not add them to the active count.
- **Unconfirmed** counts lines. These can include filtered lines and publish errors. Zero unconfirmed lines cannot establish downstream delivery.
- **Unknown** means the supplied counts were incomplete or inconsistent. An omitted section gives no evidence about reader activity.

When height is limited, **+ more** indicates additional fields. If both impaired and unconfirmed counts are positive, both labels stay together when the reader row is visible. Large counts can leave room for labels only. A plain snapshot with `--once` shows all four available values from a new read.

## Read the terminal alert counts

The 0.7.2 development overview separates three counts.

| Example | Meaning |
|---|---|
| `21 retained` | The status reply reports 21 stored alerts across all states. |
| `0/2 open high/critical on page` | Neither of the two rows on the latest page is both open and high or critical. |
| `unknown critical, 7 high` | The status reply reports seven open high alerts overall. It supplies no usable critical count. |

These examples can occur together. The page covers only the rows returned. An empty page has zero rows. An unavailable page has no usable result. If a row has unfamiliar labels and could be an open high or critical alert, the dashboard marks it unclassified and counts only confirmed matches.

The overall line stays quiet when both totals are zero or both fields are absent. Its absence alone cannot establish zero. When space runs out, the short view names the severities with positive totals. Use `1sec dashboard --once --full` for a new snapshot with room for the full counts. The values can change between snapshots.

## Read the terminal module counts

In the 0.7.2 development overview, `1/1 modules enabled` describes the rows the engine returned. The next line uses the full 16-module catalog. For example, `Built-ins 1/16 sampled 15 absent` means one built-in supplied selected-input samples and 15 were missing from that reply. The full snapshot lists absent built-in names in catalog order.

| Label | Meaning in the built-in count |
|---|---|
| Sampled | A uniquely identified, enabled built-in supplied a valid summary with at least one sample. It may still have gaps or an unknown receipt age. |
| Absent | The roster was supplied without an entry for this built-in. The reply does not say why. |
| Off | The reply explicitly marks the built-in disabled. Older samples on that row do not count. |
| Empty | An enabled built-in supplied a valid summary with zero samples. |
| Unknown | The entry is ambiguous, the enabled setting is missing or the summary cannot be used. |
| Other | Supplied rows outside the built-in catalog. These are separate from the 16 built-ins. |

The dashboard always keeps sampled and absent counts together when it can read the roster. Wider views add off, empty, unknown and other counts. An explicitly empty roster has 16 absent entries. An omitted roster or more than 128 rows leaves the roster unknown. The separate gap line describes the supplied rows and can include custom modules.

These counts describe selected inputs at one snapshot. They cannot establish module execution, successful protection or performance against another product.

## Find a module in the terminal

In the 0.7.2 development build, `1sec dashboard --view modules` shows one row per built-in from the existing modules reply. To read one snapshot, add `--once`. To see an individual module, use its exact ID.

```sh
1sec dashboard --view modules --once
1sec dashboard --view modules --filter runtime_watcher --once
1sec dashboard --view modules --filter api_fortress --once
```

The roster keeps all 16 IDs in catalog order. **Missing** means the engine omitted that ID. **Off** means the reply lists it as disabled. A disabled module’s older counts are hidden. Additional names outside the catalog appear only in the total.

- **Handler** uses the [engine’s activity state](#read-handler-activity). Even a successful call can ignore an unrelated event.
- **Data** describes selected inputs since module start. **Seen** means samples were reported without a recorded gap. **Gaps** includes a missing, unavailable, stale, truncated or inconsistent input. **None** means the sample count is zero. A question mark means unknown.
- **Sections** appears at 44 columns. It counts nonempty objects among the [mapped sections](#supported-section-names). A readable section may be off or have missing fields.
- **Reported detail** appears at 70 columns. It shows one reading, such as conflicting application reports or stale devices. When a large count will not fit, `>0` means at least one. Select the ID to read all supported counts.

The detail view shows the last selected input time in UTC when available. Use it to judge whether the data covers the period of interest. A failed refresh can leave older values on screen. Check the source messages first. The view omits raw error strings, paths and account labels. Cloud Posture Manager and AI Analysis Engine supply activity and selected inputs without a dedicated mapped section.

A configured comparison can also report the number of expected firmware records (`iot_shield`), builds (`supply_chain`) or datasets (`data_poisoning`). The roster shows how many need a check. The details split the total into reported matches, different and unknown. Ten expected items with five matches, two different and three unknown leave **five** to check. If one unknown is stale, it stays inside those three. A missing denominator adds no comparison. A supplied comparison that does not add up appears as **comparison unknown**. An unusable sample count does not hide a valid comparison.

For Runtime Watcher, compare the overall process monitor, kernel notifications, file polling and file notifications separately. Brief processes can still end between polls. For API Fortress, check the schema and token settings separately from the [outcomes the application reported](#read-application-outcomes). These counters cannot establish that a request was stopped.

Other filter text keeps the general field search. Use `--once --raw` without a filter for the complete authorized reply. Raw output can include private details.

## Which events count as samples?

The 0.7.2 development build includes an input reference for each of the 16 built-ins. In the terminal Modules view, filter by an exact ID. **Input scope** says which records the selected-input counts cover. It describes the counter even when the current reading is unknown. **What counts** points to that module’s reference.

```sh
1sec modules info cloud_posture
1sec modules info ai_analysis_engine --json
```

**Module info can also display private settings.** Share only the `selected_input_scope` object when someone needs the counter definition. It is a catalog reference and stays the same when a module is disabled.

| Question | How to read the reference |
| --- | --- |
| Does every event type count? | `event_types` covers subscriptions. `sampled_events` lists the named inputs normally counted. For example, Auth Fortress counts successful sign-ins here. |
| What about a partial check? | `truncation_only_events` lists additional inputs counted only when the selected text was cut short. API Fortress counts a GraphQL query here only if it was truncated. Deepfake Shield and AI Agent Containment also have conditional inputs. |
| Why is the event list empty for AI Analysis Engine? | Its counter selects events by route and severity. It counts events of medium severity or higher that reach local correlation. Separate advisory routes are excluded. |
| What does Cloud Posture Manager count? | Configuration and posture summaries, excluding individual resource findings. A reported summary can contain critical findings. |
| Does a reported sample prove protection? | `means` describes a reported input and `limit` states what the counter cannot establish. Read `summary` for the short label. Check activity and outcomes separately. |

## Read handler activity

In 0.7.2 development, the text view of `1sec status` and the full terminal dashboard show activity for all 16 built-ins from the existing status reply. The compact dashboard uses spare rows after alert totals, notices and file readers. The handler summary comes first, followed by poll and delivery warnings when there is room. When space is tight, use `1sec dashboard --once --full` to see each module.

| State | What the engine reported |
| --- | --- |
| Working | The handler returned successfully within the last five minutes. |
| Quiet | No recent return. The module can be waiting for relevant input. |
| Failing | The most recent return was a failure. |
| Stuck | A call has been in progress for more than 30 seconds. |
| Stopped | The module is enabled in configuration but the registry reports it is not running. |
| Off | The module is disabled and the registry reports it is not running. |
| Unknown | A usable reading was missing, ambiguous or inconsistent. Older engines can omit activity. |

**Finished already includes failed calls.** For example, 24 finished and 2 failed means 22 successful returns. In-flight calls are still open. A module can be working now and have earlier failures. These counters cover the current engine lifetime. They count handler calls, which can include events the module ignores. Use the [selected inputs](#read-the-terminal-module-counts) to check what arrived. Neither measurement establishes that an attack was detected or prevented.

## Read remote polls and alert notifications

The same status reply can include two independent summaries.

- **Remote polls** counts listed Okta and AWS posture pollers. Current means the last poll completed recently. An overdue, partial or failed poll leaves a gap. Two rows can describe the same account, and a complete poll for one source tells you nothing about a source omitted from the reply.
- **Alert webhooks** tracks alert notifications. Waiting items have been accepted locally. Queued items are waiting for a worker. Held deliveries wait for a circuit to close. Dead letters are retained failures. Open circuits count paused destinations. Disk queue shows whether the dispatcher reports persistent storage.

The HTTP 2xx count is cumulative since startup. Queue and circuit counts describe the snapshot. Do not add them together. A successful HTTP response cannot confirm that a person saw the alert or that another system acted. The full dashboard also shows a separate dispatcher for automated responses.

`None listed` describes an explicit empty poll list or an unconfigured alert dispatcher. An absent field on an older engine supplies no evidence. `?` means a number or setting could not be read. These summaries omit account labels and delivery destinations.

The **Blocking** line shows the setting and the engine’s current count separately. Off and dry run take precedence over a positive capability flag. An existing count can remain visible in either mode. A count alone cannot show whether new requests are being stopped.

## Review input timing in a development build

The 0.7.2 development branch adds an optional report to `1sec status`. It compares each module's last selected-input receipt with the time on that same engine's snapshot. A report saved yesterday still shows yesterday's ages. Check the snapshot date before acting on it.

```sh
1sec status --inputs
1sec status --expect-input api_fortress=5m --expect-input runtime_watcher=1h --json
1sec dashboard --once --expect-input api_fortress=5m
```

Choose a limit only when the source should report on a predictable schedule. The example intervals are illustrative. Use a built-in module ID from `1sec modules` and a Go duration of at least one second. Supply each ID once. The same limits apply to all snapshots in a report. A receipt exactly at its limit counts as within. A receipt even slightly older counts as overdue.

| Timing | How to read it |
|---|---|
| within | The last selected sample arrived within the chosen interval. Inspect the last input state and gap count separately. |
| overdue | Its receipt was older than the interval at snapshot time. A quiet event-driven source can also produce this result. |
| unknown | You specified a limit, but the report cannot measure that interval. Look for disabled, absent or duplicate entries, zero samples, inconsistent counters or clock errors. |
| unset | No interval was requested. |

Every snapshot lists the built-in catalog once. Other module entries count separately. Sampled, empty, off and unmeasured add up to the catalog total. “With gaps” is a subset of sampled modules. Gaps count selected samples since module start whose input state was missing, truncated, unavailable, stale or inconsistent. A recent sample can still be incomplete. A disabled module and an absent module are distinct.

## Review a saved snapshot or a group offline

Save raw status JSON privately. The raw file may contain operator details. Keep it out of public workspaces. The following shell example uses standard input redirection.

```sh
1sec status --json --output status.json
1sec status --inputs-stdin --expect-input api_fortress=5m --format html --output coverage.html < status.json
```

In PowerShell, use `Get-Content -Raw status.json | 1sec status --inputs-stdin --format html --output coverage.html`. The first command above reads a running engine. The offline step accepts raw status JSON from standard input, skips connection setup and update notices, and does not contact an engine. It rejects connection flags. Open the resulting HTML file locally. It uses no scripts, remote assets or auto-refresh.

**Use a new filename for each offline report.** With `--inputs-stdin`, both detailed and `--by-module` exports refuse to replace an existing file, including the saved input. This applies to text, JSON, CSV and HTML. The writer finishes a temporary file in the same directory, syncs and closes it, then creates the destination with a hard link. If another writer claims that name first, its file stays intact. Use a filesystem that supports hard links.

Omit `--output` or use `--output -` for standard output. Shell redirection such as `> file` can truncate an existing file before 1-SEC starts. Scripts that reuse a filename with `--inputs-stdin` need to choose a fresh name per run. Connected status commands retain their existing output behavior.

For several saved snapshots, pass one JSON array with entries containing a short `label` and the raw status object as `snapshot`. This example uses two fictional engines with empty rosters.

```json
[
  {"label":"lab-a","snapshot":{"version":"demo","status":"running","bus_connected":true,"timestamp":"2026-12-28T08:00:00Z","modules_total":0,"alerts_total":0,"modules":[]}},
  {"label":"lab-b","snapshot":{"version":"demo","status":"running","bus_connected":true,"timestamp":"2026-12-28T08:10:00Z","modules_total":0,"alerts_total":0,"modules":[]}}
]
```

Use up to 32 snapshots, each no larger than 256 KiB, with at most 128 module entries. Labels must be unique ignoring case. Use 1–48 ASCII letters, digits, dots, dashes or underscores, starting with a letter or digit. Pick non-sensitive labels. They are supplied by the report author and carry no authentication. Each snapshot has its own clock and may come from a different time. A bare array only covers supplied snapshots. To check for missing machines, use the fleet manifest below.

### Check for missing or old snapshots

For an expected roster, supply a fleet manifest on the same standard input. Use `expected` to list the engine labels and put the labeled reports in `snapshots`. The two optional fields `as_of` and `max_age` must be supplied together. They define a fixed clock and an age limit for the snapshot itself. No computer clock is consulted. The example has one late snapshot and one missing engine.

```json
{
  "expected": ["lab-a", "lab-b"],
  "as_of": "2026-12-28T08:30:00Z",
  "max_age": "15m",
  "snapshots": [
    {"label":"lab-a","snapshot":{"version":"demo","status":"running","bus_connected":true,"timestamp":"2026-12-28T08:00:00Z","modules_total":0,"alerts_total":0,"modules":[]}}
  ]
}
```

The combined list of expected and observed engines is limited to 32 distinct labels. An expected engine with no snapshot is **missing**. Its inputs remain unmeasured. A supplied engine outside the expected list is **unlisted**. It cannot fill a missing slot. An empty array inside a manifest with an explicit roster marks all expected engines missing. An empty array alone is invalid.

A snapshot newer than the comparison clock has `clock_unknown` timing. Check clock alignment before trusting its age. A snapshot older than `max_age` is overdue even if the individual receipts were timely when the engine created it. This distinction is important for disconnected machines.

The saved HTML starts with a map of all 16 built-in modules per engine in catalog order. A blue mark means sampled without a reported gap or missed interval. An orange mark with a dot means a timing problem, an empty input or a gap. Gray marks show disabled modules. An outline marks unmeasured inputs. The map shows the latest supplied snapshot. Follow the engine link for text details, the timing limit and the previous state where available. Snapshot age and receipt age use separate clocks.

In the saved HTML, **Review only** keeps empty, unknown, ambiguous or absent reports, gaps since module start, and any unmet or unmeasurable module interval. The filter keeps all engine headings and totals visible. The HTML contains the original rows even when filtered. Share only with people authorized to see the full report.

Table and HTML prioritize changed rows and missed or unmeasurable intervals. CSV and JSON keep catalog order. JSON null counts and empty CSV count cells represent missing measurements. A successful exit means the report was produced, even when a deadline was exceeded. For automation, read `overdue`, `timing_unknown`, `unmeasured` and `with_gaps` on each JSON engine entry. No report changes module settings or proves that a detector executed, an action succeeded or a machine is safe.

### Filter module rows across engines

In the detailed HTML report, open **Module details**. The count below the filters updates as you select them. It counts a module once per engine. For example, if two modules match on one engine and one of those modules also matches on another, that makes three rows across two engines.

- **First match** takes you to the first engine with a matching row. **Edit filters** returns you to the controls. Use **Clear filters** to restore every row without reopening the file.
- **How filters work** explains each option. With a keyboard, press Tab to reach a filter, Space to toggle it and Enter to follow a link or clear the filters.
- The totals include every engine in the report, including missing snapshots. **No ordered snapshot pairs to compare** means there is no basis for a change count. **No sampled rows to check for gaps** means there are no measurements to assess.

Filters combine. The overview keeps its original totals. Printing follows the selected filters and shows the count in each table caption. The on-screen controls stay out of the printout.

### Understand gap reasons

In detailed HTML, choose **Gaps only** to see sampled modules with at least one input gap since module start. The last input may still be `reported` and within its receipt limit. For example, if one of 16 samples was truncated and the latest sample had all selected fields, the row shows **1 / 16** and **truncated 1**.

The text report, detailed HTML and the full terminal dashboard show the nonzero counts for missing, truncated, unavailable, stale and inconsistent inputs. Each sample contributes to one state. The five counts add up to the gap total. These values describe selected fields at receipt. They do not count attacks, prove detection or identify exactly when a gap occurred.

- **Gaps only** leaves out empty, disabled and unmeasured rows. To investigate missing evidence too, clear **Gaps only** and select **Review only**.
- In a two-period report, selecting **Changes only** and **Gaps only** together shows the intersection. A row needs a current gap and a change in last state or receipt timing on a comparable pair. An increased gap count by itself does not qualify. Captions show the filtered count for each engine. The overview and engine totals always include all modules.
- Detailed JSON includes `gap_counts` for each module. A usable sampled row with no gaps has five zeroes. An empty row or one without usable measurements has `null`. CSV retains the existing `gaps` total and columns. Counts-only exports omit individual reasons and retain their original format.

### Compare two saved periods

To find what changed between exports, add a `previous` object to a fleet manifest. Give it an earlier `as_of` and its own `snapshots` array. The expected labels, snapshot limit and optional module receipt limits apply to both periods. No additional connection or history service is needed.

Save this fictional example as `periods.json`. The same receipt is within the five-minute limit in the first snapshot and overdue in the second. The earlier export also includes a second engine that the current export omits.

```json
{
  "expected": ["studio", "library"],
  "max_age": "5m",
  "as_of": "2026-12-28T08:15:00Z",
  "snapshots": [
    {"label":"studio","snapshot":{
      "version":"demo","status":"running","bus_connected":true,"timestamp":"2026-12-28T08:12:00Z","modules_total":1,"alerts_total":0,
      "modules":[{"name":"api_fortress","enabled":true,"description":"Example module","input_summary":{
        "samples":1,"reported":1,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0,
        "last":"reported","last_receipt":"2026-12-28T08:01:00Z"
      }}]
    }}
  ],
  "previous": {
    "as_of": "2026-12-28T08:05:00Z",
    "snapshots": [
      {"label":"library","snapshot":{"version":"demo","status":"running","bus_connected":true,"timestamp":"2026-12-28T08:03:00Z","modules_total":0,"alerts_total":0,"modules":[]}},
      {"label":"studio","snapshot":{
        "version":"demo","status":"running","bus_connected":true,"timestamp":"2026-12-28T08:02:00Z","modules_total":1,"alerts_total":0,
        "modules":[{"name":"api_fortress","enabled":true,"description":"Example module","input_summary":{
          "samples":1,"reported":1,"missing":0,"truncated":0,"unavailable":0,"stale":0,"inconsistent":0,
          "last":"reported","last_receipt":"2026-12-28T08:01:00Z"
        }}]
      }}
    ]
  }
}
```

```sh
1sec status --inputs-stdin --expect-input api_fortress=5m --format html --output changes.html < periods.json
```

In PowerShell, run `Get-Content -Raw periods.json | 1sec status --inputs-stdin --expect-input api_fortress=5m --format html --output changes.html`.

Open the report locally. Choose **Changes only** to isolate the change on `studio`. The summaries stay visible, including the newly missing `library`. **Review only** also keeps changes back to a timely receipt. Filtering never deletes data from the file.

In a report with at least two engines, open **Compare by module** above the engine list. Open a module to see which engines contributed to each count. The overview always covers the full report, including unlisted engines. Missing snapshots contribute to **Unmeasured**. Each engine counts once under **Sampled**, **Empty**, **Off** or **Unmeasured**. **With gaps** is a subset of **Sampled**.

A dash under **Overdue** or **Timing unknown** means no limit was set. **Changed** shows the number of changed engines out of those with ordered snapshots. **No pairs** means no comparison was possible. The comparison and any open module lists appear in print only when **Compare by module** is open.

Use **Back to engines** to return to the same entry in a long list. To save a PDF, select the rows you want, open any **What to check** notes you need, then choose **Print** in your browser. The printout includes the visible rows and open notes. Engine totals still cover all 16 modules. Clear all filters to print the full tables.

- The report pairs only expected labels, ignoring case. It counts unlisted snapshots separately in each period. A label does not prove engine identity. An omitted report tells you nothing about whether the machine is running.
- Each period allows up to 32 engines. Both periods together must fit the existing total input bound of 8 MiB plus 32 KiB. The earlier object accepts only `as_of` and `snapshots`. Use an empty array for a period with no reports.
- Module comparisons require two correctly ordered snapshots. The engine timestamp must advance, and neither snapshot can be ahead of its period clock. A reused snapshot can become overdue as the report clock advances. It cannot establish a module change.
- A module counts once when its last selected input state or receipt timing changes. Age and cumulative counters alone do not qualify. The process might have restarted. The report makes no estimate of events between snapshots.
- With `--json`, read `comparison.compared_engines` alongside `comparison.changed_module_rows`. Each expected engine has a comparison status. Its `changed_modules` is null when the pair cannot be compared and zero when comparable rows show no changes. Changed rows include `previous.state` and `previous.timing`. CSV appends seven comparison fields only for paired reports. Check the engine comparison status before interpreting blank previous module fields.

### Export counts without engine labels

Use `--by-module` with `--inputs-stdin` to share a smaller report. For example, reuse `periods.json` from the [two-period example](#compare-two-saved-periods).

~~~sh
1sec status --inputs-stdin --by-module --expect-input api_fortress=5m --format html --output counts.html < periods.json
~~~

The default text table and the `html`, `csv` and `json` formats each give one row per built-in module in catalog order. Each row counts engines. **Sampled** includes engines **With gaps**. Add sampled, empty, off and unmeasured to get the total engine count. Missing snapshots count as unmeasured. Unlisted engines contribute to current totals.

- A dash in the table or HTML, a blank count in CSV or a JSON `null` means the count is unavailable. A zero is a measured result.
- Without an expected roster, `missing` and `unlisted` are unavailable. Without a module receipt limit, `overdue` and `timing_unknown` are unavailable and JSON omits `limit`.
- Without a previous period, `compared_engines` is unavailable. With a previous period but no ordered pairs, it is zero. In either case `changed_engines` is unavailable. Otherwise it counts engines whose input state or timing changed for that module among the ordered pairs.

The summary omits labels, timestamps and individual engine rows entirely. The detailed HTML report retains these even when you collapse or filter rows. Counts, configured limits and small groups can still reveal information about individual machines. Review the export before sharing it. Input counts alone cannot establish detector execution or protection.

## Read a saved modules reply

In the 0.7.2 development build, use `1sec modules evidence` to check which details were included in a saved `/api/v1/modules` response. The command reads one JSON document from standard input. It makes no API request. The output of `1sec modules --json` is a catalog. A status snapshot contains different fields. Neither supplies the required evidence.

In a shell with input redirection, use an existing saved response or the fictional example below. Choose a fresh filename for each [file export](#review-a-saved-snapshot-or-a-group-offline).

```sh
1sec modules evidence < modules.json
1sec modules evidence --json < modules.json
1sec modules evidence --format html --output evidence.html < modules.json
```

For a small example, save this as `modules.json` in an empty directory.

```json
{
  "total": 1,
  "modules": [{
    "name": "runtime_watcher",
    "enabled": true,
    "evidence": {
      "process_monitor": {
        "state": "degraded",
        "interval_seconds": 5,
        "observed_starts": 12,
        "failed_polls": 0,
        "kernel_events": {"state": "unavailable"}
      }
    }
  }]
}
```

Here the monitor reported 12 starts, zero failed polls and unavailable kernel notifications. The overall state includes kernel issues. A degraded monitor can still poll. The reply gives no count of loss signals, so that field displays a dash in the report and `null` in JSON. The other 15 built-ins are missing from this example.

- **Process monitor** shows the polling interval, startup baseline, tracked processes, starts, dropped starts, failed polls, unreadable entries at the last poll and starts with an unknown command line. Brief processes can end between polls.
- **Linux kernel notifications** shows fork, exec and exit notifications, loss signals and extra polls. Threads and repeated execs can contribute notifications. A loss signal indicates a gap of unknown size. See [optional Linux process notifications](optional-checks.md#optional-linux-process-notifications-in-the-072-candidate).
- **Not reported** means there is no readable section. **Unknown** means a section exists with no recognized state. Zeros can be defaults, especially before observation begins. Neither a zero nor a missing section proves that monitoring ran or was turned off.

### Read application outcomes

In 0.7.2 development, `1sec modules evidence` reads application reports for API Fortress, Injection Shield and LLM Firewall. The application supplies these results. An independent check is still necessary to establish that a request was actually stopped.

For example, a saved reply might show **17 flagged requests**. The application reported 5 blocked and 2 allowed. Another 3 are pending, 1 has conflicting reports and 6 are unconfirmed. These five numbers must add up to 17. The final three counters describe tracking or reporting gaps. Adding them would count some requests twice.

| Reading | How to use it |
| --- | --- |
| Reported | The split balances and all three diagnostic counters are readable. A valid zero is allowed. |
| Partial | At least one count is missing or invalid. A missing diagnostic leaves a valid split available. A missing request count hides the whole split. |
| Inconsistent | The counts do not balance, or a disabled reporter supplied nonzero counts. Do not use the split. |
| Off | Outcome reporting is disabled. The reader does not treat disabled counters as measured zeros. |
| Unknown | The section supplied no usable reporting flag. |

A dash in the table or HTML and `null` in a metric value mean the count is unavailable. `Present` in the module list describes a nonempty section. Require a specific field when the counts matter.

For a separate example, save this fictional reply as `orders.json`.

```json
{
  "total": 1,
  "modules": [{
    "name": "api_fortress",
    "enabled": true,
    "evidence": {
      "enforcement_outcomes": {
        "enabled": true,
        "flagged": 17, "blocked": 5, "allowed": 2,
        "pending": 3, "contradictory": 1, "unconfirmed": 6,
        "untracked": 4, "evicted": 2, "rejected": 8
      }
    }
  }]
}
```

```sh
1sec modules evidence --require api_fortress.enforcement_outcomes.blocked < orders.json
```

This checks that the saved application report has a usable split, including the blocked count. It does not require a positive count. To check whether fields disappeared between two saved replies, use [keep-baseline](#keep-baseline-coverage). The comparison tracks reporting state and available fields when both sections are readable. If both outcome sections are readable, the comparison includes `enforcement_outcomes` in that module’s `reported_sources` in JSON. Values can change without a change in coverage. The individual reports remain the place to read the values.

### Read section gaps

The report starts with all 16 built-ins in catalog order. The reader recognizes 22 module and section pairs across 14 built-ins. The denominator only includes mappings for enabled built-ins in the reply. A readable section is a nonempty JSON object. Its contents can still be incomplete or out of date.

In the example above, Runtime Watcher reports `process_monitor` and omits `file_integrity`. The report shows **1 of 2 mapped sections readable** and marks Runtime Watcher **Partial**. The other 15 modules stay **Missing**. A missing section does not tell you whether the feature ran.

| Text and HTML label | What the saved reply shows |
| --- | --- |
| Present | Every mapped section for this module was readable. |
| Partial | Some mapped sections were readable. The report names the gaps. |
| No details | None of the module's mapped sections were readable. |
| No mapping | This reader has no dedicated sections for Cloud Posture or AI Analysis Engine. |
| Disabled | The module was disabled. The reader hides any remaining measurements. |
| Missing | The reply omitted the module. |

In offline HTML, **Gaps only** shows the Partial and No details rows. Its count is the number of modules with gaps. Press Tab to reach the checkbox and Space to toggle it. Printing always includes the complete roster.

JSON retains `status: "Present"` when **any** recognized section is readable. Existing consumers can keep using `sections`. A nonempty `sections` list alongside a nonempty `section_gaps` list means **Partial**. Each gap includes the mapped `key` and a `reason`.

| Reason | Meaning |
| --- | --- |
| `absent` | The key is absent, or the module supplied no evidence object. |
| `null` | The key explicitly contains JSON null. |
| `empty` | The key contains an empty object. |
| `invalid` | The key contains a value of the wrong type. |
| `invalid_parent` | The module supplied a non-null `evidence` value of the wrong type. |

The `section_summary` fields `readable`, `total` and `modules_with_gaps` describe the saved reply. A zero total means there were no enabled built-ins with mappings. These counts do not measure protection.

The input limit is 256 KiB and 128 modules. The total must match the list length. Duplicate keys or module names are rejected. Names outside the catalog contribute only to a count. The report omits free text, timestamps, raw event data and host identifiers. Counts and settings can still reveal operating details. Review them before sharing.

### Require saved module evidence

A missing or disabled module can drop out of the section totals. If a rollout depends on specific evidence, use `--require` to check it before writing a report. Repeat the flag for each requirement. Use exact, case-sensitive names.

```sh
1sec modules evidence --require runtime_watcher --require runtime_watcher.process_monitor.failed_polls < modules.json
1sec modules evidence --require runtime_watcher.file_integrity < modules.json
1sec modules evidence --require all-enabled < modules.json
```

With the [fictional reply above](#read-a-saved-modules-reply), the first check passes because `failed_polls` has a numeric value of zero. The second fails because `file_integrity` is absent. The last fails because the reply lists only one of 16 built-ins.

| Requirement | What the saved reply must contain |
| --- | --- |
| `all-enabled` | All 16 built-in identifiers, each with `enabled: true`. Extra names cannot replace missing built-ins. |
| `all-sections` | Each of the 22 mapped sections must be a nonempty object on its enabled module. This covers the 14 modules with mappings. |
| `keep-baseline` | With `--compare`, keep each enabled built-in, readable mapped section and valid supported numeric field from the first reply. |
| A module ID | The named built-in with `enabled: true`. This checks no sections. |
| `ID.section` | The enabled module and a nonempty object at that mapped section. |
| A numeric field path | The enabled module and a valid value for the selected numeric field. |

**Check the entire catalog.** A section absent from both replies produces no loss. To catch that gap, combine the roster and section checks when every mapped section is expected.

```sh
1sec modules evidence --require all-enabled --require all-sections < modules.json
```

The `cloud_posture` and `ai_analysis_engine` modules have no mapped sections. Only `all-enabled` checks their flags in this example. A nonempty section may contain unrelated fields. Require individual numeric fields separately when their values matter. These checks describe what the saved reply contains. They cannot establish that a module ran or that protection worked.

With `--compare`, the reader validates both replies and checks requirements against the **candidate**, the second reply. A field restored in the candidate can pass. A field missing from both replies still fails.

```sh
cat baseline.json candidate.json | 1sec modules evidence --compare --require runtime_watcher.process_monitor.failed_polls
```

An unknown key or unmet requirement returns an error before any report is written. Use `--output` with a new filename to avoid shell redirection truncating an existing file. Omit `--require` to inspect the full report after a failed check. For a short reminder, use `1sec help find:required-evidence`.

#### Keep baseline coverage

Use this check when you want to catch a loss even if the totals stay the same. Supply two saved replies in the order you intend. The first must list at least one enabled built-in module.

```sh
cat baseline.json candidate.json | 1sec modules evidence --compare --require keep-baseline
```

In the [two-reply example below](#compare-two-saved-module-replies), both replies contain one readable section. The candidate adds `response_header_inputs` but loses `api_fortress.request_checks`. The check names the missing section and stops before writing a report.

The check follows exact paths. It includes enabled modules with no mapped sections. It ignores disabled modules and unrecognized names in the baseline. A counter can change from zero to another valid value. A missing or invalid replacement fails. Reported states can change without failing this check.

If a section is missing in both replies, name it explicitly as an additional requirement.

```sh
cat baseline.json candidate.json | 1sec modules evidence --compare --require keep-baseline --require api_fortress.request_checks
```

Choose replies from the same deployment and verify their dates separately. The reader cannot confirm their origin, freshness or protection. For an intentional change in enabled modules, name only the items you expect to keep.

#### Supported section names

Join the module ID and the section name with a dot, as in `api_fortress.request_checks`. The same section name can occur under several modules. Only the named module counts.

| Module ID | Section names |
| --- | --- |
| `network_guardian` | `threat_intelligence`, `segment_coverage` |
| `api_fortress` | `response_header_inputs`, `request_checks`, `enforcement_outcomes` |
| `iot_shield` | `device_inventory` |
| `injection_shield` | `enforcement_outcomes` |
| `supply_chain` | `build_provenance` |
| `ransomware` | `canaries` |
| `auth_fortress` | `session_state`, `sign_in_history`, `leaked_passwords` |
| `deepfake_shield` | `content_credentials`, `mail_checks` |
| `identity_monitor` | `account_lifecycle`, `service_account_memory` |
| `llm_firewall` | `enforcement_outcomes` |
| `ai_containment` | `role_policy` |
| `data_poisoning` | `dataset_lineage`, `model_files`, `model_outputs`, `tracked_names` |
| `quantum_crypto` | `cbom`, `scan` |
| `runtime_watcher` | `process_monitor`, `file_integrity` |
| `cloud_posture` | Module ID only |
| `ai_analysis_engine` | Module ID only |

#### Supported numeric fields

Append one supported field name to a matching prefix.

- `runtime_watcher.process_monitor.` accepts `interval_seconds`, `tracked`, `observed_starts`, `dropped_starts`, `failed_polls`, `unreadable`, `command_line_unknown`, `baseline`.
- `runtime_watcher.process_monitor.kernel_events.` accepts `forks`, `execs`, `exits`, `loss_signals`, `extra_polls`.
- `ID.enforcement_outcomes.` accepts `flagged`, `blocked`, `allowed`, `pending`, `contradictory`, `unconfirmed`, `untracked`, `evicted` and `rejected`. Replace `ID` with `api_fortress`, `injection_shield` or `llm_firewall`. The first six fields require a balanced [application report](#read-application-outcomes). The other three are checked independently when reporting is enabled.

Counts must be unsigned integers. The polling interval must be 1 to 60 seconds. A zero count can be a default, and a nonzero count can indicate a problem. This option checks whether the value is available. It cannot verify freshness, continuity or protection.

### Compare two saved module replies

Use `1sec modules evidence --compare` with two saved `/api/v1/modules` replies on standard input. The first is the baseline and the second is the candidate. Supply the JSON objects one after the other. An array, a status snapshot or a previously rendered report will be rejected.

For example, in a POSIX shell with two existing files, choose an unused output name.

```sh
cat baseline.json candidate.json | 1sec modules evidence --compare
cat baseline.json candidate.json | 1sec modules evidence --compare --json
cat baseline.json candidate.json | 1sec modules evidence --compare --format html --output changes.html
```

Both objects can also live in one file. Here is a complete fictional example for `1sec modules evidence --compare < pair.jsons` in a shell with input redirection.

```jsonl
{"total":1,"modules":[{"name":"api_fortress","enabled":true,"evidence":{"request_checks":{"example":1}}}]}
{"total":1,"modules":[{"name":"api_fortress","enabled":true,"evidence":{"response_header_inputs":{"example":1}}}]}
```

Both replies show **Partial** for API Fortress. Of its three mapped sections, `request_checks` disappeared and `response_header_inputs` became readable. The same module accounts for both changes, so the comparison counts **one changed module**, **one loss** and **one gain**. A change from an empty section to a null section also changes the row but adds neither a gain nor a loss.

- **Module states** cover all 16 built-ins. A module that disappeared becomes **Missing**. A module that is now off becomes **Disabled**. Neither transition counts as losing each section in that module.
- **Comparable sections** belong to modules enabled in both replies. When none qualify, the table and HTML say **No comparable sections**. JSON sets all four availability totals to `null`. A numeric zero means the comparison was possible.
- **JSON** includes the two roster counts, `changed_modules`, `comparable_sections`, [four availability totals](#find-gaps-in-both-replies) and a `modules` array in catalog order. Each row includes baseline and candidate display labels, `changed`, `comparable_sections`, `section_changes` and `shared_gaps`. The comparison uses **Partial** explicitly. Each section change gives its key and both states, either `readable` or a [gap reason](#read-section-gaps).
- **HTML** offers **Changes only** when any row changed. Tab to the checkbox and press Space. Printing always includes the full roster. The terminal marks changes with an asterisk.

Check the source and order of the files before interpreting a change. The reader cannot verify either. The comparison covers [Runtime Watcher states](#compare-saved-runtime-watcher-states) and [application reporting](#read-application-outcomes) when the corresponding sections are readable on both sides. It does not calculate differences between counter values. The reader accepts up to 256 KiB and 128 entries per object, with a 516 KiB limit for the full stream including whitespace. Any invalid reply prevents the export.

### Find gaps in both replies

A comparison can report zero changes even when both replies lack the same details. In the example above, neither reply includes `enforcement_outcomes`. That section counts as a gap in both replies. The three comparable sections consist of one loss, one gain and one shared gap.

Only enabled built-ins with mapped sections in both replies qualify. Each comparable section counts once in this table.

| JSON field | Baseline | Candidate |
|---|---|---|
| `readable_in_both` | Readable | Readable |
| `lost` | Readable | Gap |
| `gained` | Gap | Readable |
| `gaps_in_both` | Gap | Gap |

A readable section contains a nonempty object. This tells you whether the section was supplied. It cannot establish whether the module ran or the measurements inside were correct.

In HTML, choose **Review shared gaps** to see both reasons for each affected section. **Changes only** filters the catalog and leaves the gap list intact. In text, look for **Gaps in both replies** below the catalog. Both formats omit the list when it has no rows.

In JSON, each module's `shared_gaps` array contains the section key and both reasons. A change from `null` to `empty` appears in both `section_changes` and `shared_gaps` and contributes one shared gap. It adds nothing to losses or gains. If no sections qualify, the four totals are `null` and the arrays are empty.

### Compare saved Runtime Watcher states

When both replies include an enabled Runtime Watcher with a readable `process_monitor` section, the comparison shows two rows. **Process monitor (overall)** includes kernel issues. **Linux kernel notifications** describes the nested `kernel_events` report. These are labels from the two files. The files alone cannot establish that monitoring is running now.

For example, if the first file says **Observed** and the second says **Stopped**, both process monitor sections can still be readable. The comparison counts one changed module and zero lost sections. If a kernel field also disappears, the same module still counts once. **Changes only** keeps that row visible.

The reader checks the availability of eight known process fields and five kernel fields. A missing, null or invalid field is unreadable. Zero is valid for a counter. The polling interval must be an integer from 1 through 60 seconds. A change from 2 to 10 in a readable counter has no effect. Replacing a readable `forks` field with `execs` changes the row even when the total stays the same.

- **Not reported** means the reader found no usable kernel object. **Unknown** means a nonempty object provided no recognized state. Neither label proves a source was turned off.
- **JSON** adds `reported_sources` to comparable Runtime Watcher rows and to [comparable application reports](#read-application-outcomes). Each entry gives `key`, `baseline`, `candidate`, `changed`, `baseline_fields`, `candidate_fields`, `total_fields`, `lost_fields` and `gained_fields`. The field lists use known names. The default comparison omits counter values.
- If either module is missing or disabled, or either process section is unreadable, the reader skips the source comparison. Check the roster and section changes first. To inspect individual values, use the [single-reply report](#read-a-saved-modules-reply).

### Compare Runtime Watcher gap counts

Use `1sec modules evidence --compare --gap-counts` with the same two saved
replies, baseline first. The optional view shows dropped starts, failed
polls, unreadable entries at the last poll, starts with an unknown command
line and Linux kernel loss signals. It leaves the changed module total alone.

If baseline loss signals were 5 and the candidate shows 6, the reading is
**Higher**. A loss signal can represent many missed events. The files do
not establish how many events were lost or whether the same engine ran
continuously. Check the source, order and any restarts before interpreting
the values. **Lower** by itself does not establish better coverage.

**Equal** includes two reported zeros. A zero may be a default. A missing,
disabled or unreadable source leaves a dash on that side and the reading
is **Unknown**. The same applies to missing or invalid values. The HTML
catalog filter leaves these five readings visible.

JSON adds a separate `gap_counts` array with `key`, `label`, `baseline`,
`candidate` and `reading`. Counts are decimal strings to preserve large
values exactly. An unreadable count is `null`. The default comparison
continues to omit values.

Return to the [project overview](../README.md). For the separate meaning of a saved file's output count and timestamp, see [reading a saved report](dashboard-migration.md#read-an-already-saved-report).

## See which attack techniques alerts can name

MITRE gives known ways to attack a number, such as T1486 for encrypted files. An alert of a built-in module carries the numbers that fit in `metadata.techniques`. Alerts that no number fits have none. Alerts from your own rules and from other tools keep the numbers of their source.

```sh
1sec modules techniques
1sec modules techniques --module ransomware
1sec modules techniques --format navigator > layer.json
```

The last file opens in the free [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) with **Open Existing Layer**. Modules that you switched off are gray. Add `--matrix ics` for plants. Attacks on AI systems have numbers that start with AML, from MITRE ATLAS. The Navigator does not read those, so use `--format json`.

The list shows what 1-SEC looks for. It does not show that every use of a technique is found. An alert also needs the matching records, and `1sec status` shows missing sources.

MITRE ATT&CK and MITRE ATLAS are trademarks of The MITRE Corporation. © The MITRE Corporation. The numbers and names are reproduced and distributed with the permission of The MITRE Corporation.
