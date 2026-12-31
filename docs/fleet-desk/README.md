# Fleet desk

Fleet desk is a local review workspace in the 0.7.2 development source. Open [index.html](index.html) in a recent browser and select **Try an example**. The fictional print studio has four expected engines. One is missing, one is overdue, and one module has changed. No service, hosted account, package install or connection to an engine is required.

To serve it internally, keep this directory together on a trusted static site. Serve the HTML, JavaScript and CSS as their normal file types. The page needs its own scripts and stylesheet. It has no external assets, upload endpoint or background refresh. Never put private plans, exports or credentials in the served directory.

This is a single-user workspace. It cannot enroll devices, sync assignments, manage access, apply a policy or change an alert on an engine. It does not restore the retired engine browser interface.

## Start a review

1. Enter a **Review scope**. Keep one organization or tenant per workspace. Use 1 to 48 letters, digits, dots, underscores or hyphens, starting with a letter or digit. Use the same spelling across files. Avoid placeholder names such as `unknown`.
2. In **Engines**, enter expected engine labels and owner aliases, or open a detailed input report and add the expected labels it provides. An imported report leaves your roster unchanged until you choose to add labels.
3. In **Modules**, find an input issue, mark priority modules and attach a module summary to a specific engine if you have one.
4. In **Incidents**, open a timeline for that scope. Expand a group, assign an alias, choose a stage and save the review. Use **Distributed advisories** to see findings without a group, including application reports of a flagged request being allowed.
5. In **Responses**, open a dashboard export and, when available, a separate observer file. Return to **Incidents** to inspect exact matches for a particular alert.
6. Choose **Save plan**, and verify the download before closing. **Open a plan** restores assignments. Reopen the source files to see the matching reports again.

The example uses the same readers as imported data. It cannot be saved as a real plan or combined with private files.

## Choose files

Use one UTF-8 JSON object per file, up to 16 MiB, except for the small AI sharing text files below. A valid replacement supersedes the previous input of that kind. If the desk rejects a file, the previous input stays in view. Check the feedback before relying on an older display.

| View | Source | Interpretation |
| --- | --- | --- |
| Engines | Detailed [input report](../module-status-meaning.md#compare-two-saved-periods) from `1sec status --inputs-stdin --format json` | Up to 32 engine labels, each with all 16 built-ins. The summary from `--by-module` omits engine labels. |
| Modules | The same input report and optional [module summaries](../module-status-meaning.md#read-a-saved-modules-reply) from `1sec modules evidence --json` | Select one expected engine per summary. A raw reply, catalog, count summary or comparison has a different format. |
| AI sharing | Complete fixed-label [sharing preview](../local-advisory.md#review-ai-sharing) from `1sec config --validate --explain-ai` | UTF-8 .txt, up to 4 KiB. Never attach a configuration file, copied terminal session or private value. |
| Incidents | [Alert timeline](../security-updates/2026-12-29-v0.7.2-alert-timeline.md) from `1sec correlator timeline --json` | One scope. At most 32 sources, 4,096 alerts and 16,384 group memberships. Raw alert pages and dashboard history have different formats. |
| Responses | **Response activity** → **JSON** | Up to 8,192 response rows. Check the account, time window and active filters. The dashboard export can omit scope. |
| Observations | A separate `1sec-observations-v1` or `1sec-observations-v2` file | Up to 8,192 initial observations and 8,192 recovery observations from one declared observer. This is a file format for the desk. The desk does not obtain the evidence. |

Keep names consistent. The roster compares case-insensitively to match the input report. Links from an incident to engine owners and responses require exact spelling. A shared label by itself cannot identify a person, device or tenant.

## Read the roster

**Needs review only** includes missing, unassigned or unexpected engines, uncertain or overdue snapshots, and modules with unavailable, ambiguous, empty, disabled or incomplete input. Expand a row to check a mark without relying on color. A reported receipt cannot establish that a handler completed or that a request was stopped.

**Changed engines only** is available for two-period reports. It includes arrivals, new absences, changes in snapshot timeliness and changes in module state or timing. The file's expected list determines comparison eligibility. The workspace roster determines the expected count at the top of the page.

A reused snapshot can become overdue. Only two ordered snapshots with usable clocks support a module comparison. A report with zero module changes is different from one with no comparison. Sample counts can reset and are never used to infer a restart or a change in state here. All ages are fixed at export.

## Compare modules across your roster

In **Engines**, open a detailed input report. Add expected labels only after checking the list. Choose **Review modules** on an engine or open **Modules** for the full roster. Type part of a name or an exact identifier, such as `runtime_watcher`. To prioritize a module, expand its row and choose **Priority** on the relevant engine. A priority is a reminder in your local plan. It never enables the module or edits a policy.

The top counts cover the selected engines before search and filters. Expand a row to see the matching engines, owners, age at export and any supplied limits. For example, a recent sample can still follow three earlier gaps. **Missing input** finds explicit missing sample counts. **Missing engine** locates engines with no snapshot. The latter adds one missing engine to the top count, regardless of how many module rows it affects. Older exports can omit a gap breakdown.

Choose one expected engine and **Add module summary** for details. Confirm the scope and engine yourself. A summary contains neither an engine label nor a time. It stays separate from the timed input report, including when you replace that report. Use **Replace summary** or **Remove summary** to update it. Removing the engine from the roster also clears its summary and priorities.

- Fourteen built-ins have named detail sections. Cloud Posture Manager and AI Analysis Engine have no separate mapping. Missing and disabled modules stay visible.
- **Source warnings** includes missing or degraded process and kernel readings, reported loss, incomplete counts and unresolved application outcomes. **Details to review** also includes missing sections. A present section can still have unknown values.
- Process polling and kernel notifications are different sources. A poll can miss a brief process. A reported loss signal cannot tell you how many events were missed.
- Application counts belong to one module. The five outcomes must add up to the flagged count. The final three diagnostics can overlap those requests. Never sum the module totals to calculate unique requests.

Use the original duration strings. Counts in these local files must be whole numbers from zero through 9,007,199,254,740,991. A larger counter is rejected to avoid rounding.

## Compare AI sharing

In **Modules**, open **AI sharing** or expand **AI Analysis Engine** and choose **Review AI sharing** for one expected engine. In the example, select **Different from reference** and expand **studio**. Triage still names a loopback runtime. The review file lists an external destination for deep analysis.

1. Verify the engine and scope yourself. Each preview lacks an engine ID and date. Attach a review file and, if useful, a reference file to the same engine. Check the fixed labels in the confirmation before accepting.
2. Check the review totals before narrowing the list. A mixed route counts in both **External route** and **Mixed routes**. A reference on its own leaves the review file missing.
3. Read differences from reference to review. This is the order you supplied, without a time check. A single route and two purpose-specific routes have different layouts. A conflicting declaration cannot establish agreement. A missing or unrecognized route differs from an explicitly disabled module.

A local first hop can forward data. The preview covers the declared advisory settings only. Hosted Fleet and on-demand exposure explanations are separate. These labels cannot establish approval, runtime behavior, delivery or retention. **Clear sharing labels** removes both files’ labels for that engine. Closing the workspace or removing the engine also clears them. Saved plans exclude them.

## Check an incident

Start with **Alert pages by engine**. Compare the expected roster with the timeline before applying filters. A missing page has no known count. An empty page, a page with omitted alerts and an engine outside the roster are separate cases. Check spelling, including case. Choose **Review alerts** for an engine with supplied rows.

Expand **Individual alerts** to see every supplied row, including alerts outside a cross-engine group. Choose a module, find an owner or sort by severity. **Review record problems** finds invalid, conflicting or mismatched journal decisions. **No review decision** includes a missing journal or page.

To inspect a module from an alert, choose **See module context**, then **Back to alert**. From a module, a timeline link selects the exact engine label and module ID. An engine label is case-sensitive here. The files can describe different times. Check the clocks before relating their contents.

Enter a reviewer alias and choose **Appears valid**, **False alarm** or **Needs context**. The counts follow the filters. Each alert counts once, even if several event groups reference it. Local judgments cannot change an engine record or prove a reviewer’s identity. They are unsuitable for calculating a detector’s false-positive rate because the timeline omits other events, including any missed detections.

The alert must still have the same scope, identity, timestamp, reported facts, journal details and direct group references, roles and engine counts for the plan to show the judgment. A changed row needs a new review. Reopen the original timeline to see an unmatched judgment. Group assignments remain separate.

An event group requires the same event reference on different engines in the supplied timeline, within a 15-minute window. Shared IDs and source clocks are reported claims. Confirm the scope and context before deciding whether the events belong together. One alert can appear in several groups.

The desk checks same-engine advisory links against the referenced rows and the links back. A missing row stays unresolved. Address counts belong to individual advisories and may overlap. The desk never adds them across engines.

A review attaches to the scope, event reference and exact member facts. A change in membership, alert status, priority, linked review, observation flag or advisory facts can reopen the group. The prior assignment stays in the plan and is counted separately while unmatched. An update to a response file alone cannot change your review of the timeline.

## Compare reviews

In **Incidents**, open the timeline you both reviewed. Expand **Compare reviews** and choose **Open second plan**. The second file must be a saved Fleet desk plan with the exact same scope, including case. Your roster, priorities and group assignments stay separate. A version 1 plan has no individual judgments.

The summary covers all supplied alerts before filtering. Each alert appears once, even when it belongs to several groups. Use **Comparison result** to narrow the list, or search by engine label, alert ID or reviewer alias.

- **Disagreement** and **Consensus** compare different reviewer aliases on identical alert facts. Matching aliases, ignoring case, appear as **Duplicate judgment** or **Same alias, different judgments**. Aliases cannot verify identity or independent review.
- **Other plan only**, **This plan only** and **Unreviewed** identify alerts with fewer than two matching judgments.
- **Changed facts** means the exact engine label and alert ID still appear, but one or more facts differ. Expand the entry to see which fields changed. **Unmatched** means the engine and ID pair is absent. These extra rows count saved judgments from each plan separately. They never contribute to consensus and cannot be applied to the timeline.

Expand a disagreement or a row reviewed only in the other plan. Choose **Inspect original alert** to see the source in **Individual alerts**. Use **Back to comparison** to return to the same entry. To keep your decision, leave the row unchanged. To record a different decision, enter your own alias, choose a local judgment, select **Review change** and confirm. The desk updates just that judgment in this tab. **Changed here** keeps these edits separate from consensus. Choose **Undo local change** to restore the previous judgment or remove a newly added one.

**Remove comparison** clears the second plan from view and ends undo. Replacing the timeline does the same. Editing an alert directly ends undo for that alert. **Save plan** keeps the current local judgments. It excludes the other plan, comparison results and undo history. Reopening a plan compares its saved choices afresh. Keep the original files if you need a record of the review.

To practice without files, choose **Try an example**, then **Incidents**, **Compare reviews** and **Try review comparison**. In a fresh example, confirm **Compare examples** to add three fictional local judgments. You will see a disagreement, a consensus, a duplicate, one alert reviewed only in the other plan and two unreviewed alerts.

## Check responses

Use **Alert context** to check the supplied timeline. **Inspect candidate alert** opens a row only when the engine and alert ID match exactly and the response is uniquely identified and no earlier than the alert. Use **Back to response** to return to your filter and place in the list. A missing or ambiguous match cannot establish that no action occurred. A match alone cannot establish cause, execution or recovery. Check whether the file or an individual row declares the scope.

An observation has its own reference, the exact reported response identity, two times with explicit zones, an outcome and a control result. The following example describes a fictional print file held out of a print queue. The control in this example is a separate print file that should still reach the queue.

```json
{
  "format": "1sec-observations-v1",
  "scope": "art-studio",
  "observer": "print-room",
  "max_delay_seconds": 120,
  "observations": [
    {
      "reference": "check-0",
      "engine": "studio",
      "response_id": "demo-0",
      "alert_id": "a0000000-0000-4000-8000-000000000011",
      "action": "quarantine_file",
      "reported_at": "2026-12-30T08:06:00Z",
      "observed_at": "2026-12-30T08:07:00Z",
      "observed": "stopped",
      "control": "passed"
    }
  ]
}
```

- Use a unique short label for each reference. The declared observer must differ from the engine it describes.
- Use `stopped`, `continued`, `partial` or `unknown` for the observation. Use `passed`, `failed` or `unknown` for the control. Decide what the control must demonstrate before recording a result.
- The observation window is inclusive from the response time through the declared delay of 1 to 86,400 seconds. Keep the original precision, up to nine fractional digits. The response time, engine, alert ID, response ID and action must agree.
- A repeated response ID on the same engine cannot earn credit. Consistent follow-up observations count once per response. Conflicting outcomes stay disputed. A missing or failed control is inconclusive.
- Comparable dashboard labels are `block_ip`, `drop_connection`, `quarantine_file`, `disable_user` and `kill_process`. Notifications, generic commands, unknown actions, simulations, failed actions and reversals cannot add to the reported-stop count. The desk only reads these labels.
- **Reported stop** means the observer file claims a stop and a passing control for a comparable execution. The desk cannot authenticate the source, prove independence, identify every possible action or show what would otherwise have happened. These counts are unsuitable for calculating prevention or false-positive rates.

## Check service after rollback

In the example, choose **Responses** and **Try rollback example**. Four response rows have a reported reversal. The observer reports normal service for one and impaired service for another. A failed control and a missing observation leave the other two unresolved.

For a separate service observation, use a version 2 file. It keeps the original `observations` list and adds `recoveries`. The example below concerns the same fictional print queue. Normal service means the previously held test item reached the queue again and a separate control still worked.

```json
{
  "format": "1sec-observations-v2",
  "scope": "art-studio",
  "observer": "print-room",
  "max_delay_seconds": 120,
  "observations": [],
  "recoveries": [
    {
      "reference": "service-0",
      "engine": "studio",
      "response_id": "demo-0",
      "alert_id": "a0000000-0000-4000-8000-000000000011",
      "action": "quarantine_file",
      "reported_at": "2026-12-30T08:06:00Z",
      "rollback_at": "2026-12-30T08:11:00Z",
      "observed_at": "2026-12-30T08:12:00Z",
      "observed": "restored",
      "control": "passed"
    }
  ]
}
```

Give each observation a unique reference across both lists. Use `restored`, `impaired` or `unknown` for recovery. The control can be `passed`, `failed` or `unknown`. Only an explicitly reversible, successful execution with a reported rollback and consistent approval fields qualifies. The original action must predate rollback. The export clock must be at or after rollback. The follow-up must be strictly after rollback and no later than the declared delay.

A failed control, ambiguous identity, unclear clock or inconsistent evidence leaves recovery unresolved. Several consistent observations still count once per response. **Reported restored** describes the supplied observer claim. It cannot prove that every affected service recovered. A rolled-back response never counts as a reported stop.

## Keep the plan private

The desk keeps work in memory. It uses no browser storage for reports. A plan is an ordinary, unencrypted JSON file containing scope, engine labels, owner aliases, priorities, reviewer aliases, local judgments, review stages and matching keys. Those keys include event and alert IDs, timestamps, module names, states, advisory references and review metadata. Treat them as sensitive. Plans omit the full input reports, response targets, observer attachments, free-text journal notes and credentials. Closing the workspace removes its imported rows from the page. It cannot delete files downloaded by the browser.

The desk reads version 1 plans. A plan with priorities or individual judgments uses `1sec-desk-v2` so an older reader cannot silently discard those fields. Imported summaries and recovery files stay out of the plan. Keep the original files separately.
