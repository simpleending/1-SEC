# Fleet desk

Fleet desk is a local review workspace in the 0.7.2 development source. Open [index.html](index.html) in a recent browser and select **Try an example**. The fictional print studio has four expected engines. One is missing, one is overdue, and one module has changed. No service, hosted account, package install or connection to an engine is required.

To serve it internally, keep this directory together on a trusted static site. Serve the HTML, JavaScript and CSS as their normal file types. The page needs its own scripts and stylesheet. It has no external assets, upload endpoint or background refresh. Never put private plans, exports or credentials in the served directory.

This is a single-user workspace. It cannot enroll devices, sync assignments, manage access, apply a policy or change an alert on an engine. It does not restore the retired engine browser interface.

## Start a review

1. Enter a **Review scope**. Keep one organization or tenant per workspace. Use 1 to 48 letters, digits, dots, underscores or hyphens, starting with a letter or digit. Use the same spelling across files. Avoid placeholder names such as `unknown`.
2. In **Engines**, enter expected engine labels and owner aliases, or open a detailed input report and add the expected labels it provides. An imported report leaves your roster unchanged until you choose to add labels.
3. In **Incidents**, open a timeline for that scope. Expand a group, assign an alias, choose a stage and save the review. Use **Distributed advisories** to see findings without a group, including application reports of a flagged request being allowed.
4. In **Responses**, open a dashboard export and, when available, a separate observer file. Return to **Incidents** to inspect exact matches for a particular alert.
5. Choose **Save plan**, and verify the download before closing. **Open a plan** restores assignments. Reopen the source files to see the matching reports again.

The example uses the same readers as imported data. It cannot be saved as a real plan or combined with private files.

## Choose files

Use one UTF-8 JSON object per file, up to 16 MiB. A valid replacement supersedes the previous input of that kind. If the desk rejects a file, the previous input stays in view. Check the feedback before relying on an older display.

| View | Source | Interpretation |
| --- | --- | --- |
| Engines | Detailed [input report](../module-status-meaning.md#compare-two-saved-periods) from `1sec status --inputs-stdin --format json` | Up to 32 engine labels, each with all 16 built-ins. The summary from `--by-module` omits engine labels. |
| Incidents | [Alert timeline](../security-updates/2026-12-29-v0.7.2-alert-timeline.md) from `1sec correlator timeline --json` | One scope. At most 32 sources, 4,096 alerts and 16,384 group memberships. Raw alert pages and dashboard history have different formats. |
| Responses | **Response activity** → **JSON** | Up to 8,192 response rows. Check the account, time window and active filters. The dashboard export can omit scope. |
| Observations | A separate `1sec-observations-v1` file | Up to 8,192 observations from one declared observer. This is a file format for the desk. The desk does not obtain the evidence. |

Keep names consistent. The roster compares case-insensitively to match the input report. Links from an incident to engine owners and responses require exact spelling. A shared label by itself cannot identify a person, device or tenant.

## Read the roster

**Needs review only** includes missing, unassigned or unexpected engines, uncertain or overdue snapshots, and modules with unavailable, ambiguous, empty, disabled or incomplete input. Expand a row to check a mark without relying on color. A reported receipt cannot establish that a handler completed or that a request was stopped.

**Changed engines only** is available for two-period reports. It includes arrivals, new absences, changes in snapshot timeliness and changes in module state or timing. The file's expected list determines comparison eligibility. The workspace roster determines the expected count at the top of the page.

A reused snapshot can become overdue. Only two ordered snapshots with usable clocks support a module comparison. A report with zero module changes is different from one with no comparison. Sample counts can reset and are never used to infer a restart or a change in state here. All ages are fixed at export.

## Check an incident

An event group requires the same event reference on different engines in the supplied timeline, within a 15-minute window. Shared IDs and source clocks are reported claims. Confirm the scope and context before deciding whether the events belong together. One alert can appear in several groups.

The desk checks same-engine advisory links against the referenced rows and the links back. A missing row stays unresolved. Address counts belong to individual advisories and may overlap. The desk never adds them across engines.

A review attaches to the scope, event reference and exact member facts. A change in membership, alert status, priority, linked review, observation flag or advisory facts can reopen the group. The prior assignment stays in the plan and is counted separately while unmatched. An update to a response file alone cannot change your review of the timeline.

## Check responses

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

## Keep the plan private

The desk keeps work in memory. It uses no browser storage for reports. A plan is an ordinary, unencrypted JSON file containing scope, engine labels, owner aliases, review stages and matching keys. Those keys include event and alert IDs, timestamps, module names, states, advisory references and review metadata. Treat them as sensitive. Plans omit the full input reports, response targets, observer attachments, free-text journal notes and credentials. Closing the workspace removes its imported rows from the page. It cannot delete files downloaded by the browser.
