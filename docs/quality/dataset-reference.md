# Local dataset revision references

For a producer that already supplies observation-only dataset reports to this engine, an operator can configure an exact reference. The ordinary input counter continues to describe the quality of each supplied receipt. The optional inventory in local module status answers a different question: **how many configured dataset revisions currently match producer-reported metadata?** A match is not evidence that a model was trained on the dataset, that a signer is authentic, that a refresh was approved, or that a working backup exists.

Disabled by default. In your private engine configuration:

```yaml
modules:
  data_poisoning:
    enabled: true
    settings:
      dataset_expectations:
        calendar-sample:
          source: sample-producer
          lineage_id: calendar-rev-4
          hash: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

Use a private config file and nonsecret machine labels only. The example digest is a placeholder. Each dataset, source and lineage label must be 1–128 ASCII letters, digits, dots, hyphens or underscores (not "." or ".."); "external" is not a specific source. The hash must be `sha256:` and 64 lowercase hex digits. Provide exactly these three fields per dataset and 1–4,096 configured datasets, or omit the option altogether. Empty and malformed tables are rejected by config preflight and by module startup. Reload/activate the file using the ordinary local configuration workflow.

Only an already supplied observation-only dataset event with the configured dataset ID and named source is eligible. The event's source label and its `details.source` must agree. The profile supports only unscoped nonsensor reports. A tenant, host, workload or sensor hint, including an empty one, cannot update its slots; anonymous HTTP defaults do not qualify. Friendly labels are not authenticated identities. The syntax cannot guarantee a label is nonsecret: never put account names, tokens or personal data in it. The event must supply its observation time, lineage ID, hash and valid nonnegative record count. Do not broaden privileges to use this feature.

- A fresh, well-formed report is compared to the configured lineage and digest. Equal means **reported match**; a different well-formed value means **different**. Neither approves an update. A report by a different source cannot change this dataset's slot.
- A missing or malformed eligible receipt, equal-time disagreement about the comparison outcome, or expired evidence does not establish a match. Older reports cannot replace newer ones. An old slot counts as unknown; stale is a subset of unknown. Only a newer comparable report can clear a same-time conflict. No feed import, verification, restore or automatic action is performed.
- The existing local API and terminal module summary expose aggregate counts only. Reads of config and module information omit this private reference table, including both CLI output formats and `config --show-secrets`. The operator's actual on-disk YAML still contains the configured values; the display output is **not** a backup to replace that file. No new Fleet field, model/provider call, subscription or account is involved.

The ordinary config setter can intentionally update this subtree on disk, but its result and errors do not echo private dataset paths or values. Shell commands can still appear in your own shell history; edit the private YAML directly to avoid putting identifiers in command arguments. Use direct YAML for literal labels containing dots.

When editing this private reference with a selected named profile, the CLI requires the named regular configuration file under the user profile directory. It refuses a missing, invalid or redirected named profile without writing a fallback or printing the name, config path, key or value. Explicit config paths without any named profile retain their existing meaning.
