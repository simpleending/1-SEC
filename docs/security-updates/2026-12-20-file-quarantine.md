# File quarantine in new 1-SEC drafts

Private 0.6.0 candidate, 20 December 2026

A high score alone cannot tell you whether a file can safely move. The local candidate gives the operator a choice when generating a configuration. Each draft still starts with global dry run enabled. Existing configurations, including those that use a preset name without expanded rules, keep their earlier behavior.

## Choose a policy

| Choice | What the gate decides if a matching rule becomes active |
| --- | --- |
| `review` (default) | Hold eligible file moves for an operator. |
| `auto-critical` | Allow an eligible critical action through the gate. Hold eligible lower levels. |
| `auto-high` | Allow eligible high and critical actions through the gate. Hold eligible lower levels. |

A held request can expire without moving a file. A gate decision never confirms a move. Module and rule minimums still apply. Balanced starts file quarantine at critical, so choosing auto-high does not add high events to that preset. Strict and vps-agent have medium file rules. A medium action in either still needs review with either automatic threshold. Safe and lax have no file quarantine rule and reject an explicit quarantine option.

Preview a choice without writing a file.

```text
1sec enforce preset strict --quarantine auto-critical --show --format json
```

To compare drafts, select unused local paths. Each command creates a new file and leaves the service stopped if it was stopped.

```text
1sec setup --rules-only --preset strict --quarantine auto-critical --config ./rules-review.yaml
1sec enforce preset vps-agent --quarantine review --config ./vps-review.yaml
```

The generated approval list contains only `quarantine_file`. Other responses, including process and account controls, retain their own preset behavior. The threshold in the existing configuration format applies to every action in the approval list. Reassess it before editing that list. A separately specified per-rule skip can also override review in custom configurations. Check the effective settings of previously installed agents, especially vps-agent.

## Verification boundary

The local checks generated both kinds of drafts and compared approval decisions at medium, high and critical severity. They did not run host controls. Dry-run records describe planned actions. A model recommendation or a dashboard notification does not grant permission. Keep early rollouts in observation mode until you can verify the source, the specific local file and its owner, the allowed directory, retention, and restoration. Preserve the original action receipt. Record a separate verified outcome after a reversal.

This change does not add a new detector, a file identity check, automatic restoration or a guarantee of prevention against any named framework. For related defensive guidance, see [Microsoft's November 25 assessment](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).
