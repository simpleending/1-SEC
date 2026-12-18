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
  version: "0.4.11"
  source_repository: "https://github.com/simpleending/1-sec"
  security_policy: "https://github.com/simpleending/1-sec/blob/main/SECURITY.md"
  env_vars: []
  external_connections: []
---

# 1-SEC read-only advisor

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

## Version and capability scope

Use the installed version and its official signed release notes. For a verified
v0.5.3 archive, the offline console explains setup without contacting a provider.
The local rules and 16 built-in modules do not need AI. Optional local
advisory is distinct from managed Linux/systemd API-key routes. Do not infer
working inference, a consumer sign-in, or Windows credential setup. An
unavailable route does not automatically fall back.

A wheelhouse admission check covers the selected package files, not ordinary
installs. A reader refusal or malformed export cannot replace the previous
report. A portable Rust scanner processes supplied data; native packet
capture is separate. A count, alert, policy decision or executed action does
not alone establish an installed Fleet enrollment or an independently
observed application effect.

## Release verification for human operators

Use the exact published release, not a draft or an unversioned asset. The
[official v0.4.37 release](https://github.com/simpleending/1-sec/releases/tag/v0.4.37)
and [its signed-checksum guide](https://github.com/simpleending/1-sec/blob/514751ef27b5e1057a44c975ec1e2dd5053e0207/docs/agents.md#stop-for-the-owner-before-downloading-or-changing-anything)
are examples for that version only. For a different published version use
that version's official release instructions.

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
