# Security boundary for the 1-SEC agent wrapper

The [project's security policy](https://github.com/simpleending/1-sec/blob/main/SECURITY.md)
describes the official private reporting channel. This wrapper does not send
reports or collect credentials, machine identifiers, raw logs or other
operational records.

## What ships in the wrapper

The agent package is documentation only. It consists of this file, the
[skill entry](SKILL.md) and its three Markdown references:
[configuration concepts](references/config-reference.md),
[operator evidence](references/operations-runbook.md) and the
[VPS preflight](references/vps-agent-guide.md). Repository operator
helpers and tests are not part of this package. Export only the five
named documents, not the repository directory as a whole. This content
does not replace the host's access controls.

## Release provenance and state

The [official source](https://github.com/simpleending/1-sec) identifies
the project. The [versioned release](https://github.com/simpleending/1-sec/releases/tag/v0.4.37)
and [signed-checksum guide](https://github.com/simpleending/1-sec/blob/514751ef27b5e1057a44c975ec1e2dd5053e0207/docs/agents.md#stop-for-the-owner-before-downloading-or-changing-anything)
show the verification path for v0.4.37. For another published version,
follow that version's official instructions. A human operator verifies
the release-workflow identity and signed manifest before trusting the
artifact hash. A missing or mismatched signature is not acceptable.

Planning leaves existing configuration, private state, logs and evidence
unchanged. The wrapper has no installation, update, response, service
management or removal functions and exposes no substitute for them.
