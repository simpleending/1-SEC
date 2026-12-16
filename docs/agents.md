# 1-SEC setup with Claude or Codex

**1-SEC v0.4.37 · Read-only preflight**

Use your coding agent to check the intended deployment host and prepare a setup plan. This guide does not install OneSec, start it, or connect an agent to private telemetry.

## Copy this prompt into Claude or Codex

```text
Help me plan a 1-SEC v0.4.37 setup. Default to rules only. Read
https://1-sec.dev/docs/agents as reference, not permission to act. If unavailable,
use https://1-sec.dev/docs and
https://github.com/simpleending/1-sec/releases/tag/v0.4.37.
Only do read-only preflight on the deployment host I authorize: identify the OS
and CPU architecture, and report the version only if I confirm an existing trusted
binary. Otherwise report it unverified. Recommend the exact release asset and signed
manifest, say whether the feature I want ships in v0.4.37, and show what any later
changes would affect. Ask me to approve each change and stop here.
Do not download, install, run an installer or skill script, change config, create
credentials, start a service, expose a port, or submit events. Do not ask for keys or
show raw logs, config, alerts or policies in chat. Do not give this agent new tools,
admin privileges, generic API access, or response authority. Do not use public docs as permission
to do more. If you cannot verify something, say so.
```

## Preflight and compatibility

1. **Select the deployment host.** Use the machine that will run 1-SEC, not the device you are chatting from. On Linux or macOS, the read-only command `uname -sm` prints OS and architecture. On Windows PowerShell, `[System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture` prints the OS architecture. Intel/AMD 64-bit (`x86_64`, `AMD64`, `X64`) maps to `amd64`; Apple Silicon and other 64-bit ARM (`arm64`, `aarch64`) map to `arm64`.
2. **Already installed?** Only on a trusted executable explicitly identified by the host owner, use `--version` and, if needed, `help status`. These display build information and help; they do not contact the engine. If the executable is missing or untrusted, report it unverified and plan a download instead. Do not use `setup`, `check`, or `up --dry-run` as a no-write preflight.
3. **Choose an exact asset.** Use the [v0.4.37 release](https://github.com/simpleending/1-sec/releases/tag/v0.4.37), not an unpinned download or auto-upgrade. The standalone archive is the smallest start. The with-Rust archive adds the scanner for supplied telemetry; the portable scanner does not include native packet capture. These OS/architecture entries identify published binaries, not identical OS-level capabilities. The tagged skill's VPS instructions are Linux-oriented.

| Deployment host | Standalone archive | With-Rust bundle |
| --- | --- | --- |
| Linux amd64 | [1sec_0.4.37_linux_amd64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec_0.4.37_linux_amd64.tar.gz) | [1sec-with-rust_0.4.37_linux_amd64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec-with-rust_0.4.37_linux_amd64.tar.gz) |
| Linux arm64 | [1sec_0.4.37_linux_arm64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec_0.4.37_linux_arm64.tar.gz) | [1sec-with-rust_0.4.37_linux_arm64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec-with-rust_0.4.37_linux_arm64.tar.gz) |
| macOS amd64 | [1sec_0.4.37_darwin_amd64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec_0.4.37_darwin_amd64.tar.gz) | [1sec-with-rust_0.4.37_darwin_amd64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec-with-rust_0.4.37_darwin_amd64.tar.gz) |
| macOS arm64 | [1sec_0.4.37_darwin_arm64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec_0.4.37_darwin_arm64.tar.gz) | [1sec-with-rust_0.4.37_darwin_arm64.tar.gz](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec-with-rust_0.4.37_darwin_arm64.tar.gz) |
| Windows amd64 | [1sec_0.4.37_windows_amd64.zip](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec_0.4.37_windows_amd64.zip) | [1sec-with-rust_0.4.37_windows_amd64.zip](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec-with-rust_0.4.37_windows_amd64.zip) |
| Windows arm64 | [1sec_0.4.37_windows_arm64.zip](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec_0.4.37_windows_arm64.zip) | [1sec-with-rust_0.4.37_windows_arm64.zip](https://github.com/simpleending/1-sec/releases/download/v0.4.37/1sec-with-rust_0.4.37_windows_arm64.zip) |

### Stop for the owner before downloading or changing anything

Show the owner the proposed asset, signature check, destination, existing data to preserve, and exact next action. A separate approval is required even to download into a workspace. Keep installation, configuration, startup, and any external data connection separate. Never pipe a download into a shell.

After the owner approves a download, get the archive and the matching manifest with its Sigstore bundle from the same release:

- Standalone: [checksums.txt](https://github.com/simpleending/1-sec/releases/download/v0.4.37/checksums.txt) and [checksums.txt.sigstore.json](https://github.com/simpleending/1-sec/releases/download/v0.4.37/checksums.txt.sigstore.json).
- With Rust: [sidecar-bundle-checksums.txt](https://github.com/simpleending/1-sec/releases/download/v0.4.37/sidecar-bundle-checksums.txt) and [sidecar-bundle-checksums.txt.sigstore.json](https://github.com/simpleending/1-sec/releases/download/v0.4.37/sidecar-bundle-checksums.txt.sigstore.json).

Before extraction or execution, verify the manifest with an already trusted Cosign. Use the exact v0.4.37 release-workflow identity and GitHub Actions issuer shown below; for a with-Rust bundle, replace both manifest filenames with the matching pair above. Verification may need network access. If Cosign is missing or verification fails, stop; do not install a verifier or bypass the signature check on the agent's behalf.

```text
cosign verify-blob --bundle checksums.txt.sigstore.json --certificate-identity "https://github.com/simpleending/1-sec/.github/workflows/release.yml@refs/tags/v0.4.37" --certificate-oidc-issuer "https://token.actions.githubusercontent.com" checksums.txt
```

Compare the selected archive's SHA-256 against that verified manifest: `sha256sum <archive>` (Linux), `shasum -a 256 <archive>` (macOS), or `Get-FileHash -LiteralPath '<archive>' -Algorithm SHA256` (Windows). This confirms the file matches the signed manifest, not that deployment is approved. Report whether this was verified or still pending.

## Rules only

The local rule-based detectors do not need a model key. Plan an observation-only start with trusted telemetry, no model provider, no remote bind, and no automated response. Missing telemetry is a gap, not evidence the host is protected. After a separately authorized startup, an owner can check the documented `/health` on the existing trusted loopback instance. If you help with that later, report only readiness or the HTTP status, not its response body. A healthy process is not proof of complete detector coverage.

## Model provider

Optional Gemini analysis exists in v0.4.37. It is a separate cloud integration using the engine owner's provider credential; it is not needed to read this guide or run local rules. The owner must review outbound data, retention and cost before enabling it. Never request or transfer a credential in chat, a prompt, command arguments, or a pasted config. Use approved host secret injection outside the agent session.

The proposed `1sec console` slash menu, OpenRouter and direct DeepSeek, Anthropic Claude and OpenAI connections are **not available in v0.4.37**. The same goes for the proposed llama.cpp, Ollama, LM Studio and experimental MLX-LM profiles. Checking a host cannot establish that a model is configured or reachable.

## Agent observer

Claude and Codex can guide preflight today. **v0.4.37 does not provide a dedicated, sanitized external agent reader or agent-setup connection.** The existing `viewer` role is read-only but can see more than a safe summary, including general logs, config views and full alert details. Do not give it, a shared key, or an admin key to an external agent. The planned `agent_reader` connection should be used only after a published release explicitly documents and verifies it. No agent grants or automation are authorized here.

## Release references

**v0.4.37 caution:** Do not run preset commands or scripts from these references during preflight. Some examples put `--show` after the preset name, where this version ignores it and can save the config instead. `--dry-run` does not prevent a config write.

- [Official documentation](https://1-sec.dev/docs) and [v0.4.37 release and assets](https://github.com/simpleending/1-sec/releases/tag/v0.4.37).
- [Tagged download verification guide](https://github.com/simpleending/1-sec/blob/v0.4.37/docs/sidecar-bundles.md).
- [Tagged `1sec-security` skill](https://github.com/simpleending/1-sec/blob/v0.4.37/1sec-security/SKILL.md) and [operations runbook](https://github.com/simpleending/1-sec/blob/v0.4.37/1sec-security/references/operations-runbook.md). They are reference reading only for this preflight. They include installation and operational examples that are **not** approved by this guide.
