---
name: 1sec-security
description: >
  Install, configure, and manage 1-SEC — an open-source, all-in-one
  cybersecurity platform (16 modules, single binary) on Linux servers and
  VPS instances. Use when the user asks to secure a server, install security
  monitoring, set up intrusion detection, harden a VPS, protect an AI agent
  host, or deploy endpoint defense. Covers installation, setup, enforcement
  presets, module configuration, alert management, and ongoing security
  operations.
license: AGPL-3.0
compatibility: >
  Requires Linux (amd64 or arm64) with curl or wget and sudo/root for full
  enforcement (iptables, process kill). All 16 detection modules run without
  any API key. Optional env vars: GEMINI_API_KEY for AI-powered correlation,
  ONESEC_API_KEY to secure the REST endpoint, ONESEC_WEBHOOK_URL for alert
  notifications.
metadata:
  author: simpleending
  version: "0.4.11"
  source_repository: "https://github.com/simpleending/1-sec"
  security_policy: "https://github.com/simpleending/1-sec/blob/main/SECURITY.md"
  env_vars:
    - name: GEMINI_API_KEY
      required: false
      purpose: "Enables AI-powered cross-module threat correlation via Gemini API"
    - name: ONESEC_API_KEY
      required: false
      purpose: "API key to secure the 1-SEC REST endpoint"
    - name: ONESEC_WEBHOOK_URL
      required: false
      purpose: "Webhook URL for alert notifications (Slack, Discord, Telegram, etc.)"
  external_connections:
    - domain: "1-sec.dev"
      purpose: "Serves the install script (install.sh) and binary redirects to GitHub Releases"
      data_sent: "OS, architecture (detected locally by install script)"
      required: false
      enabled_by: "Only if user runs the quick-install; manual install path avoids this entirely"
    - domain: "github.com / objects.githubusercontent.com"
      purpose: "Download binary releases and checksums.txt for manual installation"
      data_sent: "Standard HTTPS request headers"
      required: false
      enabled_by: "Manual install path (recommended)"
    - domain: "api.1-sec.dev"
      purpose: "Cloud control plane for centralized multi-host management"
      data_sent: "Alert metadata, host identifier (only if cloud.enabled: true in config)"
      required: false
      enabled_by: "cloud.enabled: true in 1sec.yaml (opt-in, disabled by default)"
    - domain: "user-configured"
      purpose: "Webhook alert notifications (Slack, Discord, Telegram, PagerDuty, Teams)"
      data_sent: "Alert metadata as configured by user"
      required: false
      enabled_by: "webhook_urls set in 1sec.yaml or via CLI"
    - domain: "generativelanguage.googleapis.com"
      purpose: "Gemini API for AI-powered cross-module threat correlation"
      data_sent: "Anonymized alert metadata for correlation"
      required: false
      enabled_by: "GEMINI_API_KEY environment variable"
---

# 1-SEC Security Platform — Agent Skill

Use this skill to assess and plan **1-SEC** setup and operations. Follow the
owner's authorization for each file change, installation, or deployment.

> **Trust Statement:** Only install this skill if you trust the source.
> 1-SEC is open-source (AGPL-3.0) and available at
> https://github.com/simpleending/1-sec. Review the code, checksums, and
> SECURITY.md before deploying to production systems.

## Security & Privacy

**What leaves this machine:**
- Alert metadata — only if you configure webhooks or enable the cloud API (both opt-in)
- Anonymized alert context — only if `GEMINI_API_KEY` is set (opt-in)

**What stays local:**
- All system logs, network traffic, and detection data are processed on-host
- No telemetry is collected or transmitted by default
- Config files and agent state remain on disk at `~/.1sec/`

**Privileges used:**
- `iptables`/`nftables`: only when enforcement preset is active (opt-in)
- `kill_process`: only when enforcement preset is active (opt-in)
- `quarantine_file`: only when enforcement preset is active (opt-in)
- All enforcement is disabled by default (`dry_run: true`, `safe` preset)

**External Endpoints**

| Domain | Purpose | Data Sent | Required | Enabled By |
|--------|---------|-----------|----------|------------|
| `1-sec.dev` | Serves install.sh redirect to GitHub Releases | OS/arch from install script | No | Quick-install only |
| `github.com` | Binary release downloads + `checksums.txt` | Standard HTTP headers | No | Manual install |
| `api.1-sec.dev` | Cloud control plane (centralized management) | Alert metadata, host ID | No | `cloud.enabled: true` in config |
| User-configured | Webhook alerts (Slack, Discord, Telegram, etc.) | Alert payload | No | `webhook_urls` in config |
| `generativelanguage.googleapis.com` | Gemini AI correlation | Anonymized alert context | No | `GEMINI_API_KEY` env var |

## When to Use This Skill

- User asks to "secure this server" or "install security monitoring"
- User wants intrusion detection, WAF, LLM firewall, or ransomware protection
- User is deploying an AI agent (OpenClaw, Manus, etc.) on a VPS
- User needs to harden a Linux server or VPS
- User mentions 1-SEC, 1sec, or "one sec" in a security context

## Installation and first-run setup

Use the [stable setup and archive guide](docs/agents.md) for version and platform selection. Older releases have different preset behavior; follow their own documentation.

Use the [1-SEC documentation](https://1-sec.dev/docs) and the
[exact official release](https://github.com/simpleending/1-sec/releases).
Identify the installed version and operating system before advising any
change. Verify the versioned artifact and signed checksum manifest.
Don't run a download, installation, or config change until the owner
explicitly approves that step. Never pipe a download to a shell or collect a
key in chat.

The [maintained setup workflow](1sec-security/SKILL.md#agent-safe-setup)
covers both existing installations and first runs. With a verified binary,
`1sec --version`, `1sec help setup` and `1sec help doctor` are static
information. If setup help declares `rules-only-v1`, the safe plan and
the separately authorized first-run command are:

```bash
# No settings, keys, files or ports are checked or changed.
1sec setup --plan
1sec doctor --plan

# Only after the owner approves a new file at an unused local path.
1sec setup --rules-only --config ./new-rules.yaml
```

The draft is dry-run and has model analysis off. It does not start the
engine, copy or change current settings, or connect an AI provider or an
external agent. On an older binary, stop at help; do not fall back to
noninteractive setup or the older preset command. Starting or changing
enforcement needs a separate owner decision.

## Enforcement Presets

Review the default Safe/dry-run behavior and the
[preset guidance](1sec-security/SKILL.md#enforcement-presets).

```bash
# Preview without reading or changing config.
1sec enforce preset balanced --show

# On the new bundle only, after approval of an unused local path.
1sec enforce preset balanced --config ./balanced-dry-run.yaml
```

The second command is a policy fragment, not an in-place apply or migration.
Review and roll out any changes separately.

## Optional model analysis

The rule-based modules do not need model credentials. Legacy Gemini setup
is distinct from any protected provider-key setup in a future release.
Do not place a key in a terminal command or ask an agent to export, print,
or copy it. An owner should follow the documentation for the exact installed
version. A provider is not an external agent observer.

## Essential Commands

```bash
1sec up                        # Start engine (all 16 modules)
1sec status                    # Engine status
1sec alerts                    # Recent alerts
1sec alerts --severity HIGH    # Filter by severity
1sec modules                   # List all modules
1sec dashboard                 # Real-time TUI dashboard
1sec check                     # Pre-flight diagnostics
1sec doctor --plan             # No-effect explanation of local diagnostics
1sec stop                      # Graceful shutdown
```

## The 16 Modules

| # | Module | Covers |
|---|--------|--------|
| 1 | Network Guardian | DDoS, rate limiting, IP reputation, C2 beaconing, port scans |
| 2 | API Fortress | BOLA, schema validation, shadow API discovery |
| 3 | IoT & OT Shield | Device fingerprinting, protocol anomaly, firmware integrity |
| 4 | Injection Shield | SQLi, XSS, SSRF, command injection, template injection |
| 5 | Supply Chain Sentinel | SBOM, typosquatting, dependency confusion, CI/CD |
| 6 | Ransomware Interceptor | Encryption detection, canary files, wiper detection |
| 7 | Auth Fortress | Brute force, credential stuffing, MFA fatigue, AitM |
| 8 | Deepfake Shield | Audio forensics, AI phishing, BEC detection |
| 9 | Identity Fabric | Synthetic identity, privilege escalation |
| 10 | LLM Firewall | 65+ prompt injection patterns, jailbreak detection, multimodal scanning |
| 11 | AI Agent Containment | Action sandboxing, scope escalation, OWASP Agentic Top 10 |
| 12 | Data Poisoning Guard | Training data integrity, RAG pipeline validation |
| 13 | Quantum-Ready Crypto | Crypto inventory, PQC readiness, TLS auditing |
| 14 | Runtime Watcher | FIM, container escape, LOLBin, memory injection |
| 15 | Cloud Posture Manager | Config drift, misconfiguration, secrets sprawl |
| 16 | AI Analysis Engine | Two-tier Gemini pipeline for correlation |

## Additional References

- `1sec-security/references/operations-runbook.md` — Day-to-day operations
- `1sec-security/references/config-reference.md` — Full configuration reference
- `1sec-security/references/vps-agent-guide.md` — VPS agent deployment guide
- `1sec-security/scripts/install-and-configure.sh` — New-file-only wrapper for a verified rules-only-compatible binary
