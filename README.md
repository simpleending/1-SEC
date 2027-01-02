<div align="center">
  <img src="https://1-sec.dev/optic/share.jpg" alt="1-SEC — One binary. 16 modules. Open-source threat detection." width="100%">

  <h1>🛡️ 1-SEC</h1>
  <p><strong>One engine. 16 built-in modules.</strong></p>
  <p><a href="https://github.com/simpleending/1-SEC/releases/tag/v0.7.2"><strong>Download v0.7.2</strong></a> &middot; <a href="docs/security-updates/2027-01-02-v0.7.2.md">Release notes</a> &middot; <a href="#where-to-start">What it can do</a></p>
  <p>Choose the standalone executable or the bundle with the optional Rust scanner.<br/>
  Connect telemetry for local detection and configurable response across security layers.</p>

  <p>
    <a href="https://github.com/simpleending/1-sec/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-AGPL%20v3-blue.svg?style=flat-square" alt="License"></a>
    <a href="https://golang.org/"><img src="https://img.shields.io/github/go-mod/go-version/simpleending/1-sec?style=flat-square&color=blue" alt="Go Version"></a>
    <a href="https://github.com/simpleending/1-sec/releases"><img src="https://img.shields.io/github/v/release/simpleending/1-sec?style=flat-square&color=orange" alt="Release"></a>
  </p>

  <p>
    <a href="https://1-sec.dev">Website</a> ·
    <a href="https://1-sec.dev/docs">Docs</a> ·
    <a href="https://1-sec.dev/docs/agent-setup">Agent setup</a> &middot;
    <a href="https://1-sec.dev/pricing">Enterprise</a> ·
    <a href="https://1-sec.dev/dashboard">Dashboard</a>
  </p>
</div>

---

## What is 1-SEC?

1-SEC is an open-source security engine for servers and applications. Its 16 built-in modules analyze the events and files you supply. A shared correlator connects related alerts. Local rules run without a cloud account or an AI provider.

Start with the [terminal dashboard](https://1-sec.dev/docs/dashboards#terminal) for one engine. For multiple instances, [hosted Fleet](#cloud-dashboard--ai-proenterprise) shows the reports they share. A quiet dashboard can also mean that an input is missing. [Check what each status means](docs/module-status-meaning.md) before drawing conclusions.

| Package | What you get |
| --- | --- |
| [Standalone](docs/standalone-package.md) | One executable with all 16 modules and an embedded message broker. The defaults require no separate language runtime, broker or database. |
| [Rust bundle](docs/sidecar-bundles.md) | The same engine plus a second executable for pattern matching on supplied data. Portable bundles omit native packet capture. |

Both packages depend on the inputs you connect. Prevention also requires appropriate privileges and a configured response or an integration that enforces the decision. See the [native package checks](docs/release-draft-verification.md#native-archive-checks) for the evidence required on each platform.

## Quick Start

1. Choose the [v0.7.2 download](https://github.com/simpleending/1-sec/releases/tag/v0.7.2) for your platform. Check the [signed manifest and archive checksum](https://github.com/simpleending/1-sec/blob/v0.7.2/docs/agents.md#preflight-and-compatibility) before extracting it. Keep the archive's companion files together.
2. Check the verified executable with `1sec version` and [`1sec self-test`](docs/security-updates/2026-12-20-offline-self-test.md). The self-test checks module startup and sample delivery. It cannot measure detection accuracy on your server.
3. Use `1sec setup --plan` to preview a local setup or `1sec console` to browse commands offline. See [installation options](#installation-options) and [connect your systems](docs/connect-your-systems.md) when you are ready to supply data.

**Planning with Claude or Codex?** Open the [agent setup guide](https://1-sec.dev/docs/agent-setup) to copy a read-only prompt and look up the expected archive for your host. Prefer plain text? The [Markdown instructions](https://1-sec.dev/docs/agents) include the verification procedure. The [advisor skill](1sec-security/SKILL.md) prepares a text plan from information you provide. Keep credentials and logs out of the conversation.

## What’s new in v0.7.2

The largest release of 1-SEC so far. It checks computers, clusters, cloud accounts, code, AI models and mail with one command each. It reads far more logs, watches programs through the Linux kernel, can stand in front of a website or an AI assistant, and helps after an attack. Almost everything new is off until you choose it. Read the [release notes](docs/security-updates/2027-01-02-v0.7.2.md), the [full change list](CHANGELOG.md#v072) or the [release post](https://1-sec.dev/blog/1-sec-v0-7-2-whats-new).

### Upgrade checklist

- **Coming from v0.7.1?** Read [Before you upgrade](docs/security-updates/2027-01-02-v0.7.2.md#before-you-upgrade), then run [`1sec update`](#updating-from-v071-onward). Service restarts stay under your control.
- **Coming from v0.7.0 or older?** Upgrade manually once. Review [upgrade and rollback](docs/security-updates/2027-01-02-v0.7.2.md#upgrade-and-rollback) for your installation type.
- **Checking a device?** Read the [inventory support table](docs/exposure-inventory.md#local-inventory-support). A missing report leaves its status unknown.

## Where to start

The local tools work without a paid Fleet account.

| Question | Where to start |
| --- | --- |
| Are the security settings of this computer sound? | [Check them read-only](docs/host-check.md) with `1sec check --host`. A setting that cannot be read is unknown, not a pass. |
| Are my deployment files and my Kubernetes cluster set up safely? | [Check them](docs/deployment-check.md) with `1sec check --files` or `1sec check --cluster`. What cannot be read is unknown, not a pass. |
| Is my GitHub repository set up safely? | `1sec check --github owner/name` [reads its settings](docs/deployment-check.md#check-a-github-repository) and names risky ones. |
| Is this downloaded AI model safe to open? | [Look inside without running it](docs/optional-checks.md#check-model-files-and-training-data) with `1sec scan model`. Code hidden in the weights themselves cannot be seen. |
| What may my AI assistants do? | List them with `1sec check --ai-tools`, then [watch, limit or pause them](docs/ai-agents.md), or be asked about single calls. Only calls that go through the hook or the gateway are seen. |
| Can my AI assistant read the alerts? | `1sec mcp` [lets it read](docs/ai-agents.md#let-an-assistant-read-1-sec) alerts and incidents. It cannot change anything. Your assistant may send the answers to its provider. |
| Can my app ask about a chat before it passes it on? | [Yes](docs/chat-check.md), from your own code or through LiteLLM. It is off by default and only observes until you choose otherwise. |
| Is this mail or picture honest? | `1sec check mail` [reads stored mail](docs/connect-your-systems.md#read-mail-from-a-folder) and checks sender, links and attachments. `1sec check media` shows when a file is marked as made by AI. No mark does not mean real. |
| Are there holes or passwords in my project? | `1sec scan project`, `scan secrets` and `scan image` [check lock files, Git history and saved container images](docs/project-scan.md) without a server. |
| Can I quiet one false alarm? | `1sec alerts ignore ID --for 30d --reason "..."` stops its messages and responses, and [ends by itself](docs/connect-your-systems.md#keep-a-known-false-alarm-quiet). The alerts are still saved. |
| What belongs to one attack? | `1sec incidents` [keeps an attack chain and what follows together](docs/connect-your-systems.md#follow-an-attack-chain-as-one-incident). |
| Can it read my firewall and network logs? | [Yes](docs/network-logs.md): UFW, iptables, nftables, pfSense, OPNsense, FortiGate, Cisco ASA, Suricata, Zeek, NetFlow, IPFIX and AWS VPC flow logs. |
| Does it see who tries passwords at my database or mail server? | [Yes](docs/connect-your-systems.md#sign-ins-of-databases-mail-vpn-and-ftp-servers), from the logs of PostgreSQL, MySQL, MariaDB, Dovecot, Postfix, OpenVPN and FTP servers, also when they run in [Docker containers](docs/connect-your-systems.md#logs-of-docker-containers). |
| Can it watch a plant or building network? | [Yes](docs/optional-checks.md#keep-a-list-of-your-devices-and-who-talks-to-them), through Suricata or Zeek. It keeps a device list, learns who talks to your controllers and checks written values against your limits. It reports and does not stop an order. |
| Can it start with the computer? | [Yes](docs/service.md), on Linux with systemd, macOS and Windows. `1sec service install --dry-run` shows every step first. The normal Linux service has few rights and sees less; [`--full`](docs/service.md#a-linux-service-that-can-see-and-stop) makes one that can see the whole computer and stop a program. On Windows, `--full` turns on [records of every program start](docs/service.md#windows-every-program-start), so that very short programs are seen too. |
| Does it watch sign-ins at Okta, Entra or Keycloak? | [Yes](docs/identity.md), once you give it read access. It reports removed second factors and unused accounts and, if you switch it on, sign-ins from a new country with a new device. It is not a login page. |
| Can it check web requests before my application sees them? | [Yes, through your proxy](docs/web-and-api.md): nginx, Caddy, Traefik or Envoy ask 1-SEC. It only reports until you choose what to refuse. `1sec api list` shows the routes of your application. |
| What can I show for PCI DSS, HIPAA, SOC 2, NIST CSF or ISO 27001? | `1sec compliance --framework pci` lists [supporting evidence per requirement](docs/host-check.md#see-supporting-evidence-for-a-framework). It is not proof of compliance. |
| Can I use my own detection rules? | Put [Sigma rules](docs/optional-checks.md#use-your-own-detection-rules) in a folder and test them with `1sec rules check`. Fields that 1-SEC does not supply are named, not ignored. |
| Is a known malicious file on this computer? | Runtime Watcher can compare started programs and watched folders with [your lists of hashes, and with YARA](docs/optional-checks.md#look-for-known-malicious-files) if it is installed. No list is included. |
| Can my log system or mailbox receive the alerts? | [`alerts.outputs`](docs/connect-your-systems.md#send-alerts-to-a-log-system-siem) sends them to syslog (CEF, LEEF or JSON), Splunk, Elasticsearch, OpenSearch or [by email](docs/connect-your-systems.md#alerts-by-email). |
| My Linux has no `/var/log/auth.log`. Are sign-ins read? | Yes, from the [systemd journal](docs/connect-your-systems.md#sign-ins-from-the-systemd-journal). |
| Did somebody connect a USB drive? | Runtime Watcher can [report removable storage](docs/optional-checks.md#report-removable-storage). On Linux, `1sec usb block` can [block new USB storage](docs/optional-checks.md#block-new-usb-storage-on-linux). |
| What is a particular module reporting? | [Open the Modules view](docs/module-status-meaning.md#find-a-module-in-the-terminal) with `1sec dashboard --view modules --once`. Add `--filter runtime_watcher` to check process notifications, polling and file coverage separately. |
| Which events count as samples? | [Check the input reference](docs/module-status-meaning.md#which-events-count-as-samples) for any built-in. For example, run `1sec modules info cloud_posture`. Module info can also display private settings. |
| Are any module handlers failing or stuck? | [Read handler activity](docs/module-status-meaning.md#read-handler-activity) in `1sec status` or `1sec dashboard --once --full`. Finished calls include failures. |
| Are inputs or notifications falling behind? | [Check remote polls and alert webhooks](docs/module-status-meaning.md#read-remote-polls-and-alert-notifications) in the same views. AWS and Okta poll states are separate from alert delivery. |
| What can the optional AI provider receive? | [`1sec config --validate --explain-ai`](docs/local-advisory.md#review-ai-sharing) shows declared routes and event fields for triage and deep analysis. A loopback address describes only the first hop. |
| Which assets still need review? | [Compare a saved inventory with a roster](docs/exposure-inventory.md#check-an-expected-rollout) using `1sec exposure versions` with `--check`. Add [`--per-asset`](docs/exposure-inventory.md#check-a-staged-rollout) for a staged rollout and `--exceptions` for unresolved assets. You can also [require specific architectures and release trains](docs/exposure-inventory.md#require-platform-coverage). |
| Was the version observed after the rollout began? | Set [`observed_since`](docs/exposure-inventory.md#require-observations-from-the-rollout) for the plan or each asset. A matching version recorded too early leaves the check unconfirmed. |
| Did the candidate still report the expected modules and fields? | [Require saved evidence](docs/module-status-meaning.md#require-saved-module-evidence) with `1sec modules evidence --require all-enabled` for all 16 flags. Add `--require all-sections` for the 18 mapped sections or name individual fields. With `--compare`, requirements apply to the second reply. |
| Did we lose evidence even though the totals stayed the same? | [Keep baseline coverage](docs/module-status-meaning.md#keep-baseline-coverage) with `1sec modules evidence --compare --require keep-baseline`. The second reply must retain the first reply's enabled built-ins, readable sections and valid numeric fields. |
| Did the reported gap counts change? | [`1sec modules evidence --compare --gap-counts`](docs/module-status-meaning.md#compare-runtime-watcher-gap-counts) compares five Runtime Watcher indicators from two saved replies. Missing values stay unknown. |
| Which engines have missing or overdue inputs? | [`1sec status --inputs-stdin`](docs/module-status-meaning.md#compare-two-saved-periods) compares saved reports from up to 32 engines. |
| Which engines need attention for one module? | In [Modules](docs/fleet-desk/README.md#compare-modules-across-your-roster), choose the module, inspect gap reasons and attach a summary to an expected engine. Verify the engine and scope yourself. |
| Who owns the review across engines? | Open [Fleet desk](docs/fleet-desk/README.md) from the source tree. Set expected engines, check all 16 modules and assign shared event groups for one scope. |
| Do the AI destinations differ across engines? | In [AI sharing](docs/fleet-desk/README.md#compare-ai-sharing), compare fixed-label previews per expected engine. A declaration alone cannot prove that data was sent. |
| Where do reviewers disagree? | [Compare reviews](docs/fleet-desk/README.md#compare-reviews) checks a second private plan against the same timeline. Inspect the original alert before changing your judgment. |
| Does a response match a supplied alert? | Check [alert pages by engine](docs/fleet-desk/README.md#check-an-incident), then filter **Responses** by **Alert context**. A candidate match cannot prove cause or prevention. |
| Can I review an alert outside a group? | Use [Individual alerts](docs/fleet-desk/README.md#check-an-incident) to record a private judgment. Local labels leave the engine unchanged. |
| Did the receiver report the same result? | Compare a Response activity export with a [separate observation file](docs/fleet-desk/README.md#check-responses). The desk distinguishes continued activity, partial effects and missing evidence from reported stops. |
| Did service return after a rollback? | Check [follow-up observations](docs/fleet-desk/README.md#check-service-after-rollback). A recorded rollback alone cannot establish recovery. |
| Which alerts have conflicting reviews? | [`1sec correlator timeline`](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md#compare-alerts-with-saved-reviews) compares saved alert pages and review evidence offline. |

Read the [coverage notes](docs/security-updates/2026-12-28-v0.7.2-coverage.md) for dataset revisions, Linux process notifications, HTTP inputs and correlation limits. See [local reports](#local-reports) and [benchmark interpretation](#reading-the-development-benchmarks) for what the measurements establish.

<details>
<summary>More checks for inventory, configuration and dashboard status</summary>

| Operator question | Where to look |
| --- | --- |
| Which saved inventories list a package, and do the versions agree? | Use [`1sec exposure versions --name NAME`](docs/exposure-inventory.md#look-up-a-package-in-saved-inventory). It reads component pages from standard input without connecting to an engine. |
| Which order fields are checked together? | The [OpenAPI 3.1 example](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#openapi-request-contracts) covers conditional delivery fields, item counts and decimal increments. |
| Did only the chat classifier flag a message? | Look for `assessment_basis` in the alert. [Pasted documents can cause false alarms](docs/security-updates/2026-12-31-v0.7.2-defense-checks.md#alerts-from-the-chat-classifier-alone). |
| Can a larger AI model read unclear chat messages? | Connect your own local model or OpenRouter for a [second opinion](docs/local-advisory.md#ask-a-second-opinion-on-chat-messages). It is off by default, shares message text and can only add a warning. |
| Can my Go route refuse unexpected JSON? | [Accept only fixed choices](docs/optional-checks.md#accept-only-fixed-json-choices-on-a-route) with `guard.RequireJSON`. You add it to each route. |
| Did the application report a block? | [Check application outcomes](docs/module-status-meaning.md#read-application-outcomes) with `1sec modules evidence --require api_fortress.enforcement_outcomes.blocked`. An available count can be zero. [Receipts](docs/security-updates/2026-12-30-v0.7.2-inventory-and-requests.md#application-receipts) do not independently confirm prevention. |
| Will my API and IoT limits work as written? | `1sec config --validate` checks [four API counts and the IoT multiplier](docs/optional-checks.md#change-the-limits-of-a-check) before opening optional module files. |
| Why won't my approved dataset revisions advance? | `1sec config --validate` checks [revision plans](docs/optional-checks.md#match-a-pre-approved-batch-of-unsigned-revisions) against the configured source list. It also flags malformed dataset and retrieval source lists. |
| What does a partial or stale dashboard mean? | [Read the status notices](docs/module-status-meaning.md#read-dashboard-status-notices). |
| How many file readers are impaired? | [Read file reader counts](docs/module-status-meaning.md#read-file-reader-counts) and distinguish readers from unconfirmed lines. |
| How should I read event counts? | [Check published, unmatched, dropped and terminated counts](docs/module-status-meaning.md#read-the-terminal-event-counts). |
| Why can an empty alert page still show open alerts? | [Compare the latest page with the overall totals](docs/module-status-meaning.md#read-the-terminal-alert-counts). |
| Is the optional Rust component running? | [Read the Rust status line](docs/sidecar-bundles.md#read-the-rust-status-line) and check configuration separately. |
| How many of the 16 built-ins supplied samples? | [Read the built-in counts](docs/module-status-meaning.md#read-the-terminal-module-counts). The full snapshot lists absent names. |

</details>

<details>
<summary>Earlier releases and upgrade notes</summary>

### What’s new in v0.7.1

Version 0.7.1 improves notification timing, keeps device findings visible in narrow terminals and adds interactive updates for eligible standalone copies. Removing the program keeps settings, profiles, logs and alert history. Read the [release notes](docs/security-updates/2026-12-27-v0.7.1.md) or the [release post](https://1-sec.dev/blog/1-sec-v0-7-1-whats-new).

#### Upgrade checklist for v0.7.1

- **Coming from v0.7.0?** Upgrade manually once to get the interactive prompt. Review [upgrade and rollback](docs/security-updates/2026-12-27-v0.7.1.md#upgrade-and-rollback) for your installation type.
- **Already on v0.7.1?** [Check for an update](#updating-from-v071-onward). A successful replacement runs `--version` and exits. Service restarts stay under your control.
- **Checking a device?** Read the [inventory support table](docs/exposure-inventory.md#local-inventory-support). A missing report leaves its status unknown.

### What’s new in v0.7.0

The terminal handles narrow screens and empty views. The companion website distinguishes missing check-in times from future dates and adds a table for comparing instances with similar names. See the [release notes](docs/security-updates/2026-12-26-v0.7.0.md) for details. Use the [published release list](https://github.com/simpleending/1-SEC/releases) to check availability.

### Previously in v0.6.9

Repeated alerts can share a row. Both dashboards show the module catalog. [Review the alert grouping and upgrade notes](docs/security-updates/2026-12-25-v0.6.9.md) for the limits of each view.

### Previously in v0.6.8

The release changed first-start behavior and added guidance for reviewing alerts with an assistant. See [v0.6.8 startup and upgrade notes](docs/security-updates/2026-12-23-v0.6.8.md).

### Previously in v0.6.7

Read the [v0.6.7 release notes](docs/security-updates/2026-12-23-v0.6.7.md) or [set up enrolled-asset inventory](docs/exposure-inventory.md). The terminal dashboard distinguishes affected components from unreported devices and unknown advisory coverage. It can show a vendor’s fix or workaround without applying it. Authorized operators can optionally request [provider guidance](docs/exposure-provider-architecture.md); it never decides what is affected.

```console
1sec dashboard --exposure --once --full
```

**Two official dashboards.** Run `1sec dashboard` for the free local terminal. Use the [paid hosted fleet dashboard](https://1-sec.dev/dashboard) for connected instances. The old embedded `/ui/` browser was removed; engine APIs remain available for your own local UI. [Migrate existing views and operator controls](docs/dashboard-migration.md).

### Previously in v0.6.6

[Read the v0.6.6 inventory and dashboard migration notes](docs/security-updates/2026-12-23-v0.6.6.md).

### Previously in v0.6.5

[Read the v0.6.5 release notes and recovery steps](docs/security-updates/2026-12-22-v0.6.5.md).

In `1sec console`, type `/file-history` or `/workload-holds` to open a read-only guide. The console never executes the instructions. Use `1sec dashboard --once --full` for a live snapshot. If the correlator has not started, its coverage is unknown.

Investigating files that come back after removal? The [activity and workload guide](docs/security-updates/2026-12-22-activity-and-holds.md) covers scoped process and file relationships, the optional Rust index and time-limited gateway pauses. Review evidence in `1sec correlator`, `1sec dashboard --once --full` or `1sec dashboard --view correlations --once`. File matches alone never trigger enforcement.

Version 0.6.5 adds `1sec protect` for planning log inputs and optional scoped gateway decisions. It writes only a new draft when requested. Host actions start in dry run. See the [operator walkthrough and recovery limits](docs/security-updates/2026-12-22-automatic-defense.md) before enabling enforcement.

</details>

## Operating checks

| Operator question | Where to look |
| --- | --- |
| Did the executable start the 16 modules? | Run [`1sec self-test --json`](docs/security-updates/2026-12-20-offline-self-test.md) before connecting a service. |
| Which reports are missing or stale? | Run `1sec dashboard --once --full` or inspect `1sec dashboard --view modules --once`. [Configure firmware and build comparisons](docs/security-updates/2026-12-20-module-inputs.md) for an inventory denominator. |
| Did collection cover a restart? | [Compare an unsampled archive with expected records](docs/security-updates/2026-12-20-operator-evidence.md). Preserve source logs. Recovery copies remain offline. |
| Which actions require a person? | [Preview file quarantine thresholds](docs/security-updates/2026-12-20-file-quarantine.md). New drafts start in dry run with file review by default. |
| Did a rollback work? | [Read the attempt and effect separately](docs/security-updates/2026-12-20-operator-compatibility.md). HTTP 202 means the command returned. Verify the resource before closing the incident. |

Use authenticated sources for tenant and principal labels. The agent checks compare reported delegation with an observed operation. Your application or gateway still enforces access.

### Deployment scope

The deployment examples use [v0.7.2](https://github.com/simpleending/1-sec/releases/tag/v0.7.2). Verify the archive and matching documentation for your platform. Prefer the [published release catalog](https://github.com/simpleending/1-sec/releases) when choosing a different version.

- The offline console opens command help without running commands. /ai setup and /openrouter setup explain the available setup paths; they don't run a model or contact a provider.
- Optional OpenRouter and direct-provider routes use separately configured, managed Linux/systemd API keys. The matching Linux archives and repository source include the guides `docs/openrouter-systemd.md` and `docs/direct-advisory-systemd.md`. Triage and deep analysis can use different routes. These are not consumer sign-ins, browser OAuth, or Windows credential setup. An unavailable route does not automatically fall back. Explaining an alert or incident and `1sec ask` can also take the key [from a protected file](docs/local-advisory.md#keep-the-key-of-a-cloud-model-in-a-file) on any system. [Local runtime advisory](docs/local-advisory.md) is a separate opt-in path for a runtime the operator already manages.
- The optional wheelhouse check reviews supplied package artifacts before an offline build. It does not intercept ordinary installs. A rejected or malformed reader response does not replace an existing export report.
- The optional Rust scanner processes supplied telemetry. Portable packages do not include native packet capture. A Fleet count, local alert or reported execution alone does not prove automatic enrollment, recovery after restart, or a completed application containment effect.

The [sensor identity follow-up](docs/security-updates/2026-11-05-sensor-identity.md) adds individual ingest-only credentials, explicit host/event grants, durable rotation/revocation and checks on queued containment. Enrollment is opt-in; remote sensor observations do not authorize local OS actions. Existing broker and operator credentials remain privileged.

Weekly engineering now follows the [Codex-led vulnerability cycle](docs/weekly-vulnerability-cycle.md): primary evidence, source review, applicable fixes, real verification and carried-forward dispositions. The local script does not require Gemini or call a model API; collection alone is never reported as a completed audit.

The [October 14 management-access update](docs/security-updates/2026-10-14.md) adds a deny-by-default decision API for trusted gateways and public management-exposure alerts. A gateway must enforce the decision before forwarding; installing 1-SEC alone does not put it in the equipment's request path.

---

## Installation options

Use the [package guide](docs/standalone-package.md) to choose a standalone archive or the [Rust bundle](docs/sidecar-bundles.md). For Debian, Ubuntu, Fedora and others there is also a [deb and an rpm](docs/service.md#the-deb-and-rpm-packages), from version 0.7.2 on. For a managed Linux installation, see [Single Binary](#single-binary). Review the [configuration](#configuration) and [deployment options](#deployment) before starting a service.

### Remove a managed Linux installation

On a fresh Linux install made by the verified installer from v0.5.4 onward, run
`1sec uninstall` to preview the executable it owns. Only
`1sec uninstall --apply --confirm` removes it. Configuration, credentials,
reports, services and firewall rules stay in place. A timed block ends only
while the engine runs, so undo active blocks with `1sec enforce undo` first. An older install, a copied
binary, or a deployment managed by another tool is not adopted. See the
[managed uninstall notes](docs/security-updates/2026-12-20-v0.5.4.md) for the
supported paths and what to do if removal is refused.

### Remove a manual archive installation

On Windows, macOS and Linux, follow the [archive removal preview](docs/security-updates/2026-12-27-v0.7.1.md#removing-the-program)
from a second verified copy of the same build. Check which folder the preview
names. Settings, profiles, data, logs and alert history stay in place.

### Build from source

```bash
git clone https://github.com/simpleending/1-sec.git
cd 1-sec
go build -o 1sec ./cmd/1sec
./1sec up
```

### Docker

```bash
cd deploy/docker
echo "ONESEC_API_KEY=$(openssl rand -hex 32)" > .env
docker compose up -d
docker compose logs -f
```

For Kubernetes, [verify the image and set its digest or tag](#kubernetes-helm) before using Helm.

---

## 16 Defense Modules

| # | Module | What it covers | Tier |
|---|--------|---------------|------|
| 1 | **Network Guardian** | Floods, scans, tunnels and regular calls home in [firewall logs, Suricata, Zeek, NetFlow and AWS flow logs](docs/network-logs.md); [threat lists](docs/optional-checks.md#match-threat-feeds) from files, TAXII and MISP; declared segments. It reads records, not packets; blocking needs configured enforcement | 1 |
| 2 | **API Fortress** | [Routes, sign-in and answers of your API](docs/web-and-api.md#routes-of-your-api) from web logs or requests: an OpenAPI file, GraphQL limits, business steps, JWT checks, requests to internal addresses; optional [door in front of your web server](docs/web-and-api.md) | 1 |
| 3 | **IoT & OT Shield** | [Device list and who talks to whom](docs/optional-checks.md#keep-a-list-of-your-devices-and-who-talks-to-them), zones, limits for values of controllers, advisories of device makers, firmware and command evidence. It reports and does not stop an order | 1 |
| 4 | **Injection Shield** | Injection, traversal, packed objects, template and header attacks and hidden files in [web logs, requests and uploads](docs/web-and-api.md); exceptions for single rules. It needs the web door or your application to refuse a request | 2 |
| 5 | **Supply Chain Sentinel** | [Packages with known weaknesses, secrets, GitHub build files and container images](docs/project-scan.md), package lists (SBOM) and licences, [signed build provenance](docs/optional-checks.md#verify-signed-build-provenance) with your builder's key. No keyless signing, and it does not tell whether weak code is called | 2 |
| 6 | **Ransomware Interceptor** | [Watched documents](docs/optional-checks.md#watch-documents-for-encryption), canary files, encryption over network shares, deleted shadow copies, [missing backups](docs/optional-checks.md#get-a-warning-about-old-or-missing-backups); can stop the program if you allow it (Linux and Windows). As a Linux service it needs [`--full`](docs/service.md#a-linux-service-that-can-see-and-stop) for folders in `/home`. It does not bring files back | 2 |
| 7 | **Auth Fortress** | Guessed and stolen sign-ins on servers, [Okta, Keycloak and Entra](docs/identity.md), second factors, sessions, tokens, Windows domain attacks; can end sessions after approval at Okta and Keycloak. It is not a login page | 3 |
| 8 | **Deepfake Shield** | [Fraud in stored mail](docs/optional-checks.md#say-which-mail-names-are-yours), look-alike names, [what a picture or video says about its origin](docs/optional-checks.md#see-what-a-file-says-about-its-origin), rough screening of sound and images that your own program sends to it. It cannot prove that media are real | 3 |
| 9 | **Identity Fabric Monitor** | [Accounts, groups and administrator roles](docs/identity.md), unused accounts, [accounts that should be gone](docs/optional-checks.md#follow-accounts-after-offboarding), service accounts. It does not verify who a person is | 3 |
| 10 | **LLM Firewall** | [Checks prompts and answers](docs/chat-check.md) for injections, keys and personal data, your own topics, limits for tokens and cost; also as a guardrail for LiteLLM. No filter catches every jailbreak, and your application must act on the answer | 4 |
| 11 | **AI Agent Containment** | [Hook for Claude Code, Codex and Cursor, gateway for local MCP servers](docs/ai-agents.md), tool rules for each role, pause for an agent, list of MCP servers. It is no sandbox | 4 |
| 12 | **Data Poisoning Guard** | [Scans model files and datasets](docs/optional-checks.md#check-model-files-and-training-data), signed dataset history, allowed formats and publishers, changes in the answers of a model. It does not find every backdoor in weights | 4 |
| 13 | **Quantum-Ready Crypto** | [Checks TLS, SSH, certificates and keys](docs/optional-checks.md#check-your-servers-certificates-and-keys), readiness for post-quantum methods, CycloneDX inventory and a plan with dates. It changes nothing | 5 |
| 14 | **Runtime Watcher** | [Changed files](docs/optional-checks.md#watch-files-for-changes), [start entries](docs/optional-checks.md#watch-what-starts-by-itself), known malicious files, programs and their parents; on Linux also [kernel checks](docs/optional-checks.md#what-running-programs-ask-the-kernel), on Windows the event logs. As a Linux service it needs [`--full`](docs/service.md#a-linux-service-that-can-see-and-stop) for the kernel checks. Programs that end at once are seen with `--full`, and on Linux 6.6 or newer also without it. macOS gives no live program events | 6 |
| 15 | **Cloud Posture Manager** | [AWS settings](docs/optional-checks.md#read-aws-account-settings), [Kubernetes, Dockerfiles, Docker Compose files and Terraform](docs/deployment-check.md), audit logs of AWS, Azure, Google Cloud and Kubernetes. Settings of Azure and Google accounts are not read, and it certifies nothing | 6 |
| 16 | **AI Analysis Engine** | Optional [local advisory](docs/local-advisory.md), [direct providers](docs/direct-advisory-systemd.md), [OpenRouter](docs/openrouter-systemd.md) or explicitly selected legacy Gemini. Triage and deep analysis can use different routes. | X |
| - | **Threat Correlator** | Connects related alerts by source address or reported identity inside one engine. The [distributed finding](docs/security-updates/2026-12-28-v0.7.2-coverage.md#correlation) summarizes related findings across addresses for review. | Core |

---

See the [module claims and test review](docs/security-updates/2026-11-13-module-review.md) for all 16 modules, measured test coverage, corrected claims and remaining validation gaps. Media screening and ransomware response require the right telemetry. See the [detection reliability update](docs/security-updates/2026-10-23-detection-reliability.md) for accepted formats, process attribution, entropy baselines, enforcement behavior, and tested limits.

### Reading the development benchmarks

The [0.7.2 synthetic checks](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-which-inputs-actually-counted) time all 16 modules. Only some inputs have an expected outcome. Repeated rounds use the same cases. These measurements cannot establish production accuracy or superiority over another product.

- **Check outcomes first.** [Inspect a saved run](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-a-saved-benchmark-run) and [check the warning denominator](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#read-the-warning-count). Use [`--verify-outcomes`](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#require-the-planned-outcomes) to reject unexpected flags on quiet cases and verify the dataset warnings. [`--verify-warnings`](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#verify-the-dataset-warning-type) checks warning evidence alone.
- **Compare equivalent runs.** [Check outcomes in both runs](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-outcomes-in-both-runs) before [comparing latency and allocations](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#compare-two-saved-benchmark-runs). Review [mixed results](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#read-mixed-benchmark-results) if one percentile improves and another worsens.
- **Check for repeated measurements.** The offline reader rejects copies with reordered rounds. Use [`--verify-rounds`](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#check-for-repeated-measurements) to flag even one exact tie within a module and profile. A tie alone cannot establish how it occurred.

<details>
<summary>Benchmark files and troubleshooting</summary>

[Inspect individual timing rounds](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#inspect-individual-timing-rounds) with `--format rounds-csv`. Open [one run](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#review-one-saved-run-in-html) or [a comparison](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#review-an-offline-html-comparison) offline in HTML. [Find higher ranges](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#find-higher-ranges) by metric or [review a rejected comparison](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#understand-a-rejected-comparison). [Reader measurements](docs/security-updates/2026-12-28-v0.7.2-benign-checks.md#saved-report-reader-cost) cover parsing and validation only.

</details>

## CLI Reference

```
1sec up                          Start the engine with the selected settings
1sec up --watch-only             Only warn, never block
1sec up --modules X,Y,Z          Start only specific modules
1sec up --config /path/cfg.yaml  Use a custom config file
1sec up --dry-run                Validate config without starting
1sec up --log-level debug        Override log level

1sec status                      Show running engine status
1sec status --json               JSON output
1sec status --inputs             Selected-input report
1sec status --inputs-stdin       Offline snapshot report

1sec alerts                      Fetch recent alerts
1sec alerts --severity CRITICAL  Filter by severity
1sec alerts --module llm_firewall Filter by module
1sec alerts explain ID           Ask your own AI model about an alert; the answer is an unchecked opinion
1sec alerts computers            Computers with the most serious alerts
1sec ask "failed sign-ins of ana since yesterday"   Search with a question, read by your own AI model
1sec alerts resolve ID --same    Mark an alert and all its repeats as handled
1sec alerts --json --output f.json Save to file

1sec enforce block 192.0.2.0/28 --for 2h   Block an address or a range for a while
1sec usb block                   Show what blocking new USB storage on Linux would do; --yes does it
1sec isolate --for 2h            Show what cutting this computer off the network would do; --yes does it
1sec restore list FOLDER         Find snapshots and backups of a folder
1sec check domain NAME --certificates   See who got certificates for your domain
1sec scan project . --min-age-days 7    List packages whose release is only a few days old
1sec scan project . --licenses          Show the licences of the packages
1sec scan project . --usage             Say where your own source imports the packages with findings
1sec check services              Check the settings of database and web servers
1sec check directory SERVER      Check the settings of an Active Directory; --ordinary adds unused accounts

1sec archive                     Manage historical alert storage (status, ls, restore)
1sec collect                     Manage local log collectors (auth, nginx, etc.)
1sec scan                        Submit payload via stdin
1sec scan --input file.json      Submit payload from file
1sec scan --module injection_shield --type sqli
1sec api list                    Routes of your application; also api exceptions, api check FILE
1sec api test FILE --url ADDRESS  Ask your own API whether its protected routes refuse strangers; it only reads

1sec modules                     List all 16 modules
1sec modules --tier 4            Filter by tier
1sec modules --json              Print the module catalog as JSON
1sec modules evidence            Read saved module replies
1sec modules evidence --compare --gap-counts
                                 Compare five gap indicators

1sec self-test --json            Check local module startup and sample delivery
1sec update                      Check for a release now and review your options
1sec update --json               Check without changing prompt preferences
1sec uninstall                   Preview removal of a managed Linux installation
1sec uninstall --archive-dir DIR Preview archive removal from a second verified copy
1sec dashboard                   Monitor recent activity and delivery
1sec dashboard --once --full     Print one extended snapshot
1sec dashboard --exposure --once --full
                                 Show inventory findings and reported device status
1sec exposure versions --name NAME
                                 Read saved component pages
1sec exposure versions --name NAME --scope SCOPE --check --per-asset
                                 Compare a staged rollout
1sec console                     Browse command help and themes offline
1sec dashboard --views           List free local terminal views
1sec dashboard --view alerts      Inspect local alerts; use --once --raw for JSON
1sec dashboard --web             Explain migration; does not open or contact a website
1sec config                      Show resolved config
1sec config --validate           Validate and exit
1sec config --validate --explain-ai
                                 Preview AI sharing
1sec config --json
1sec config set-key <key>        Store one dedicated Gemini key (does not opt in)
1sec config set-key --show       Show current AI key status (masked)
1sec config set-key --env        Import one Gemini environment key

1sec check                       Pre-flight diagnostics
1sec check --files DIR           Check deployment files for dangerous settings
1sec check --cluster             Check a running Kubernetes cluster, read-only
1sec check --aws                 Show the last AWS result of the running engine
1sec check tls HOST              Check the encryption of your own server; also ssh HOST, crypto PATH
1sec scan model ./folder         Check AI model files before you open them
1sec check --ai-tools            List AI assistants, MCP servers, skills and risky settings
1sec check mail PATH             Look for fraud in stored mail; also media FILE, domain NAME
1sec agents                      Show AI agent sessions; pause or resume one
1sec agent-hook --agent codex --print   Show the settings that let an assistant ask 1-SEC first
1sec mcp-gateway --name files -- CMD    Put a gateway in front of an MCP server
1sec scan dataset train.csv      List dataset rows to look at; --odd-labels adds doubtful labels
1sec check --host                Check this computer's security settings, read-only
1sec compliance --framework nist Supporting evidence per requirement
1sec doctor --plan               Describe diagnostics without running them
1sec doctor                      Run local diagnostics (including port and storage probes)
1sec stop                        Gracefully stop instance

1sec docker up                   Start via Docker Compose
1sec docker down                 Stop containers
1sec docker logs                 Follow container logs
1sec docker status               Show container status
1sec docker build                Build image from source

1sec setup --plan                Plan a local rules-only setup without making changes
1sec setup --local-plan llama_cpp   Print a commented local AI example, without probing
1sec setup --rules-only --config ./new-rules.yaml
                                 Write a new local dry-run config without model keys
1sec setup                       Legacy guided wizard (can write settings)
1sec setup --ai-only             Legacy Gemini key setup (owner-operated)
1sec setup --non-interactive     Legacy unattended setup; not a planning command

1sec correlator                  Inspect threat correlator state
1sec correlator --json           Read relationship evidence as JSON
1sec correlator timeline         Review saved alert JSON on stdin

1sec threats                     Query dynamic IP threat scoring
1sec threats --blocked           Show only blocked IPs
1sec threats --format csv        CSV output

1sec rust                        Check Rust sidecar engine status
1sec rust --json                 JSON output with config details

1sec enforce status              Enforcement engine status and stats
1sec enforce policies            List all response policies
1sec enforce history             Response action execution history
1sec enforce enable <module>     Enable enforcement for a module
1sec enforce disable <module>    Disable enforcement for a module
1sec enforce dry-run [on|off]    Toggle global dry-run mode
1sec enforce test <module>       Simulate alert to preview actions
1sec enforce preset <name>       Preview a preset or generate a new dry-run draft
1sec enforce approvals pending   List pending approval gates
1sec enforce approvals approve <id>  Approve a pending action
1sec enforce approvals reject <id>   Reject a pending action
1sec enforce approvals history   Approval decision history
1sec enforce batching            Alert batcher stats
1sec enforce escalations         Escalation timer stats
1sec enforce chains list         Action chain definitions
1sec enforce chains records      Chain execution records

1sec version                     Print version + build info
1sec help <command>              Detailed help for a command
1sec help find:cve               Find vulnerability and inventory guidance
1sec help find:exposure          Find exposure inventory guidance
1sec completions bash|zsh|fish|powershell  Generate shell completions
1sec export                      Export alerts, or events from a compatible reader
1sec profile                     Manage named CLI profiles
1sec init                        Bootstrap a new configuration file
1sec events                      Inspect or ingest raw security events
```

The [offline timeline guide](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md) shows how to review links and missing references across up to 32 saved alert pages. Version 0.7.2 can write a self-contained HTML report without connecting to an engine. Optionally [compare saved reviews](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md#compare-alerts-with-saved-reviews) with each engine’s alert page to see matching decisions, disagreements and missing evidence by module. The [review gap breakdown](docs/security-updates/2026-12-29-v0.7.2-alert-timeline.md#why-review-evidence-is-missing) distinguishes a missing page from an available page that omits a particular alert.

### Plan a local advisory profile

Run `1sec setup --local-plan llama_cpp` to print a commented, disabled example.
Choose exactly one selector: `llama_cpp`, `ollama`, `lm_studio` or `mlx_lm`
(experimental). This plan needs no key, does not read settings and does not
start or test a model. It is not a config file. See the [isolation and
activation requirements](docs/local-advisory.md) before enabling a profile.

### Offline command console

Run `1sec console` from a terminal. Press `/` and type a command, topic or flag.
Use Up/Down to select, Enter to open its help, Tab to switch views and
`?` for keyboard help. Enter never runs the command or checks providers.
Mono uses your terminal colors; try `1sec console --theme ocean` for a dark
terminal or `--theme paper` for a light one. Use `1sec dashboard` for live data.

---

## Configuration

The engine starts with defaults. Review which inputs your deployment supplies and which response policies it enables. Override settings in `configs/default.yaml` or select a file with `--config`.

```yaml
server:
  host: "127.0.0.1"
  port: 1780
  allow_unauthenticated_read: false

bus:
  embedded: true        # NATS JetStream runs inside the binary
  data_dir: "./data/nats"
  port: 4222

modules:
  injection_shield:
    enabled: true
  auth_fortress:
    enabled: true
    settings:
      max_failures_per_minute: 10
      lockout_duration_seconds: 300
  deepfake_shield:
    enabled: true
    settings:
      trusted_domains:            # Add your org's domains for spoof detection
        - "yourcompany.com"
        - "partner.org"
      max_levenshtein: 2          # Typosquatting detection distance (default: 2)
  ai_analysis_engine:
    enabled: true
    settings:
      legacy_gemini: false
      triage_model: "gemini-flash-lite-latest"
      deep_model: "gemini-flash-latest"
```

The 15 deterministic modules do not require a model or API key. For optional
legacy Gemini, review external metadata sharing and limits for one dedicated
Google project, set `legacy_gemini: true` in the above settings, provide one key
through protected `GEMINI_API_KEY` or private configuration, and restart.
`1sec config set-key --show` shows local key configuration; it does not verify
provider access. Configuring a key alone sends nothing.

**Upgrade from older Gemini settings:** stored keys are not removed and no
cloud route is reactivated implicitly. If you want this legacy route, keep
one valid dedicated credential, remove old rotating keys from both the
service environment and configuration, remove any non-default `api_base_url`
override, select `legacy_gemini: true`, and restart. The fixed HTTPS Google
client applies a process-local cooldown across both purposes on quota or
overload, and sends at most `max_requests_per_hour` requests (120 by default);
no alternate credential, paid fallback, automatic replay, or other
provider is tried.
Leave the flag false or absent for inactive cloud advice. For an
explicitly [local profile](docs/local-advisory.md), keep this flag off; managed
provider profiles have their own review and activation.

---

### Opt-in request checks and canaries

Both are off until configured. A configured but unreadable file or folder stops that module from starting, so the check is never silently missing.

```yaml
modules:
  api_fortress:
    enabled: true
    settings:
      openapi_spec: /etc/1sec/api.yaml      # OpenAPI 3, JSON or YAML, local $ref only
      openapi_report_undeclared: true       # alert on routes the file does not list
      jwt:
        jwks_file: /etc/1sec/jwks.json      # public keys on disk; nothing is fetched
        issuer: https://id.example.com      # optional
        audience: orders-api                # optional
        require_expiry: true
        leeway_seconds: 60
  ransomware:
    enabled: true
    settings:
      canary_dirs: [/srv/shared/documents]  # absolute paths
      canary_state_file: ./data/ransomware-canaries.json
      canary_check_seconds: 5
```

The API checks read `method`, `path`, `query`, `headers`, `content_type`, `body` and `authorization` from supplied `api_request` and `http_request` events. They report problems; they do not sit in the request path or reject requests. A field the event does not carry is not checked, and schema rules the checker does not support are logged at start.

Canaries are two decoy files the module creates in each folder. Changing, renaming or deleting one raises a critical `canary_triggered` alert, including changes made while the engine was stopped. On Linux with root, a change is noticed at once and the alert names the program. Elsewhere the files are checked every few seconds and the program is usually unknown. A folder that is missing at the start gets its decoys when it is there. Removing a folder from the list deletes its unchanged canaries.

Other optional checks cover threat feeds, device advisories, new processes, signed builds and datasets, Content Credentials, Okta sessions, offboarded accounts, agent roles and AWS settings. See [Optional module checks](docs/optional-checks.md).

Local VEX statements for the exposure inventory are described in [Exposure inventory](docs/exposure-inventory.md#apply-vex-statements).

## Enforcement Presets

Without your own settings, `1sec up` does one thing by itself: it blocks an internet address for one hour after many wrong passwords. Use `1sec up --watch-only` to turn that off.

As soon as you use your own file or change the supplied one, only that file counts. The supplied file has `dry_run: true` and the `safe` preset, so nothing (block IP, kill process, etc.) is executed until you're ready. The Docker image and the Helm chart start this way too. Local detectors work without AI.

| Preset | Behavior | When to use |
|--------|----------|-------------|
| `lax` | Log + webhook only. Never blocks, kills, or quarantines. | Initial rollout, auditing, learning what fires |
| `safe` ⭐ | Log + webhook for most modules. `block_ip` only for CRITICAL alerts from sign-in, network and ransomware checks, and for password guessing and port scans at HIGH. `kill_process` only for confirmed ransomware at CRITICAL. | **Default.** First deploy, low-risk enforcement |
| `balanced` | Blocks IPs and kills processes on HIGH. Drops connections on Linux. | Production environments with tuned allow lists |
| `strict` | Aggressive enforcement on MEDIUM+. Short cooldowns, high rate limits. Blocks, drops, kills on MEDIUM. | High-security environments, active incidents |
| `vps-agent` | Purpose-built for VPS-hosted AI agents (OpenClaw, Moltbot, Manus). Aggressive on auth, LLM firewall, containment, runtime, supply chain. Relaxed on IoT, deepfake, quantum. | Self-hosted AI agent deployments |

Recommended progression: `lax` → `safe` → `balanced` → `strict`

`vps-agent` is a standalone profile, not part of the escalation ladder.

The engine never blocks its own addresses or its router, and never ends itself or a core process of the operating system. Put your own networks in `global_allow_list`, as addresses or ranges such as `10.0.0.0/8`. No preset disables accounts. The `disable_user` and `quarantine_file` actions run only for an alert that names a local account or file, and most built-in alerts do not.

```bash
# See what you're currently running
1sec enforce status

# Preview a preset without loading or changing config
1sec enforce preset balanced --show

# Generate a new dry-run draft without changing your current config
1sec enforce preset balanced --config ./balanced-dry-run.yaml
```

The draft contains only preset settings and always starts in dry-run. It is not a copy or a replacement for your current config. Neither preview nor generation changes a running engine. Review the draft, manually integrate only the intended settings, and activate them through a separately approved configuration rollout.

**For scripts:** Existing-file apply was removed intentionally. A bare preset command with a name no longer applies settings. Use `--show` for previews or an explicit, unused `--config` path to generate a draft. Generation requires a local filesystem that supports hard links so it can publish without overwriting. If that check fails, the command stops without a fallback write.

For a first-run rules-only config, use `1sec setup --rules-only --config ./new-rules.yaml`. Use `--preset <name>` for a different dry-run preset. This mode requires an explicit unused path on a local filesystem that supports hard links. It keeps the standard rule settings, switches off model analysis, and does not read or copy credentials or other configuration. The new file is not activated, and the default listener is loopback. Review it before a separately approved startup. Starting later with environment overrides is a separate decision.

For a no-execution walkthrough, try `1sec setup --plan` or `1sec doctor --plan`.
The normal Doctor command can temporarily bind ports and write a storage
test file; its plan cannot verify the host's actual health.

The compatibility helper `1sec-security/scripts/install-and-configure.sh`
requires an already installed, verified binary and an explicit new config
path. It checks that the executable advertises `rules-only-v1` in its
static setup help before it calls the new mode. It never falls back to the
legacy wizard, installs a binary, runs diagnostics, or accepts `--live`.
For older releases, use their published docs and stop before configuration
changes until the operator has reviewed the migration.

Override individual module policies in `configs/default.yaml` under `enforcement.policies` — these merge on top of the active preset.

---

## Deployment

### Single Binary

```bash
curl -fsSL https://1-sec.dev/get | sh
# Or pin a production install:
# curl -fsSL https://1-sec.dev/get | sh -s -- --version v0.7.2
1sec up
```

Use the current installer to upgrade a managed Linux copy. Stop 1-SEC first. Settings and alerts stay in place. For a copy in `/usr/local/bin`, use `sudo sh`. The installer stages the new program before replacing the old one. If the new program fails its version check, the installer attempts to restore both the previous program and its receipt.

```bash
1sec stop
curl -fsSL https://1-sec.dev/get | sh -s -- --upgrade
```

If you installed the `1sec.service` unit, the installer refuses while the unit is there. Move it out of the way for the upgrade and then put it back:

```bash
sudo systemctl stop 1sec
sudo mv /etc/systemd/system/1sec.service /root/ && sudo systemctl daemon-reload
curl -fsSL https://1-sec.dev/get | sudo sh -s -- --upgrade
sudo mv /root/1sec.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl start 1sec
```

The binary runs the event bus, API, dashboard, and configured file collectors in one process. Use `collectors.sources` to connect local logs. [Connect existing logs](docs/connect-your-systems.md#connect-existing-logs-or-write-a-collector)

### Updating from v0.7.1 onward

Run `1sec update` to check now or `1sec update --json` for a read-only result. JSON checks leave the next prompt unchanged. Change reminders in a separate command. A bare `1sec` in an interactive terminal asks GitHub for the latest stable tag at most once a day. It waits up to two seconds. The default answer is **No**. Use Up or Down to change the selection and press Enter to confirm. Escape skips the offer. Redirected output, CI, scripts without a terminal and explicit subcommands never get a launch prompt.

On supported standalone copies, **Yes** downloads, verifies and installs the exact release shown. The updater requires [Cosign](docs/standalone-package.md#optional-updates) to verify the signed manifest. The new CLI runs `--version` and exits. A failed launch or version mismatch triggers a rollback attempt. Settings, profiles and alert history stay in place. No service is stopped or started. Stop the engine before updating. The updater requires stable Cosign 2.6.5 or newer in v2, or 3.1.3 or newer in v3.

- **Linux installer** uses the installation receipt and its existing maintenance lock. Run as the installation owner.
- **Windows, macOS and Linux standalone archives** can update in place in a private folder under your home directory. Keep the extracted `README.md` and `install.sh` beside the executable. The user’s `~/.local/bin`, `~/bin` and `AppData/Local/Programs/1sec` directories also qualify. Use a regular user account. The updater verifies both signed releases, downloading the current archive first to compare your installed binary. A modified copy stays untouched. On Windows, the CLI prints the backup path if the previous file is still in use.
- **Other installations** use the original package or service manager. Update both files of a Rust bundle together. Shared folders and linked copies require manual care.

The supported targets are amd64 and arm64. Users on v0.7.0 must upgrade manually once to get the new prompt.

Use `1sec update --remind off` to disable automatic lookups. Existing users with saved reminders off stay opted out. `1sec update --remind on` enables launch checks and daily notices on supported terminal commands. Set `ONESEC_NO_UPDATE=1` to disable even explicit release checks.

For a single download with Rust pattern scanning enabled, choose a `1sec-with-rust` archive for your platform. It contains both executables and a ready-to-use configuration. [Run and verify the Rust bundle](docs/sidecar-bundles.md)

### Docker Compose

```bash
# Clone and start
git clone https://github.com/simpleending/1-sec.git
cd 1-sec/deploy/docker

# The key that protects the API. Any long random text works
echo "ONESEC_API_KEY=$(openssl rand -hex 32)" > .env

docker compose up -d
docker compose logs -f

# Check status
docker compose exec 1sec 1sec status
```

Or use the CLI shortcut from anywhere in the repo:

```bash
1sec docker up
1sec docker logs
1sec docker status
1sec docker down
```

The first start builds the image from this folder. There is no public image to download. The API and the syslog port are open only to this computer. To receive syslog from other devices, add `ONESEC_SYSLOG_BIND=` with this computer's address in your network to `.env`. The settings are in `deploy/docker/1sec.yaml`. To use another file, set `ONESEC_DOCKER_CONFIG`. A container sees only what is sent to it, not the sign-ins, files and programs of the computer it runs on. To protect the computer itself, install 1-SEC directly.

### Kubernetes (Helm)

Chart 0.3.10 targets 1-SEC 0.7.2. Chart 0.3.9 targets 1-SEC 0.7.1. Chart 0.3.8 targets 1-SEC 0.7.0. Chart 0.3.7 targets 1-SEC 0.6.9. There is no public image. Build one with `deploy/docker/Dockerfile` and push it to your own registry. If you use an image from somebody else, verify it and its origin independently. In `reviewed-image.yaml`, set `image.repository` and exactly one of `image.digest` (preferred, `sha256:` and 64 lowercase hex digits) or `image.tag` (an explicit tag other than `latest`). A tag can change. Leave the other field empty. Review the full values file on upgrade, including any existing image overrides. Keep the current verified deployment if the new image cannot be verified.

```bash
# The key that protects the API. Without it the engine accepts no events and no commands.
kubectl create secret generic 1sec-keys --from-literal=ONESEC_API_KEY=$(openssl rand -hex 32)

# Use a verified repository and SHA-256 digest for the target release.
helm template 1sec ./deploy/helm -f reviewed-image.yaml --show-only templates/deployment.yaml

# After checking the rendered image, install or upgrade with the same reviewed values.
helm upgrade --install 1sec ./deploy/helm -f reviewed-image.yaml --set existingSecret=1sec-keys

# Check status
kubectl exec deploy/1sec -- 1sec status
kubectl exec deploy/1sec -- 1sec check
```

Commands in the pod work with the key right away. Other pods need TLS, because a key must not travel unprotected. Set `server.allowInsecureLegacyAPIKeys=true` only behind a proxy that adds TLS. To receive syslog, set `syslog.enabled=true`. An upgrade stops the old pod before it starts the new one, because only one engine can use the stored events.

The Helm chart includes:
- Deployment with liveness/startup on `/live` and readiness on `/health`
- PersistentVolumeClaim for NATS JetStream data
- ConfigMap for config override
- Secret for API keys (or reference an existing secret via `existingSecret`)
- Optional Ingress for the REST API
- Non-root security context, read-only root filesystem

---

## Architecture

The standalone executable hosts the API, terminal interface, embedded NATS JetStream broker, 16 modules and correlator. The table separates what runs locally from the integrations you can add.

| Component | Role | What to verify |
| --- | --- | --- |
| [Inputs](docs/connect-your-systems.md) | Applications and configured collectors supply events. | Check which sources are connected and when they last reported. |
| [Modules](#16-defense-modules) | Built-in checks evaluate the data they receive. | A module can start without receiving the inputs it needs. |
| [Correlator](docs/security-updates/2026-12-28-v0.7.2-coverage.md#correlation) | Connects related alerts within one engine. | A shared identity alone cannot establish that alerts came from the same actor. |
| [Optional Rust component](docs/sidecar-bundles.md) | Matches patterns in supplied data in a separate process. | Portable packages omit native packet capture. |
| [Optional AI analysis](docs/local-advisory.md) | Offers review guidance through the selected provider. An optional [second opinion](docs/local-advisory.md#ask-a-second-opinion-on-chat-messages) reads unclear chat messages. | Check destinations and provider terms before sharing metadata or message text. |
| [Response](#enforcement-presets) | Applies configured policies subject to approvals and permissions. | Verify the outcome on the affected resource separately. |

### Tech Stack

- The engine uses Go. The repository pins the toolchain in [go.mod](go.mod).
- NATS JetStream runs inside the engine by default. The [standalone package](docs/standalone-package.md) requires no external database.
- The optional [Rust scanner](rust/1sec-engine) runs as a separate executable.
- The [hosted dashboard](https://1-sec.dev/dashboard) is a separate service.

Each module implements the [Go module interface](internal/core/module.go).

```go
type Module interface {
    Name() string
    Description() string
    Start(ctx context.Context, bus *EventBus, pipeline *AlertPipeline, cfg *Config) error
    Stop() error
    HandleEvent(event *SecurityEvent) error
    EventTypes() []string  // filtered routing — return nil for all events
}
```

See [the module registry](internal/core/module.go) for registration and event routing.

---

## REST API

Authenticate your own scripts with an API key in the request header; there is no username/password or browser-login step. Follow the [connection guide](docs/connect-your-systems.md#send-events-from-your-application) to send canonical events from any language that supports HTTP.

The engine exposes a REST API on port 1780. With keys configured, data endpoints require the appropriate read/write key. `/health` and `/live` are public. The [dashboard migration guide](docs/dashboard-migration.md) explains the retired browser interface. Without keys, read-only data is served only on loopback binds unless `server.allow_unauthenticated_read` is set; mutations remain blocked.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Defensive component readiness |
| GET | `/live` | HTTP process liveness |
| GET | `/api/v1/status` | Engine status, module list, alert count |
| GET | `/api/v1/modules` | All registered modules |
| GET | `/api/v1/apis` | Routes of your application |
| GET | `/api/v1/alerts` | Recent alerts (`?limit=N&min_severity=HIGH`) |
| GET | `/api/v1/alerts/{id}` | Single alert by ID |
| GET | `/api/v1/incidents`, `/api/v1/incidents/{id}` | Attack chains that are kept as incidents |
| POST | `/api/v1/incidents/{id}/close`, `/api/v1/incidents/{id}/reopen`, `/api/v1/incidents/{id}/assign` | Close an incident, open it again, or name who works on it |
| GET | `/api/v1/config` | Current resolved config |
| GET | `/api/v1/logs` | In-memory log buffer |
| GET | `/api/v1/correlator` | Threat correlator state, attack chains, active sources |
| GET | `/api/v1/threats` | Dynamic IP threat scores, block status |
| GET | `/api/v1/rust` | Rust sidecar engine status and config |
| GET | `/api/v1/metrics` | Engine metrics (events, alerts, uptime) |
| GET | `/api/v1/metrics/prometheus` | Engine numbers for Prometheus (always needs a key) |
| GET | `/api/v1/openapi.json` | This API as an OpenAPI 3.1 description, with all calls, bodies and permissions |
| GET | `/api/v1/event-schemas` | Supported event type schemas |
| GET | `/api/v1/archive/status` | Alert archiver status |
| GET | `/api/v1/enforce/status` | Enforcement engine status and statistics |
| GET | `/api/v1/enforce/policies` | All configured response policies |
| GET | `/api/v1/enforce/history` | Response action execution history |
| GET | `/api/v1/enforce/approvals/pending` | List actions awaiting human approval |
| GET | `/api/v1/enforce/approvals/history` | Approval decision history |
| GET | `/api/v1/enforce/approvals/stats` | Approval gate statistics |
| GET | `/api/v1/enforce/webhooks/stats` | Webhook dispatcher statistics |
| GET | `/api/v1/enforce/webhooks/dead-letters` | Failed webhook deliveries |
| POST | `/api/v1/events` | Ingest an external SecurityEvent |
| POST | `/api/v1/access/check` | Trusted gateway management-access decision (write key; deny by default) |
| POST | `/api/v1/shutdown` | Graceful shutdown |
| POST | `/api/v1/config/reload` | Configuration changes require restart |
| POST | `/api/v1/alerts/clear` | Clear all alerts |
| POST | `/api/v1/enforce/policies/{module}/{enable\|disable}` | Enable/disable enforcement per module |
| POST | `/api/v1/enforce/block` | Block an address or an IPv4 range for a while |
| POST | `/api/v1/enforce/dry-run/{on\|off}` | Toggle global dry-run mode |
| POST | `/api/v1/enforce/test/{module}` | Simulate alert to preview enforcement |
| POST | `/api/v1/enforce/approve/{id}` | Approve a pending enforcement action |
| POST | `/api/v1/enforce/reject/{id}` | Reject a pending enforcement action |
| POST | `/api/v1/enforce/rollback/{id}` | Rollback an executed enforcement action |
| POST | `/api/v1/enforce/webhooks/retry/{id}` | Retry a failed webhook delivery |

Secure the API by setting `ONESEC_API_KEY` or `server.api_keys` in config. Read-only keys are blocked from mutating endpoints (enforce approve/reject/rollback, shutdown, etc.).

---

## Local reports

These tools run locally. The saved-file readers use the data you give them and require no hosted account.

| Task | Guide |
| --- | --- |
| Inspect inventory | [Read the terminal labels](docs/exposure-inventory.md#read-the-terminal-labels) for missing device counts, vendor workarounds and unconfirmed fixes. |
| Review the 16 modules | [Read a saved reply](docs/module-status-meaning.md#read-a-saved-modules-reply) and [identify missing sections](docs/module-status-meaning.md#read-section-gaps). Fourteen modules have mapped sections. Cloud Posture Manager and AI Analysis Engine show module status only. |
| Compare module reports | [Find losses and gains](docs/module-status-meaning.md#compare-two-saved-module-replies), [gaps present in both](docs/module-status-meaning.md#find-gaps-in-both-replies) and [Runtime Watcher state changes](docs/module-status-meaning.md#compare-saved-runtime-watcher-states). [Gap counts](docs/module-status-meaning.md#compare-runtime-watcher-gap-counts) compare reported numbers. They cannot establish how many events were missed. |
| Review input timing | [Compare selected inputs](docs/module-status-meaning.md#review-input-timing) across up to 32 engines or [compare two periods](docs/module-status-meaning.md#compare-two-saved-periods). A received input alone cannot establish protection. |
| Investigate missing reports | Use [Gaps only](docs/module-status-meaning.md#understand-gap-reasons) to review absent, truncated or stale inputs, then [filter rows across engines](docs/module-status-meaning.md#filter-module-rows-across-engines). |
| Save a local report | [Choose a new filename](docs/module-status-meaning.md#review-a-saved-snapshot-or-a-group-offline) or [export counts without engine labels](docs/module-status-meaning.md#export-counts-without-engine-labels) with `--by-module`. See the [synthetic export measurements](docs/security-updates/2026-12-29-v0.7.2-input-reports.md#offline-export-measurements). |

## Cloud Dashboard & AI (Pro/Enterprise)

The [local terminal](https://1-sec.dev/docs/dashboards#terminal) is free. The [hosted Fleet dashboard](https://1-sec.dev/docs/dashboards#hosted) shows reported summaries from connected instances. [Module activity](docs/module-status-meaning.md) describes the records received. It cannot establish whether every detector ran.

After purchase, save the API key shown on the confirmation page and enter it at [the hosted dashboard](https://1-sec.dev/dashboard). No separate account login is needed. For machine reporting, create a dedicated instance credential with that key; [the connection guide](docs/connect-your-systems.md#optional-connect-an-engine-to-the-hosted-dashboard) explains enrollment and configuration. The open-source local engine does not require a subscription or a hosted key.

A [Fleet check-in](https://1-sec.dev/blog/dashboard-fleet-check-ins-and-alert-history) reports a count. To inspect local records, open an authorized alert export in Fleet. The file stays in the browser tab. Hosted analysis history is separate. Read [what a saved report means](docs/dashboard-migration.md#read-an-already-saved-report) before interpreting an exported count or timestamp.

| Where analysis runs | Who manages the key |
| --- | --- |
| Local rules and correlation | No AI provider key is required. |
| [Local AI advisory](docs/local-advisory.md) | You manage the runtime. A loopback address alone cannot establish isolation. |
| Optional remote AI from the engine | Community and Pro users manage their own provider keys. Enterprise customers can opt in to key management. Provider charges may apply. |
| Hosted analysis | The hosted service uses its own credentials. Plan quotas apply. |

See [AI providers and data sharing](https://1-sec.dev/docs#ai-providers) before choosing a route. [Pricing](https://1-sec.dev/pricing) lists current quotas and integrations. Webhook alerts are available on all plans. Native PagerDuty and Opsgenie integrations require Enterprise.

---

## Project Structure

```
1-sec/
├── cmd/1sec/
│   ├── main.go               # CLI entry point
│   ├── cmd_up.go             # 1sec up — start engine
│   ├── cmd_enforce.go        # 1sec enforce — SOAR response management
│   ├── cmd_alerts.go         # 1sec alerts — query alerts
│   ├── cmd_archive.go        # 1sec archive — alert storage management
│   ├── cmd_collect.go        # 1sec collect — manage log collectors
│   ├── cmd_dashboard.go      # 1sec dashboard — terminal UI dashboard
│   ├── cmd_scan.go           # 1sec scan — submit payloads
│   ├── cmd_docker.go         # 1sec docker — compose shortcuts
│   ├── cmd_correlator.go     # 1sec correlator — threat chain state
│   ├── cmd_threats.go        # 1sec threats — IP threat scoring
│   ├── cmd_rust.go           # 1sec rust — Rust sidecar status
│   ├── cmd_setup.go          # 1sec setup — guided interactive wizard
│   ├── cmd_doctor.go         # 1sec doctor — health check with fix suggestions
│   ├── cmd_export.go         # Export supported records
│   ├── cmd_profile.go        # Manage named configuration profiles
│   ├── cmd_update.go         # Release checks and update choices
│   └── cmd_uninstall.go      # Removal previews and confirmation
├── internal/
│   ├── core/
│   │   ├── engine.go         # Central engine — orchestration & lifecycle
│   │   ├── bus.go            # NATS JetStream event bus management
│   │   ├── correlator.go     # Multi-module attack chain correlation
│   │   ├── response.go       # SOAR enforcement & action execution
│   │   ├── rustsidecar.go    # Rust pattern-matching sidecar lifecycle
│   │   ├── archiver.go       # Local alert persistence & archival
│   │   └── approval_gate.go  # Human-in-the-loop decision logic
│   ├── modules/              # 16 defense modules (one package each)
│   ├── collect/              # Log collectors (Auth, Nginx, Syslog, etc.)
│   ├── ingest/               # Ingest protocols (Syslog RFC5424/3164)
│   └── api/
│       ├── server.go         # REST API server and middleware
│       └── exposure_handlers.go  # Exposure inventory endpoints
├── rust/
│   └── 1sec-engine/          # High-performance Rust pattern engine
├── configs/                  # Default and example configurations
├── deploy/                   # Docker and Helm deployment
├── docs/                     # Operator guides and release notes
├── packaging/                # Archive documentation and support files
└── install.sh                # Managed Linux installer
```

---

## License

1-SEC is dual-licensed:

- **Open Source** — [AGPLv3](LICENSE) for community use. The core engine and all 16 modules are free to use, modify, and self-host under the terms of the GNU Affero General Public License v3.
- **Commercial License** — available for organizations that need to use 1-SEC without AGPLv3 obligations (e.g., embedding in proprietary products, reselling, or offering as a managed service without source disclosure). Contact [support@driftrail.com](mailto:support@driftrail.com) for details.

You may not rebrand, resell, or offer 1-SEC as a competing commercial product or managed service without a commercial license.

## Contributing

1-SEC does not accept external pull requests at this time. This is to maintain licensing clarity under our dual-license model. Bug reports and feature requests via [Issues](https://github.com/simpleending/1-sec/issues) are welcome and encouraged. See [CONTRIBUTING.md](CONTRIBUTING.md) for details.
