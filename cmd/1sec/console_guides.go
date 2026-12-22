package main

var consoleFeatureGuides = []consoleRow{
	{name: "ai-plan", label: "AI setup plan", hint: "Read the offline setup plan", keywords: "ai setup", page: consoleAdmittedAIHelp},
	{name: "openrouter-setup", label: "OpenRouter setup help", hint: "Managed advisory on Linux", keywords: "open router model catalog triage deep analysis", page: `OpenRouter setup

OpenRouter on a Linux systemd host is opt-in. The administrator manages a dedicated service credential and reviews the allowed model and route for each purpose.

Inside the administrator's dedicated settings service, use one of:
1sec console --openrouter-purpose-settings triage
1sec console --openrouter-purpose-settings deep_analysis

The settings session can prepare an inactive draft. The administrator reviews and applies it separately. See docs/openrouter-systemd.md for the managed-service setup.

This help opens no provider connection and reads no credentials.`},
	{name: "rules-only", label: "Rules only setup help", hint: "Setup plan, new local dry-run file", page: `Rules-only setup

Outside this console, 1sec setup --plan shows a no-execution plan. After review, 1sec setup --rules-only --config ./new-rules.yaml writes only to a new file. The file starts in dry run with model analysis off; it does not start the engine.

Related: /setup for flags; /doctor for a diagnostic plan. Enter here displays help only.`},
	{name: "dashboard-sync", label: "Dashboard reporting help", hint: "Open dashboard and status help", keywords: "fleet reports dashboard sync", page: `Dashboard reporting help

1sec dashboard polls the configured engine. Use --refresh 1s to watch changes, or --once --full for a detailed snapshot. Rates require two readings from the same bus. Optional cloud reporting needs separate configuration. Opening this help does not connect to an engine, sync telemetry or verify reporting.

Related: /dashboard for current flags; /status for the status command.`},
	{name: "file-history", label: "File history help", hint: "Read about returns and matches", keywords: "hunter digest file return writer", page: `File history

Run 1sec correlator or 1sec dashboard --once --full outside the console. Use 1sec dashboard --view correlations --once for details. Check the reporting source, reader gaps and observation times before following linked alerts.

A return needs a recorded removal and a later creation. The optional Rust index compares reported evidence. A stale or disabled index cannot tell you what is on disk.

Related: /correlator and /dashboard. This page reads no files.`},
	{name: "workload-holds", label: "Workload holds help", hint: "Check a gateway pause", keywords: "gateway pause release rate denials", page: `Workload holds

Run 1sec dashboard --once --full to inspect enrolled workloads. Use 1sec dashboard --view holds --once for local workload state. An authorized operator may run --action pause-hold or release-hold with --target, --revision and --confirm. Check the revision and expiry. If the result is uncertain, refresh before deciding again.

A pause affects future gateway requests for that dedicated identity. Check the receiving service separately for work already in progress. Holds clear on restart.

Related: /protect and /dashboard. This page cannot pause or release a workload.`},
}

const consoleAdmittedAIHelp = `AI setup review

Rules do not need AI. Use 1sec setup --plan for a no-execution walkthrough.
Triage and Deep analysis can be configured independently on the host. A named, enrolled operator must follow the host policy when managed credentials are required.

This console shows only capabilities admitted by its trusted host. It cannot enable a provider, check a connection or enter a credential; do not enter keys here.
No automatic fallback. Rule-based detection continues independently; AI advice does not authorize actions.

Related: /rules-only and /help. This review performs no write, probe or provider connection.`
