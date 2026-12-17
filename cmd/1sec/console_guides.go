package main

var consoleFeatureGuides = []consoleRow{
	{name: "ai-setup", label: "[Reference] AI setup", hint: "Triage, Deep analysis, BYOK or local prerequisites", page: consoleModelSetupGuide},
	{name: "local", label: "[Reference] Local", hint: "llama.cpp, Ollama, LM Studio, MLX-LM", page: `Local runtimes [Reference]

Choose one engine profile: llama.cpp, Ollama, LM Studio or experimental MLX-LM.
Outside this console, 1sec setup --local-plan llama_cpp prints a disabled example.
Other selectors: ollama, lm_studio, mlx_lm. No runtime is probed here.

One isolated Linux CPU check used llama.cpp b9415 and SmolLM2 360M. It does not verify your runtime, other platforms or other profiles. Local mode has no cloud fallback. Rules run independently.

Related: /providers for capability descriptions; /help for keyboard navigation.`},
	{name: "openrouter", label: "[In development] OpenRouter", hint: "Guarded synthetic advisory check", page: `OpenRouter [In development]

A separate guarded synthetic check is in development, including a DeepSeek model through OpenRouter. Live validation is pending. This build does not connect to OpenRouter, select a model, or accept a key here.

Related: /providers for capability descriptions; /local for local advisory profiles.`},
	{name: "rules-only", label: "[Reference] Rules only", hint: "Setup plan, new local dry-run file", page: `Rules-only setup [Reference]

Outside this console, 1sec setup --plan shows a no-execution plan. After review, 1sec setup --rules-only --config ./new-rules.yaml writes only to a new file. The draft starts in dry run with model analysis off; it does not start the engine.

Related: /setup for flags; /doctor for a diagnostic plan. Enter here displays help only.`},
	{name: "dashboard-sync", label: "[Reference] Fleet reports", hint: "Dashboard sync and cloud reporting", page: `Fleet reporting [Reference]

The existing dashboard command shows a configured engine in the terminal. Optional cloud reporting is configured separately. This console cannot check readiness, sync telemetry or verify that reporting is enabled.

Related: /dashboard for current flags; /status for the status command.`},
}
