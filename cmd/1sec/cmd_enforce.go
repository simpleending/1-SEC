package main

// ---------------------------------------------------------------------------
// cmd_enforce.go — manage the automated response / enforcement layer
//
// Subcommands:
//   1sec enforce status          — show enforcement engine status & stats
//   1sec enforce policies        — list all response policies
//   1sec enforce history         — show response action history
//   1sec enforce enable <module> — enable enforcement for a module
//   1sec enforce disable <module>— disable enforcement for a module
//   1sec enforce dry-run [on|off]— toggle global dry-run mode
//   1sec enforce test <module>   — simulate an alert and show what would happen
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func cmdEnforce(args []string) {
	if len(args) == 0 {
		cmdEnforceUsage()
		os.Exit(0)
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "status":
		cmdEnforceStatus(subArgs)
	case "policies":
		cmdEnforcePolicies(subArgs)
	case "history":
		cmdEnforceHistory(subArgs)
	case "block":
		cmdEnforceBlock(subArgs)
	case "undo":
		cmdEnforceUndo(subArgs)
	case "enable":
		cmdEnforceToggle(subArgs, true)
	case "disable":
		cmdEnforceToggle(subArgs, false)
	case "dry-run":
		cmdEnforceDryRun(subArgs)
	case "test":
		cmdEnforceTest(subArgs)
	case "preset":
		cmdEnforcePreset(subArgs)
	case "webhooks":
		cmdEnforceWebhooks(subArgs)
	case "approvals":
		cmdEnforceApprovals(subArgs)
	case "batching":
		cmdEnforceBatching(subArgs)
	case "escalations":
		cmdEnforceEscalations(subArgs)
	case "chains":
		cmdEnforceChains(subArgs)
	default:
		fmt.Fprintf(os.Stderr, red("error: ")+"unknown enforce subcommand %q\n\n", subcmd)
		cmdEnforceUsage()
		os.Exit(1)
	}
}

func cmdEnforceUsage() {
	fmt.Fprintf(os.Stderr, `%s — automated threat response management

%s
  1sec enforce <subcommand> [flags]

%s
  status              Show enforcement engine status and statistics
  policies            List all configured response policies
  history             Show response action execution history
  block   <address>   Block one address or an IPv4 range such as 203.0.113.0/24
  undo    <target>    Remove the block of an address or range, or put a moved mail back
  enable  <module>    Enable enforcement for a specific module
  disable <module>    Disable enforcement for a specific module
  dry-run [on|off]    Toggle global dry-run mode
  test    <module>    Simulate an alert to preview enforcement actions
  preset  <name>      Preview a preset or generate a new dry-run config
  webhooks            Webhook dispatcher stats, dead letters, and retry
  approvals           Manage pending human approval gates
  batching            Alert batcher stats and active batches
  escalations         Escalation timer stats and tracked alerts
  chains              Action chain definitions and execution records

%s
  lax        Log and webhook only. Never blocks, kills, or quarantines.
             Safe for initial rollout and auditing.
  safe       Log + webhook for most modules. Blocks only CRITICAL
             sign-in, network and ransomware alerts, password guessing and
             port scans. Kills only confirmed ransomware.
             This is the DEFAULT preset shipped with 1SEC.
  balanced   Blocks IPs and kills processes on HIGH.
             Good default for production environments.
  strict     Aggressive enforcement on MEDIUM+. Short cooldowns,
             high rate limits. For high-security environments.
  vps-agent  Purpose-built for VPS-hosted AI agents (OpenClaw,
             Moltbot, Manus). Aggressive on auth, LLM firewall,
             containment, runtime, and supply chain. Standalone
             profile, not part of the escalation ladder.

  Recommended progression: lax → safe → balanced → strict
  Note: vps-agent is a standalone profile for AI agent deployments.

%s
  --host     API host (default: from config or 127.0.0.1)
  --port     API port (default: from config or 1780)
  --config   Config file path
  --api-key  API key for authentication
  --format   Output format: table, json (default: table)

%s
  1sec enforce status
  1sec enforce policies --format json
  1sec enforce history --limit 20 --module network_guardian
  1sec enforce enable ransomware
  1sec enforce disable auth_fortress
  1sec enforce dry-run on
  1sec enforce test injection_shield
  1sec enforce preset balanced --show
  1sec enforce preset balanced --config ./balanced-dry-run.yaml
  1sec enforce webhooks stats
  1sec enforce webhooks dead-letters
  1sec enforce webhooks retry <id>
  1sec enforce approvals pending
  1sec enforce approvals approve <id>
  1sec enforce approvals reject <id>
  1sec enforce approvals history
  1sec enforce batching
  1sec enforce escalations
  1sec enforce chains list
  1sec enforce chains records
`,
		bold("1sec enforce"),
		bold("USAGE"),
		bold("SUBCOMMANDS"),
		bold("PRESETS"),
		bold("FLAGS"),
		bold("EXAMPLES"),
	)
}

func cmdEnforceStatus(args []string) {
	fs := flag.NewFlagSet("enforce status", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/status", key)
	if err != nil {
		errorf("fetching enforcement status: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("reading enforcement status: %v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	fmt.Fprintf(os.Stdout, "\n%s\n\n", bold("Enforcement Engine Status"))

	enabled, _ := data["enabled"].(bool)
	dryRun, _ := data["dry_run"].(bool)
	preset, _ := data["preset"].(string)

	if enabled {
		fmt.Fprintf(os.Stdout, "  Status:    %s\n", green("ACTIVE"))
	} else {
		fmt.Fprintf(os.Stdout, "  Status:    %s\n", red("DISABLED"))
	}

	if !enabled {
		fmt.Fprintf(os.Stdout, "  Mode:      %s\n", dim("no actions run"))
	} else if dryRun {
		fmt.Fprintf(os.Stdout, "  Mode:      %s %s\n", yellow("DRY RUN"), dim("(actions are simulated, not executed)"))
	} else {
		fmt.Fprintf(os.Stdout, "  Mode:      %s\n", green("LIVE"))
	}

	if preset != "" {
		fmt.Fprintf(os.Stdout, "  Preset:    %s\n", bold(preset))
	} else {
		fmt.Fprintf(os.Stdout, "  Preset:    %s\n", dim("custom"))
	}

	if stats, ok := data["stats"].(map[string]interface{}); ok {
		fmt.Fprintf(os.Stdout, "  Policies:  %v\n", stats["total_policies"])
		fmt.Fprintf(os.Stdout, "  Actions:   %v\n", stats["total_records"])

		if byStatus, ok := stats["by_status"].(map[string]interface{}); ok {
			parts := make([]string, 0)
			for k, v := range byStatus {
				parts = append(parts, fmt.Sprintf("%s=%v", k, v))
			}
			if len(parts) > 0 {
				fmt.Fprintf(os.Stdout, "  Breakdown: %s\n", strings.Join(parts, ", "))
			}
		}
	}
	fmt.Println()
}

func cmdEnforcePolicies(args []string) {
	fs := flag.NewFlagSet("enforce policies", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/policies", key)
	if err != nil {
		errorf("fetching policies: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	policies, _ := data["policies"].(map[string]interface{})
	if len(policies) == 0 {
		fmt.Fprintf(os.Stdout, "\n%s No enforcement policies configured.\n", yellow("⚠"))
		fmt.Fprintf(os.Stdout, "  Add policies to the 'enforcement' section of your config file.\n\n")
		return
	}

	// The switch for all policies wins over the ones of a policy.
	allDry, known := globalDryRun(base, key)
	if known && allDry {
		fmt.Fprintf(os.Stdout, "\n%s Dry run is on for all policies: actions are simulated, not executed.\n", yellow("⚠"))
	}

	tbl := NewTable(os.Stdout, "MODULE", "ENABLED", "DRY RUN", "MIN SEVERITY", "ACTIONS", "COOLDOWN", "RATE LIMIT")
	for _, module := range slices.Sorted(maps.Keys(policies)) {
		p, _ := policies[module].(map[string]interface{})
		enabled := fmt.Sprintf("%v", p["enabled"])
		dryRun := fmt.Sprintf("%v", p["dry_run"])
		minSev := fmt.Sprintf("%v", p["min_severity"])
		actions, _ := p["actions"].([]interface{})
		actionCount := fmt.Sprintf("%d", len(actions))
		cooldown := waitingTime(p["cooldown"])
		rateLimit := fmt.Sprintf("%v/min", p["max_actions_per_min"])

		if enabled == "true" {
			enabled = green("✓")
		} else {
			enabled = red("✗")
		}
		if dryRun == "true" || allDry {
			dryRun = yellow("yes")
		} else {
			dryRun = dim("no")
		}

		tbl.AddRow(module, enabled, dryRun, minSev, actionCount, cooldown, rateLimit)
	}
	fmt.Println()
	tbl.Render()
	fmt.Println()
}

func globalDryRun(base, key string) (on, known bool) {
	resp, err := doGet(base+"/api/v1/enforce/status", key)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	var data map[string]interface{}
	if readAnswer(resp, &data) != nil {
		return false, false
	}
	on, known = data["dry_run"].(bool)
	return on, known
}

// waitingTime writes a duration as the engine sends it, in nanoseconds, the way
// a person would: 10m, 1h30m or 45s.
func waitingTime(value any) string {
	nanoseconds, ok := value.(float64)
	if !ok {
		return "?"
	}
	text := time.Duration(nanoseconds).String()
	if strings.HasSuffix(text, "m0s") {
		text = strings.TrimSuffix(text, "0s")
	}
	if strings.HasSuffix(text, "h0m") {
		text = strings.TrimSuffix(text, "0m")
	}
	return text
}

func cmdEnforceHistory(args []string) {
	fs := flag.NewFlagSet("enforce history", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	limit := fs.Int("limit", 50, "Max records to show")
	module := fs.String("module", "", "Filter by module name")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	url := fmt.Sprintf("%s/api/v1/enforce/history?limit=%d", base, *limit)
	if *module != "" {
		url += "&module=" + *module
	}

	resp, err := doGet(url, key)
	if err != nil {
		errorf("fetching enforcement history: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	renderExecutorHistoryTable(os.Stdout, data)
}

func renderExecutorHistoryTable(out io.Writer, data map[string]any) {
	records, note := executorHistoryRows(data)
	if note != "" {
		fmt.Fprintln(out, note)
		return
	}
	fmt.Fprintln(out, executorHistoryLimit)

	tbl := NewTable(out, "TIME", "MODULE", "ACTION", "TARGET", "EXECUTOR STATUS", "DURATION", "DETAILS")
	for _, rRaw := range records {
		r, ok := rRaw.(map[string]interface{})
		if !ok || r == nil {
			tbl.AddRow("", "", "", "", "unknown", "", "unreadable executor record")
			continue
		}
		ts := fmt.Sprintf("%v", r["timestamp"])
		if len(ts) > 19 {
			ts = ts[:19]
		}
		mod := fmt.Sprintf("%v", r["module"])
		action := fmt.Sprintf("%v", r["action"])
		target := fmt.Sprintf("%v", r["target"])
		status := executorStatusLabel(r["status"])
		dur := fmt.Sprintf("%vms", r["duration_ms"])
		details := fmt.Sprintf("%v", r["details"])
		if len(details) > 50 {
			details = details[:50] + "..."
		}

		switch status {
		case "SUCCESS":
			status = green(status)
		case "FAILED":
			status = red(status)
		case "DRY_RUN":
			status = yellow(status)
		case "COOLDOWN", "SKIPPED":
			status = dim(status)
		}

		tbl.AddRow(ts, mod, action, target, status+rollbackHistoryNote(r), dur, details)
	}
	fmt.Fprintln(out)
	tbl.Render()
	fmt.Fprintln(out)
}

func cmdEnforceToggle(args []string, enable bool) {
	fs := flag.NewFlagSet("enforce toggle", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	parseAnywhere(fs, args)

	if len(fs.Args()) == 0 {
		errorf("module name required. Usage: 1sec enforce %s <module>",
			map[bool]string{true: "enable", false: "disable"}[enable])
	}

	moduleName := fs.Args()[0]
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	action := "enable"
	if !enable {
		action = "disable"
	}

	url := fmt.Sprintf("%s/api/v1/enforce/policies/%s/%s", base, moduleName, action)
	resp, err := doPost(url, key, nil)
	if err != nil {
		errorf("%sing enforcement for %s: %v", action, moduleName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		if enable {
			fmt.Fprintf(os.Stdout, "%s Enforcement %s for module %s\n", green("✓"), green("enabled"), bold(moduleName))
		} else {
			fmt.Fprintf(os.Stdout, "%s Enforcement %s for module %s\n", green("✓"), red("disabled"), bold(moduleName))
		}
	} else {
		errorf("failed: %v", readAnswer(resp, nil))
	}
}

func cmdEnforceDryRun(args []string) {
	fs := flag.NewFlagSet("enforce dry-run", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	parseAnywhere(fs, args)

	if len(fs.Args()) == 0 {
		errorf("specify 'on' or 'off'. Usage: 1sec enforce dry-run [on|off]")
	}

	mode := strings.ToLower(fs.Args()[0])
	if mode != "on" && mode != "off" {
		errorf("invalid mode %q — use 'on' or 'off'", mode)
	}

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	url := fmt.Sprintf("%s/api/v1/enforce/dry-run/%s", base, mode)
	resp, err := doPost(url, key, nil)
	if err != nil {
		errorf("setting dry-run mode: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		if mode == "on" {
			fmt.Fprintf(os.Stdout, "%s Global dry-run mode %s — no enforcement actions will be executed\n", green("✓"), yellow("ENABLED"))
		} else {
			fmt.Fprintf(os.Stdout, "%s Global dry-run mode %s — enforcement actions are now LIVE\n", green("✓"), green("DISABLED"))
		}
	} else {
		errorf("dry-run mode was not changed: %v", readAnswer(resp, nil))
	}
}

func cmdEnforceTest(args []string) {
	fs := flag.NewFlagSet("enforce test", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	severity := fs.String("severity", "HIGH", "Simulated alert severity")
	format := fs.String("format", "table", "Output format: table, json")
	parseAnywhere(fs, args)

	if len(fs.Args()) == 0 {
		errorf("module name required. Usage: 1sec enforce test <module> [--severity HIGH]")
	}

	moduleName := fs.Args()[0]
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	url := fmt.Sprintf("%s/api/v1/enforce/test/%s?severity=%s", base, moduleName, *severity)
	resp, err := doPost(url, key, nil)
	if err != nil {
		errorf("testing enforcement for %s: %v", moduleName, err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	fmt.Fprintf(os.Stdout, "\n%s Enforcement test for module %s (severity=%s)\n\n",
		bold("▸"), bold(moduleName), *severity)

	actions, _ := data["actions"].([]interface{})
	if len(actions) == 0 {
		fmt.Fprintf(os.Stdout, "  %s No actions would be triggered for this severity level.\n\n", yellow("⚠"))
		return
	}

	for i, aRaw := range actions {
		a, _ := aRaw.(map[string]interface{})
		fmt.Fprintf(os.Stdout, "  %d. %s %s\n", i+1, bold(fmt.Sprintf("%v", a["action"])), dim(fmt.Sprintf("(min_severity=%v)", a["min_severity"])))
		if desc, ok := a["description"].(string); ok && desc != "" {
			fmt.Fprintf(os.Stdout, "     %s\n", desc)
		}
		if params, ok := a["params"].(map[string]interface{}); ok && len(params) > 0 {
			for k, v := range params {
				fmt.Fprintf(os.Stdout, "     %s: %v\n", dim(k), v)
			}
		}
	}
	fmt.Println()
}

func cmdEnforcePreset(args []string) {
	if err := runEnforcePreset(args, os.Stdout, os.Stderr, generatePresetConfig); err != nil {
		errorf("%v", err)
	}
}

type enforcePresetOptions struct {
	name, configPath, format, quarantine string
	show, dryRun, dryRunSet              bool
}

func parseEnforcePreset(args []string) (enforcePresetOptions, error) {
	opts := enforcePresetOptions{format: "table"}
	fs := flag.NewFlagSet("enforce preset", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	duplicateConfig := false
	fs.Func("config", "Config file path (once)", func(value string) error {
		if opts.configPath != "" {
			// Keep the original choice and reject without echoing another path.
			duplicateConfig = true
			return nil
		}
		if strings.TrimSpace(value) == "" || strings.HasPrefix(value, "-") {
			return fmt.Errorf("--config needs a file path, not another flag")
		}
		opts.configPath = value
		return nil
	})
	fs.Func("quarantine", "File review policy for a new draft", func(value string) error {
		if opts.quarantine != "" || value == "" {
			return fmt.Errorf("choose one quarantine policy")
		}
		opts.quarantine = value
		return nil
	})
	fs.Func("format", "Output format: table, json", func(value string) error {
		switch kind := strings.ToLower(strings.TrimSpace(value)); kind {
		case "table", "json":
			opts.format = kind
			return nil
		default:
			return fmt.Errorf("--format must be table or json")
		}
	})
	// A positive safety flag cannot silently be turned off by a duplicate.
	for _, b := range []struct {
		name, help  string
		destination *bool
	}{
		{"show", "Show preset policies without applying", &opts.show},
		{"dry-run", "Enable dry-run mode with the preset", &opts.dryRun},
	} {
		set := false
		fs.BoolFunc(b.name, b.help, func(value string) error {
			v, err := strconv.ParseBool(value)
			if err != nil {
				return err
			}
			if set && v != *b.destination {
				return fmt.Errorf("conflicting --%s flags", b.name)
			}
			*b.destination, set = v, true
			if b.name == "dry-run" {
				opts.dryRunSet = true
			}
			return nil
		})
	}
	parse := func(flags []string) error {
		err := fs.Parse(flags)
		if duplicateConfig {
			return fmt.Errorf("choose only one --config path")
		}
		return err
	}
	if err := parse(args); err != nil {
		return opts, err
	}
	tail := fs.Args()
	if len(tail) == 0 {
		return opts, nil
	}
	opts.name = strings.ToLower(tail[0])
	if len(tail) > 1 {
		// flag stops at the name. A delimiter before it makes the rest literal.
		if n := len(args) - len(tail); n > 0 && args[n-1] == "--" {
			return opts, fmt.Errorf("unexpected arguments after the preset name")
		}
		if err := parse(tail[1:]); err != nil {
			return opts, err
		}
		if fs.NArg() != 0 {
			return opts, fmt.Errorf("unexpected arguments after the preset name")
		}
	}
	return opts, nil
}

func runEnforcePreset(args []string, out, notices io.Writer, generate func(string, string, *core.PresetBundle) error) error {
	opts, err := parseEnforcePreset(args)
	if err == flag.ErrHelp || (err == nil && opts.name == "") {
		fmt.Fprintf(notices, "%s Available presets:\n\n", bold("1sec enforce preset"))
		fmt.Fprintf(notices, "  %-12s  %s\n", green("lax"), "Log + webhook only. Never blocks or kills. Observe mode.")
		fmt.Fprintf(notices, "  %-12s  %s\n", cyan("safe"), "Log + webhook for most modules. Blocks only CRITICAL sign-in, network and ransomware alerts, password guessing and port scans. (DEFAULT)")
		fmt.Fprintf(notices, "  %-12s  %s\n", yellow("balanced"), "Block and kill on HIGH. Good production default.")
		fmt.Fprintf(notices, "  %-12s  %s\n", red("strict"), "Aggressive enforcement on MEDIUM+. High-security environments.")
		fmt.Fprintf(notices, "  %-12s  %s\n", cyan("vps-agent"), "Purpose-built for VPS-hosted AI agents (OpenClaw, Moltbot, Manus).")
		fmt.Fprintf(notices, "\n%s lax → safe → balanced → strict\n", dim("  Recommended progression:"))
		fmt.Fprintf(notices, "%s vps-agent is a standalone profile, not part of the escalation ladder.\n", dim("  Note:"))
		fmt.Fprintln(notices, "\nPreview:  1sec enforce preset balanced --show")
		fmt.Fprintln(notices, "Generate: 1sec enforce preset balanced --config ./balanced-dry-run.yaml")
		fmt.Fprintln(notices, "File quarantine in new balanced, strict and vps-agent drafts requires review by default.")
		fmt.Fprintln(notices, "Choose --quarantine auto-high or auto-critical for eligible actions at or above that level.")
		fmt.Fprintln(notices, "Only a new dry-run file can be generated; existing configs are never replaced.")
		return nil
	}
	if err != nil {
		return err
	}

	presetName := opts.name
	bundle, err := draftPreset(presetName, opts.quarantine)
	if err != nil {
		return err
	}

	policies := bundle.Policies
	if opts.show {
		if opts.format == "json" {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			preview := map[string]interface{}{"preset": presetName, "policies": policies}
			if bundle.ApprovalGate != nil {
				preview["approval_gate"] = bundle.ApprovalGate
			}
			return enc.Encode(preview)
		}

		fmt.Fprintf(out, "\n%s preset — %d module policies:\n\n", bold(strings.ToUpper(presetName)), len(policies))
		tbl := NewTable(out, "MODULE", "MIN SEVERITY", "ACTIONS", "COOLDOWN", "RATE LIMIT")
		for module, p := range policies {
			actionNames := make([]string, 0, len(p.Actions))
			for _, a := range p.Actions {
				actionNames = append(actionNames, a.Action)
			}
			tbl.AddRow(
				module,
				p.MinSeverity,
				strings.Join(actionNames, ", "),
				fmt.Sprintf("%ds", p.CooldownSeconds),
				fmt.Sprintf("%d/min", p.MaxActionsPerMin),
			)
		}
		tbl.Render()
		if bundle.ApprovalGate != nil {
			if threshold := bundle.ApprovalGate.AutoApproveAbove; threshold != "" {
				fmt.Fprintf(out, "Eligible file quarantine is automatic at %s or higher after dry run ends. Lower eligible levels need review.\n", threshold)
			} else {
				fmt.Fprintln(out, "New drafts require approval for file quarantine even after dry run ends.")
			}
		}
		fmt.Fprintln(out)
		return nil
	}

	if opts.configPath == "" {
		return fmt.Errorf("existing configs are not updated by this command; preview with --show or choose a new --config path for a dry-run draft")
	}
	if opts.dryRunSet && !opts.dryRun {
		return fmt.Errorf("preset drafts must be dry-run; omit --dry-run=false")
	}
	if err := generate(opts.configPath, presetName, bundle); err != nil {
		return fmt.Errorf("generating preset draft: %w", err)
	}

	fmt.Fprintf(out, "%s Wrote %s preset draft (%d module policies, mode: %s) to %s\n",
		green("✓"), bold(presetName), len(policies), yellow("DRY RUN"), opts.configPath)
	fmt.Fprintln(out, "This new file does not copy or alter existing settings. Review it before use.")
	return nil
}

// ---------------------------------------------------------------------------
// Webhook dispatcher subcommands
// ---------------------------------------------------------------------------

func cmdEnforceWebhooks(args []string) {
	if len(args) == 0 {
		// Default to stats
		cmdEnforceWebhooksStats(args)
		return
	}

	switch args[0] {
	case "stats":
		cmdEnforceWebhooksStats(args[1:])
	case "dead-letters":
		cmdEnforceWebhooksDeadLetters(args[1:])
	case "retry":
		cmdEnforceWebhooksRetry(args[1:])
	default:
		fmt.Fprintf(os.Stderr, red("error: ")+"unknown webhooks subcommand %q\n", args[0])
		fmt.Fprintf(os.Stderr, "Usage: 1sec enforce webhooks [stats|dead-letters|retry <id>]\n")
		os.Exit(1)
	}
}

func cmdEnforceWebhooksStats(args []string) {
	fs := flag.NewFlagSet("enforce webhooks stats", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/webhooks/stats", key)
	if err != nil {
		errorf("fetching webhook stats: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	fmt.Fprintf(os.Stdout, "\n%s\n\n", bold("Webhook Dispatcher Stats"))
	if _, ok := data["queue_depth"]; ok {
		fmt.Fprintf(os.Stdout, "  Queue Depth:    %v / %v\n", data["queue_depth"], data["queue_capacity"])
		fmt.Fprintf(os.Stdout, "  Dead Letters:   %v\n", data["dead_letters"])
		fmt.Fprintf(os.Stdout, "  Open Circuits:  %v\n", data["open_circuits"])
		fmt.Fprintf(os.Stdout, "  Workers:        %v\n", data["workers"])
		fmt.Fprintf(os.Stdout, "  Max Retries:    %v\n", data["max_retries"])
	} else {
		fmt.Fprintf(os.Stdout, "  Webhooks:       not configured\n")
	}
	renderAlertOutputs(os.Stdout, data["outputs"])
	fmt.Println()
}

func cmdEnforceWebhooksDeadLetters(args []string) {
	fs := flag.NewFlagSet("enforce webhooks dead-letters", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	limit := fs.Int("limit", 20, "Max entries to show")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	url := fmt.Sprintf("%s/api/v1/enforce/webhooks/dead-letters?limit=%d", base, *limit)
	resp, err := doGet(url, key)
	if err != nil {
		errorf("fetching dead letters: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	entries, _ := data["dead_letters"].([]interface{})
	if len(entries) == 0 {
		fmt.Fprintf(os.Stdout, "\n%s No dead letter entries.\n\n", dim("▸"))
		return
	}

	tbl := NewTable(os.Stdout, "ID", "URL", "ATTEMPTS", "LAST ERROR", "FAILED AT")
	for _, eRaw := range entries {
		e, _ := eRaw.(map[string]interface{})
		delivery, _ := e["delivery"].(map[string]interface{})
		id := fmt.Sprintf("%v", delivery["id"])
		dlURL := fmt.Sprintf("%v", delivery["url"])
		if len(dlURL) > 40 {
			dlURL = dlURL[:40] + "..."
		}
		attempts := fmt.Sprintf("%v", delivery["attempts"])
		lastErr := fmt.Sprintf("%v", e["last_error"])
		if len(lastErr) > 40 {
			lastErr = lastErr[:40] + "..."
		}
		failedAt := fmt.Sprintf("%v", e["failed_at"])
		if len(failedAt) > 19 {
			failedAt = failedAt[:19]
		}
		tbl.AddRow(id, dlURL, attempts, lastErr, failedAt)
	}
	fmt.Println()
	tbl.Render()
	fmt.Println()
}

func cmdEnforceWebhooksRetry(args []string) {
	fs := flag.NewFlagSet("enforce webhooks retry", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	parseAnywhere(fs, args)

	if len(fs.Args()) == 0 {
		errorf("dead letter ID required. Usage: 1sec enforce webhooks retry <id>")
	}

	dlID := fs.Args()[0]
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doPost(base+"/api/v1/enforce/webhooks/retry/"+url.PathEscape(dlID), key, nil)
	if err != nil {
		errorf("retrying dead letter: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		fmt.Fprintf(os.Stdout, "%s Dead letter %s re-enqueued for delivery\n", green("✓"), bold(dlID))
	} else {
		errorf("retry failed: %v", readAnswer(resp, nil))
	}
}

// ---------------------------------------------------------------------------
// Approval gate subcommands
// ---------------------------------------------------------------------------

func cmdEnforceApprovals(args []string) {
	if len(args) == 0 {
		cmdEnforceApprovalsPending(args)
		return
	}

	switch args[0] {
	case "pending":
		cmdEnforceApprovalsPending(args[1:])
	case "approve":
		cmdEnforceApprovalsDecide(args[1:], true)
	case "reject":
		cmdEnforceApprovalsDecide(args[1:], false)
	case "history":
		cmdEnforceApprovalsHistory(args[1:])
	default:
		fmt.Fprintf(os.Stderr, red("error: ")+"unknown approvals subcommand %q\n", args[0])
		fmt.Fprintf(os.Stderr, "Usage: 1sec enforce approvals [pending|approve <id>|reject <id>|history]\n")
		os.Exit(1)
	}
}

func cmdEnforceApprovalsPending(args []string) {
	fs := flag.NewFlagSet("enforce approvals pending", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/approvals/pending", key)
	if err != nil {
		errorf("fetching pending approvals: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	pending, _ := data["pending"].([]interface{})
	if len(pending) == 0 {
		fmt.Fprintf(os.Stdout, "\n%s No actions pending approval.\n\n", dim("▸"))
		return
	}

	tbl := NewTable(os.Stdout, "ID", "MODULE", "ACTION", "TARGET", "ALERT", "EXPIRES")
	for _, pRaw := range pending {
		p, _ := pRaw.(map[string]interface{})
		id := fmt.Sprintf("%v", p["id"])
		mod := fmt.Sprintf("%v", p["module"])
		action := fmt.Sprintf("%v", p["action"])
		target := fmt.Sprintf("%v", p["target"])
		alertID := fmt.Sprintf("%v", p["alert_id"])
		if len(alertID) > 12 {
			alertID = alertID[:12]
		}
		expires := fmt.Sprintf("%v", p["expires_at"])
		if len(expires) > 19 {
			expires = expires[:19]
		}
		tbl.AddRow(id, mod, yellow(action), target, alertID, expires)
	}
	fmt.Println()
	fmt.Fprintf(os.Stdout, "%s %d action(s) awaiting human approval:\n\n", yellow("⚠"), len(pending))
	tbl.Render()
	fmt.Fprintf(os.Stdout, "\nApprove: 1sec enforce approvals approve <id>\nReject:  1sec enforce approvals reject <id>\n\n")
}

func cmdEnforceApprovalsDecide(args []string, approve bool) {
	fs := flag.NewFlagSet("enforce approvals decide", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	decidedBy := fs.String("by", "", "Deprecated: the engine derives audit attribution from authenticated credentials.")
	parseAnywhere(fs, args)

	action := "approve"
	if !approve {
		action = "reject"
	}

	if len(fs.Args()) != 1 {
		errorf("exactly one approval ID required. Usage: 1sec enforce approvals %s <id>", action)
	}

	approvalID := fs.Args()[0]
	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	var payload []byte
	if *decidedBy != "" {
		fmt.Fprintln(os.Stderr, "Note: --by is ignored; the engine records the authenticated operator.")
	}

	path, err := approvalDecisionPath(action, approvalID)
	if err != nil {
		errorf("%v", err)
	}
	url := base + path
	resp, err := doPost(url, key, payload)
	if err != nil {
		errorf("%sing approval: %v", action, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		if approve {
			fmt.Fprintf(os.Stdout, "%s Action %s — approval recorded; inspect action history for the outcome\n", green("✓ APPROVED"), bold(approvalID))
		} else {
			fmt.Fprintf(os.Stdout, "%s Action %s — blocked\n", red("✗ REJECTED"), bold(approvalID))
		}
	} else {
		errorf("failed: %v", readAnswer(resp, nil))
	}
}

func cmdEnforceApprovalsHistory(args []string) {
	fs := flag.NewFlagSet("enforce approvals history", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	limit := fs.Int("limit", 20, "Max entries to show")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	url := fmt.Sprintf("%s/api/v1/enforce/approvals/history?limit=%d", base, *limit)
	resp, err := doGet(url, key)
	if err != nil {
		errorf("fetching approval history: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	entries, _ := data["history"].([]interface{})
	if len(entries) == 0 {
		fmt.Fprintf(os.Stdout, "\n%s No approval history yet.\n\n", dim("▸"))
		return
	}

	tbl := NewTable(os.Stdout, "ID", "MODULE", "ACTION", "STATUS", "DECIDED BY", "DECIDED AT")
	for _, eRaw := range entries {
		e, _ := eRaw.(map[string]interface{})
		id := fmt.Sprintf("%v", e["id"])
		if len(id) > 12 {
			id = id[:12]
		}
		mod := fmt.Sprintf("%v", e["module"])
		action := fmt.Sprintf("%v", e["action"])
		status := fmt.Sprintf("%v", e["status"])
		decidedBy := fmt.Sprintf("%v", e["decided_by"])
		decidedAt := fmt.Sprintf("%v", e["decided_at"])
		if len(decidedAt) > 19 {
			decidedAt = decidedAt[:19]
		}

		switch status {
		case "approved":
			status = green(status)
		case "rejected":
			status = red(status)
		case "expired":
			status = yellow(status)
		}

		tbl.AddRow(id, mod, action, status, decidedBy, decidedAt)
	}
	fmt.Println()
	tbl.Render()
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Alert batching subcommand
// ---------------------------------------------------------------------------

func cmdEnforceBatching(args []string) {
	fs := flag.NewFlagSet("enforce batching", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/batching/stats", key)
	if err != nil {
		errorf("fetching batching stats: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	fmt.Fprintf(os.Stdout, "\n%s\n\n", bold("Alert Batcher Stats"))

	enabled, _ := data["enabled"].(bool)
	if enabled {
		fmt.Fprintf(os.Stdout, "  Status:         %s\n", green("ENABLED"))
	} else {
		fmt.Fprintf(os.Stdout, "  Status:         %s\n", red("DISABLED"))
	}
	fmt.Fprintf(os.Stdout, "  Window:         %vs\n", data["window_seconds"])
	fmt.Fprintf(os.Stdout, "  Max Batch Size: %v\n", data["max_batch_size"])
	fmt.Fprintf(os.Stdout, "  Active Batches: %v\n", data["active_batches"])

	batches, _ := data["batches"].([]interface{})
	if len(batches) > 0 {
		fmt.Fprintf(os.Stdout, "\n  %s\n", bold("Active Batches:"))
		for _, bRaw := range batches {
			b, _ := bRaw.(map[string]interface{})
			fmt.Fprintf(os.Stdout, "    %-30s  alerts=%v  highest=%v\n",
				dim(fmt.Sprintf("%v", b["key"])),
				b["alert_count"],
				b["highest_sev"])
		}
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Escalation subcommand
// ---------------------------------------------------------------------------

func cmdEnforceEscalations(args []string) {
	fs := flag.NewFlagSet("enforce escalations", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/escalations/stats", key)
	if err != nil {
		errorf("fetching escalation stats: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	fmt.Fprintf(os.Stdout, "\n%s\n\n", bold("Escalation Manager Stats"))

	enabled, _ := data["enabled"].(bool)
	if enabled {
		fmt.Fprintf(os.Stdout, "  Status:          %s\n", green("ENABLED"))
	} else {
		fmt.Fprintf(os.Stdout, "  Status:          %s\n", red("DISABLED"))
	}
	fmt.Fprintf(os.Stdout, "  Tracked Alerts:  %v\n", data["tracked_alerts"])

	alerts, _ := data["alerts"].([]interface{})
	if len(alerts) > 0 {
		fmt.Fprintf(os.Stdout, "\n  %s\n", bold("Tracked Alerts:"))
		tbl := NewTable(os.Stdout, "ALERT ID", "MODULE", "SEVERITY", "ESCALATIONS")
		for _, aRaw := range alerts {
			a, _ := aRaw.(map[string]interface{})
			id := fmt.Sprintf("%v", a["alert_id"])
			tbl.AddRow(id, fmt.Sprintf("%v", a["module"]), fmt.Sprintf("%v", a["severity"]), fmt.Sprintf("%v", a["escalations"]))
		}
		tbl.Render()
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Action chains subcommands
// ---------------------------------------------------------------------------

func cmdEnforceChains(args []string) {
	if len(args) == 0 {
		cmdEnforceChainsList(args)
		return
	}

	switch args[0] {
	case "list":
		cmdEnforceChainsList(args[1:])
	case "records":
		cmdEnforceChainsRecords(args[1:])
	default:
		fmt.Fprintf(os.Stderr, red("error: ")+"unknown chains subcommand %q\n", args[0])
		fmt.Fprintf(os.Stderr, "Usage: 1sec enforce chains [list|records]\n")
		os.Exit(1)
	}
}

func cmdEnforceChainsList(args []string) {
	fs := flag.NewFlagSet("enforce chains list", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	resp, err := doGet(base+"/api/v1/enforce/chains", key)
	if err != nil {
		errorf("fetching action chains: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	chains, _ := data["chains"].(map[string]interface{})
	if len(chains) == 0 {
		fmt.Fprintf(os.Stdout, "\n%s No action chains registered.\n\n", dim("▸"))
		return
	}

	tbl := NewTable(os.Stdout, "NAME", "DESCRIPTION", "STEPS", "ENTRY POINT")
	for name, cRaw := range chains {
		c, _ := cRaw.(map[string]interface{})
		desc := fmt.Sprintf("%v", c["description"])
		if len(desc) > 50 {
			desc = desc[:50] + "..."
		}
		steps, _ := c["steps"].([]interface{})
		entry := fmt.Sprintf("%v", c["entry_point"])
		tbl.AddRow(name, desc, fmt.Sprintf("%d", len(steps)), entry)
	}
	fmt.Println()
	tbl.Render()
	fmt.Println()
}

func cmdEnforceChainsRecords(args []string) {
	fs := flag.NewFlagSet("enforce chains records", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	apiKey := fs.String("api-key", "", "API key")
	format := fs.String("format", "table", "Output format: table, json")
	limit := fs.Int("limit", 20, "Max records to show")
	parseFlags(fs, args)

	*configPath = envConfig(*configPath)
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	key := resolveAPIKey(*apiKey, *configPath)

	url := fmt.Sprintf("%s/api/v1/enforce/chains/records?limit=%d", base, *limit)
	resp, err := doGet(url, key)
	if err != nil {
		errorf("fetching chain records: %v", err)
	}
	defer resp.Body.Close()

	var data map[string]interface{}
	if err := readAnswer(resp, &data); err != nil {
		errorf("%v", err)
	}

	if parseFormat(*format) == FormatJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(data)
		return
	}

	records, _ := data["records"].([]interface{})
	if len(records) == 0 {
		fmt.Fprintf(os.Stdout, "\n%s No chain execution records yet.\n\n", dim("▸"))
		return
	}

	tbl := NewTable(os.Stdout, "ID", "CHAIN", "ALERT", "STATUS", "STEPS", "STARTED", "DURATION")
	for _, rRaw := range records {
		r, _ := rRaw.(map[string]interface{})
		id := fmt.Sprintf("%v", r["id"])
		if len(id) > 12 {
			id = id[:12]
		}
		chain := fmt.Sprintf("%v", r["chain_name"])
		alertID := fmt.Sprintf("%v", r["alert_id"])
		if len(alertID) > 12 {
			alertID = alertID[:12]
		}
		status := fmt.Sprintf("%v", r["status"])
		steps, _ := r["steps"].([]interface{})
		started := fmt.Sprintf("%v", r["started_at"])
		if len(started) > 19 {
			started = started[:19]
		}
		finished := fmt.Sprintf("%v", r["finished_at"])
		_ = finished // duration calc would need time parsing

		switch status {
		case "completed":
			status = green(status)
		case "partial":
			status = yellow(status)
		case "failed":
			status = red(status)
		}

		tbl.AddRow(id, chain, alertID, status, fmt.Sprintf("%d", len(steps)), started, "—")
	}
	fmt.Println()
	tbl.Render()
	fmt.Println()
}
