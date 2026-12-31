package main

// ---------------------------------------------------------------------------
// cmd_doctor.go — comprehensive system health check with actionable fixes
//
// Goes beyond 'check' by:
//   - Detecting common misconfigurations
//   - Suggesting specific fix commands
//   - Showing a "quick wins" section
//   - Checking AI readiness with key validation
//   - Verifying module coherence (e.g., AI engine enabled but no keys)
//
// Usage:
//   1sec doctor
//   1sec doctor --plan   # explain the checks without running them
// ---------------------------------------------------------------------------

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

type doctorFinding struct {
	category string
	status   string // "ok", "warn", "error", "info"
	message  string
	fix      string // suggested fix command, empty if none
}

func cmdDoctor(args []string) {
	if len(args) == 1 && args[0] == "help" {
		cmdHelp("doctor")
		return
	}
	if handled, err := runOnboardingPlan(args, os.Stdout, doctorPlan); handled {
		if err != nil {
			errorf("doctor plan: %v", err)
		}
		return
	}
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	profileFlag := fs.String("profile", "", "Named profile to use")
	fs.Parse(args)
	if fs.NArg() != 0 {
		errorf("unexpected doctor arguments; try 1sec help doctor")
	}

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	findings := make([]doctorFinding, 0)
	add := func(cat, status, msg, fix string) {
		findings = append(findings, doctorFinding{cat, status, msg, fix})
	}

	fmt.Println()
	fmt.Printf("  %s  1SEC Doctor\n", bold("🩺"))
	fmt.Printf("  %s\n\n", dim("Comprehensive health check with fix suggestions"))

	// --- Config ---
	cfg, err := core.LoadConfig(*configPath)
	if err != nil {
		add("config", "error", fmt.Sprintf("Cannot load %s: %v", *configPath, err), "1sec init")
	} else {
		add("config", "ok", fmt.Sprintf("Config loaded from %s", *configPath), "")

		warnings, errs := validateCLIConfig(cfg)
		for _, e := range errs {
			add("config", "error", e, "")
		}
		for _, w := range warnings {
			add("config", "warn", w, "")
		}
		if len(errs) == 0 && len(warnings) == 0 {
			add("config", "ok", "Config validation passed", "")
		}
	}

	if cfg != nil {
		// --- Ports ---
		apiFree, busFree, running := enginePorts(cfg, apiBase(*configPath, "", 0))
		if running {
			add("ports", "ok", fmt.Sprintf("1-SEC is running on port %d", cfg.Server.Port), "")
			for _, problem := range deliveryProblems(apiBase(*configPath, "", 0), resolveAPIKey("", *configPath)) {
				add("outputs", "warn", problem, "1sec enforce webhooks stats")
			}
		} else if !apiFree {
			add("ports", "error", fmt.Sprintf("API port %d in use by another program", cfg.Server.Port),
				fmt.Sprintf("1sec config set server.port %d", cfg.Server.Port+1))
		} else {
			add("ports", "ok", fmt.Sprintf("API port %d available", cfg.Server.Port), "")
		}

		if cfg.Bus.Embedded {
			if !busFree && running {
				add("ports", "ok", fmt.Sprintf("The running 1-SEC uses NATS port %d", cfg.Bus.Port), "")
			} else if !busFree {
				add("ports", "error", fmt.Sprintf("NATS port %d in use by another program", cfg.Bus.Port), "")
			} else {
				add("ports", "ok", fmt.Sprintf("NATS port %d available", cfg.Bus.Port), "")
			}
		}

		if cfg.Server.Port == cfg.Bus.Port {
			add("ports", "error", "API and NATS ports are the same",
				fmt.Sprintf("1sec config set bus.port %d", cfg.Bus.Port+1))
		}

		// --- Data directory ---
		dataDir := cfg.Bus.DataDir
		if err := os.MkdirAll(dataDir, 0755); err != nil {
			add("storage", "error", fmt.Sprintf("Cannot create data dir %s", dataDir), "")
		} else {
			testFile := dataDir + "/.1sec-doctor"
			if err := os.WriteFile(testFile, []byte("ok"), 0644); err != nil {
				add("storage", "error", fmt.Sprintf("Data dir %s not writable", dataDir), "")
			} else {
				os.Remove(testFile)
				add("storage", "ok", fmt.Sprintf("Data dir %s writable", dataDir), "")
			}
		}

		// --- AI readiness ---
		aiEnabled := cfg.IsModuleEnabled(aiengine.ModuleName)
		settings := cfg.GetModuleSettings(aiengine.ModuleName)
		_, advisorySummary, advisoryErr := classifyAdvisoryPreflight(settings)
		if !aiEnabled {
			add("ai", "info", "AI engine disabled - rule-based modules still active", "")
		} else if advisoryErr != nil {
			add("ai", "error", advisoryErr.Error(), "")
		} else {
			add("ai", "info", advisorySummary, "")
		}

		// --- Security ---
		if len(cfg.Server.APIKeys) == 0 && os.Getenv("ONESEC_API_KEY") == "" {
			if cfg.ServerHostIsLoopback() {
				add("security", "info", "REST API has no key. Programs on this computer can read it, but not send events", "")
			} else if cfg.Server.AllowUnauthenticatedRead {
				add("security", "warn", "REST API has no key. Everybody who reaches it can read the alerts",
					"set ONESEC_API_KEY to a long random text before you start 1-SEC")
			} else {
				add("security", "warn", "REST API has no key. It answers other computers only with its health, and accepts no events",
					"set ONESEC_API_KEY to a long random text before you start 1-SEC")
			}
		} else {
			add("security", "ok", "REST API authentication configured", "")
		}

		if !cfg.TLSEnabled() && !cfg.ServerHostIsLoopback() {
			add("security", "info", "TLS not configured — API traffic is unencrypted",
				"1sec config set server.tls_cert /path/to/cert.pem")
		}

		// --- Module coherence ---
		var disabledModules []string
		for _, m := range allModules {
			if !cfg.IsModuleEnabled(m.Name) {
				disabledModules = append(disabledModules, m.Name)
			}
		}
		add("modules", "ok", fmt.Sprintf("%d/%d modules enabled", len(allModules)-len(disabledModules), len(allModules)), "")
		if len(disabledModules) > 0 && len(disabledModules) <= 3 {
			add("modules", "info", fmt.Sprintf("Disabled: %s", strings.Join(disabledModules, ", ")), "")
		}

		// --- Syslog ---
		if cfg.Syslog.Enabled {
			if cfg.Syslog.Port == cfg.Server.Port || cfg.Syslog.Port == cfg.Bus.Port {
				add("syslog", "error", fmt.Sprintf("Syslog port %d conflicts with another service", cfg.Syslog.Port), "")
			} else {
				add("syslog", "ok", fmt.Sprintf("Syslog on port %d (%s)", cfg.Syslog.Port, cfg.Syslog.Protocol), "")
			}
		}

		// --- Rust engine ---
		if cfg.RustEngine.Enabled {
			binary := cfg.RustEngine.Binary
			if binary == "" {
				binary = "1sec-engine"
			}
			if _, err := exec.LookPath(binary); err != nil {
				add("rust", "warn", fmt.Sprintf("Rust binary %q not in PATH", binary),
					"cd rust/1sec-engine && cargo build --release")
			} else {
				add("rust", "ok", "Rust sidecar binary found", "")
			}
		}
	}

	// --- Render ---
	errors := 0
	warns := 0
	fixes := []doctorFinding{}

	for _, f := range findings {
		var icon string
		switch f.status {
		case "ok":
			icon = green("✓")
		case "warn":
			icon = yellow("!")
			warns++
		case "error":
			icon = red("✗")
			errors++
		case "info":
			icon = cyan("ℹ")
		}
		fmt.Printf("  %s  %-10s %s\n", icon, dim("["+f.category+"]"), f.message)
		if f.fix != "" {
			fixes = append(fixes, f)
		}
	}

	// Quick fixes section
	if len(fixes) > 0 {
		fmt.Printf("\n  %s\n\n", bold("Suggested fixes:"))
		for _, f := range fixes {
			fmt.Printf("    %s  %s\n", dim("▸"), bold(f.fix))
			fmt.Printf("       %s\n\n", dim(f.message))
		}
	}

	// Summary
	fmt.Println()
	if errors > 0 {
		fmt.Printf("  %s %d error(s), %d warning(s). Fix errors before running '1sec up'.\n\n", red("✗"), errors, warns)
		os.Exit(1)
	} else if warns > 0 {
		fmt.Printf("  %s All clear with %d suggestion(s). Ready to run.\n\n", yellow("!"), warns)
	} else {
		fmt.Printf("  %s Everything looks good. Run %s to start.\n\n", green("✓"), bold("1sec up"))
	}
}
