package main

// ---------------------------------------------------------------------------
// cmd_up.go — start the 1SEC engine
// ---------------------------------------------------------------------------

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/1sec-project/1sec/internal/api"
	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/ingest"

	"github.com/1sec-project/1sec/internal/builtin"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// builtinModules is shared by startup and CLI discovery so integrations see
// the actual runtime descriptions and accepted event types.
func builtinModules() []core.Module { return builtin.New() }

func registerModules(engine *core.Engine) {
	for _, mod := range builtinModules() {
		if err := engine.Registry.Register(mod); err != nil {
			engine.Logger.Warn().Err(err).Str("module", mod.Name()).Msg("failed to register module")
		}
	}
}

// selectStartupModules validates the complete request before changing any
// enablement. An omitted override retains the configuration.
func selectStartupModules(cfg *core.Config, raw string) error {
	if raw == "" {
		return nil
	}
	known := builtinModuleNames()
	selected := make(map[string]bool)
	for _, value := range strings.Split(raw, ",") {
		name := strings.TrimSpace(value)
		if name == "" {
			continue
		}
		if !known[name] {
			return fmt.Errorf("unknown module %q; use 1sec modules to see supported names", name)
		}
		selected[name] = true
	}
	if len(selected) == 0 {
		return fmt.Errorf("no module names supplied")
	}
	if cfg.Modules == nil {
		cfg.Modules = make(map[string]core.ModuleConfig)
	}
	for name := range known {
		mod := cfg.Modules[name]
		mod.Enabled = selected[name]
		cfg.Modules[name] = mod
	}
	return nil
}

func cmdUp(args []string) { runUp(context.Background(), args, func() {}) }

// runUp starts the engine and returns when it stopped. ready is called when it
// protects this computer.
func runUp(parent context.Context, args []string, ready func()) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	moduleList := fs.String("modules", "", "Comma-separated list of modules to enable (disables all others)")
	logLevel := fs.String("log-level", "", "Log level override: debug, info, warn, error")
	dryRun := fs.Bool("dry-run", false, "Validate config and modules, then exit")
	quiet := fs.Bool("quiet", false, "Suppress banner and non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress banner and non-essential output")
	noColor := fs.Bool("no-color", false, "Disable color output")
	watchOnly := fs.Bool("watch-only", false, "Warn, but block and stop nothing")
	insecure := fs.Bool("insecure", false, "Allow API to run without authentication (open mode)")
	logFile := fs.String("log-file", "", "Write the log to this file instead, at most 10 MB and one older file")
	allowUnknownConfigFields := fs.Bool("allow-unknown-config-fields", false, "Allow unknown config fields for forward-compatible config files")
	parseFlags(fs, args)

	opts := core.ConfigOptionsFromEnv()
	opts.AllowUnknownFields = opts.AllowUnknownFields || *allowUnknownConfigFields
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			opts.RequireFile = true
		}
	})
	if !opts.RequireFile {
		if path := os.Getenv("ONESEC_CONFIG"); path != "" {
			*configPath, opts.RequireFile = path, true
		}
	}

	if *noColor {
		os.Setenv("NO_COLOR", "1")
	}
	if !*dryRun {
		if err := sendOutput(*logFile); err != nil {
			errorf("writing the log to %s: %v", *logFile, err)
		}
		defer func() { beforeExit() }()
	}

	if !*quiet {
		fmt.Fprint(os.Stderr, bannerText())
	}

	cfg, err := core.LoadConfigWithOptions(*configPath, opts)
	if err != nil {
		errorf("loading config: %v", err)
	}
	if *insecure {
		cfg.Server.AllowUnauthenticatedRead = true
	}

	var starter *starterPlan
	if *moduleList == "" && !hasOwnSettings(*configPath, opts.RequireFile) {
		plan := useStarter(cfg, *watchOnly)
		starter = &plan
	} else if *watchOnly && cfg.Enforcement != nil {
		cfg.Enforcement.SetDryRun(true)
	}
	calm := starter != nil && !*quiet && *logLevel == "" && os.Getenv("ONESEC_LOG_LEVEL") == "" && isTTY(os.Stdout)

	cfg.DefaultJournalState()

	// Run config validation
	warnings, validationErrs := validateCLIConfig(cfg)
	for _, w := range warnings {
		if !*quiet && !calm {
			fmt.Fprintf(os.Stderr, "%s %s\n", yellow("⚠"), w)
		}
	}
	if len(validationErrs) > 0 {
		for _, e := range validationErrs {
			fmt.Fprintf(os.Stderr, "%s %s\n", red("✗"), e)
		}
		errorf("config validation failed with %d error(s)", len(validationErrs))
	}

	// Block startup without auth unless --insecure is explicitly passed
	if !cfg.AuthEnabled() && !*insecure {
		if !*quiet && !calm {
			if cfg.OpenReadAllowed() {
				fmt.Fprintf(os.Stderr, "%s No API keys configured. Read endpoints are unauthenticated; mutating endpoints are blocked.\n", yellow("!"))
			} else {
				fmt.Fprintf(os.Stderr, "%s No API keys configured on a non-loopback API bind. Only /health will be accessible.\n", yellow("!"))
			}
			fmt.Fprintf(os.Stderr, "    Set api_keys/read_only_keys, ONESEC_API_KEY env var, or pass --insecure to acknowledge.\n")
		}
	}
	if *logLevel != "" {
		cfg.Logging.Level = *logLevel
	}

	if err := selectStartupModules(cfg, *moduleList); err != nil {
		errorf("selecting startup modules: %v", err)
	}

	if *dryRun && cfg.IsModuleEnabled(aiengine.ModuleName) {
		settings := cfg.GetModuleSettings(aiengine.ModuleName)
		if err := aiengine.ValidateAdvisorySelectors(settings); err != nil {
			errorf("AI settings: %v", err)
		}
		if selected, err := aiengine.ValidatePurposeAdvisorySettings(settings); selected {
			if err != nil {
				errorf("scoped advisory settings: %v", err)
			}
		} else if _, selected, err := aiengine.ValidateOpenRouterAdvisorySettings(settings); selected {
			if err != nil {
				errorf("external advisory settings: %v", err)
			}
		} else if _, err := aiengine.ValidateLocalAdvisorySettings(settings); err != nil {
			errorf("local AI settings: %v", err)
		}
	}

	if *dryRun {
		if err := secondOpinionProblem(cfg); err != nil {
			errorf("%v", err)
		}
		if err := core.ValidateEngineSettings(cfg); err != nil {
			errorf("validating engine settings: %v", err)
		}
		if issues := optionalFileIssues(cfg); len(issues) > 0 {
			errorf("%s", strings.Join(issues, "\n  "))
		}
		fmt.Fprintf(os.Stdout, "%s Config valid. %d/%d modules enabled.\n",
			green("✓"), enabledModuleCount(cfg), len(allModules))
		fmt.Fprintln(os.Stdout, "Files of the optional checks were read too, except decoy folders, dataset history and sensors. Runtime state and network were not checked.")
		return
	}

	screen := os.Stdout
	if calm {
		// Technical lines would bury the few that matter. "1sec logs" has them,
		// and --log-level brings them back.
		cfg.Alerts.EnableConsole = false
		if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
			os.Stdout = null
		}
	}
	engine, err := core.NewEngine(cfg)
	if err != nil {
		errorf("creating engine: %v", err)
	}

	engine.SetConfigPath(*configPath)
	registerModules(engine)

	if !*quiet {
		fmt.Fprintf(os.Stderr, "%s Starting 1SEC engine...\n", dim("▸"))
	}

	ctx, stopSignals := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	forgetKey := func() {}
	started := func() {
		defer ready()
		if starter != nil || startedAsService() {
			forgetKey = allowLocalChanges(engine)
		}
		if calm {
			fmt.Fprint(screen, thisProgram().in(starter.startScreen(version, runtime.GOOS)))
			go (&warner{out: screen}).follow(ctx, engine)
		}
	}
	err = runEngineForInstallation(ctx, engine, *quiet || calm, nil, started)
	forgetKey()
	stopSignals()
	if err != nil {
		errorf("%v", err)
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "%s 1SEC stopped.\n", green("✓"))
	}
}

func runEngine(ctx context.Context, engine *core.Engine, quiet bool) error {
	return runEngineForInstallation(ctx, engine, quiet, nil, nil)
}

func runEngineForInstallation(ctx context.Context, engine *core.Engine, quiet bool, fleet *installedFleetLaunch, started func()) (err error) {
	cfg := engine.Config
	defer func() { err = errors.Join(err, engine.Shutdown()) }()
	if err := engine.Start(); err != nil {
		return fmt.Errorf("starting engine: %w", err)
	}

	go watchIsolation(engine.Context(), engine.Logger)

	var collectors *collect.Manager
	if cfg.Collectors.Enabled {
		cfg.Collectors.Decoys, _ = core.ReadDecoyAccounts(cfg) // the auth module has checked them
		collectors = collect.NewManager(engine.Logger)
		if err := collectors.StartAll(engine.Context(), cfg.Collectors, engine.Bus); err != nil {
			return fmt.Errorf("starting configured collectors: %w", err)
		}
		defer collectors.StopAll()
		engine.SetCollectorTypes(collectors.RunningTypes)
	}

	var syslogSrv *ingest.SyslogServer
	if cfg.Syslog.Enabled {
		syslogSrv = ingest.NewSyslogServer(&cfg.Syslog, engine.Bus, engine.Logger)
		defer func() { err = errors.Join(err, syslogSrv.Stop()) }()
		if err := syslogSrv.Start(engine.Context()); err != nil {
			return fmt.Errorf("starting syslog ingestion: %w", err)
		}
		if !quiet {
			if cfg.Syslog.Protocol != "tls" {
				fmt.Fprintf(os.Stderr, "%s Syslog ingestion on :%d (%s)\n", green("✓"), cfg.Syslog.Port, cfg.Syslog.Protocol)
			}
			if cfg.Syslog.TLSPort != 0 {
				fmt.Fprintf(os.Stderr, "%s Syslog ingestion on :%d (tls)\n", green("✓"), cfg.Syslog.TLSPort)
			}
		}
	}

	engine.WatchSources(func() []core.SourceReading {
		sources := engine.Sensors.Readings()
		if collectors != nil {
			sources = append(sources, collectors.Readings(cfg.Collectors)...)
		}
		if syslogSrv != nil {
			sources = append(sources, syslogSrv.Readings()...)
		}
		return sources
	})

	srv := api.NewServerWithCollectors(engine, collectors)
	if err := srv.Start(); err != nil {
		return fmt.Errorf("starting API server: %w", err)
	}
	defer func() { err = errors.Join(err, srv.Stop()) }()

	// Only the optional installed path depends on a native owner. Attach after
	// local protection and its inputs are running; a Fleet refusal cannot stop
	// them. Close the worker before shutting down its inputs and the engine.
	stopFleet, fleetErr := fleet.start(ctx, engine)
	if fleetErr != nil {
		engine.Logger.Warn().Msg("protected Fleet unavailable; local protection remains active")
	}
	if stopFleet != nil {
		defer func() { err = errors.Join(err, stopFleet()) }()
	}

	if started != nil {
		started()
	}
	if !quiet {
		rustStatus := ""
		if cfg.RustEngine.Enabled && engine.RustSidecar != nil {
			rustStatus = fmt.Sprintf(", rust scanner process %s", engine.RustSidecar.Status().State)
		}
		enforceStatus := ""
		if cfg.Enforcement != nil && cfg.Enforcement.Enabled {
			if cfg.Enforcement.GetDryRun() {
				enforceStatus = fmt.Sprintf(", enforcement %s", yellow("dry-run"))
			} else {
				enforceStatus = fmt.Sprintf(", enforcement %s", green("live"))
			}
		}
		fmt.Fprintf(os.Stderr, "%s 1SEC running — %d modules active, API on :%d%s%s\n",
			green("✓"), engine.Registry.ActiveCount(), cfg.Server.Port, rustStatus, enforceStatus)

		// Show helpful hints for new users about enforcement state
		if cfg.Enforcement != nil && cfg.Enforcement.Enabled && cfg.Enforcement.GetDryRun() {
			fmt.Fprintf(os.Stderr, "%s Enforcement is in %s mode (actions are simulated, not executed)\n",
				dim("▸"), yellow("dry-run"))
			fmt.Fprintf(os.Stderr, "%s Review current policies with %s before separately approving a mode change\n",
				dim("▸"), bold("1sec enforce policies"))
		}

		fmt.Fprintf(os.Stderr, "%s Press Ctrl+C to stop\n", dim("▸"))
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-srv.ShutdownRequested():
		return err
	}
}
