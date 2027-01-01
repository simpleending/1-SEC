package main

// ---------------------------------------------------------------------------
// cmd_config.go — show, validate, or modify configuration
// ---------------------------------------------------------------------------

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
	"gopkg.in/yaml.v3"
)

func cmdConfig(args []string) {
	if len(args) > 0 && args[0] == "set" {
		cmdConfigSet(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "set-key" {
		cmdConfigSetKey(args[1:])
		return
	}

	fs := flag.NewFlagSet("config", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	validate := fs.Bool("validate", false, "Validate config and exit")
	explainAI := fs.Bool("explain-ai", false, "With --validate, explain AI advisory data sharing")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	output := fs.String("output", "", "Write output to file")
	showSecrets := fs.Bool("show-secrets", false, "Show secret values instead of redacting them")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseFlags(fs, args)
	if *explainAI && !aiSharingOptionsOK(*validate, *jsonOut, *showSecrets, *format, *output) {
		fmt.Fprintln(os.Stderr, "Use --explain-ai with --validate and table output, without --show-secrets or --output.")
		os.Exit(1)
	}

	opts := core.ConfigOptionsFromEnv()
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			explicit = true
		}
	})
	if !explicit {
		*configPath = envConfig(*configPath)
	}
	*configPath = resolveProfile(*profileFlag, *configPath)
	opts.RequireFile = *validate && (explicit || os.Getenv("ONESEC_CONFIG") != "")
	if *jsonOut {
		*format = "json"
	}
	cfg, err := core.LoadConfigWithOptions(*configPath, opts)
	if err != nil {
		if *explainAI {
			fmt.Fprintln(os.Stderr, "Could not load config. Run --validate alone for details.")
			os.Exit(1)
		}
		if *validate {
			fmt.Fprintf(os.Stderr, "%s Config invalid: %v\n", red("✗"), err)
			os.Exit(1)
		}
		errorf("loading config: %v", err)
	}

	if *validate {
		// Share the same policy and module checks as up --dry-run. Retain
		// config's additional checks for port collisions and storage limits.
		warnings, issues := validateCLIConfig(cfg)
		var sourceWarning string
		if len(issues) == 0 {
			sourceWarning, issues = checkModuleValues(cfg)
		}
		if len(issues) == 0 {
			if err := core.ValidateEngineSettings(cfg); err != nil {
				issues = append(issues, err.Error())
			}
			issues = append(issues, optionalFileIssues(cfg)...)
		}
		if !cfg.Bus.Embedded && (cfg.Bus.Port < 1 || cfg.Bus.Port > 65535) {
			issues = append(issues, fmt.Sprintf("bus.port %d is out of range (1-65535)", cfg.Bus.Port))
		}
		if cfg.Server.Port == cfg.Bus.Port {
			issues = append(issues, fmt.Sprintf("server.port and bus.port are both %d — they must differ", cfg.Server.Port))
		}
		if cfg.Alerts.MaxStore < 1 {
			issues = append(issues, "alerts.max_store must be positive")
		}
		validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
		if !validLevels[cfg.LogLevel()] {
			issues = append(issues, fmt.Sprintf("logging.level %q is not valid (debug, info, warn, error)", cfg.Logging.Level))
		}
		if cfg.Syslog.Enabled {
			if cfg.Syslog.Uses(cfg.Server.Port) {
				issues = append(issues, fmt.Sprintf("the syslog receiver and server.port both use %d", cfg.Server.Port))
			}
			if cfg.Syslog.Uses(cfg.Bus.Port) {
				issues = append(issues, fmt.Sprintf("the syslog receiver and bus.port both use %d", cfg.Bus.Port))
			}
		}

		if len(issues) > 0 {
			if *explainAI {
				fmt.Fprintln(os.Stderr, "Config validation failed. Run --validate alone for details.")
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "%s Config has %d issue(s):\n", red("✗"), len(issues))
			for _, issue := range issues {
				fmt.Fprintf(os.Stderr, "  - %s\n", issue)
			}
			os.Exit(1)
		}

		if *explainAI {
			if sourceWarning != "" || len(warnings) > 0 {
				fmt.Fprintln(os.Stderr, "Config warning. Run --validate alone for details.")
			}
			const module = "ai_analysis_engine"
			preview := explainAISharing(cfg.IsModuleEnabled(module), cfg.GetModuleSettings(module))
			if cfg.IsModuleEnabled(module) {
				preview += explainAlertExplain(cfg.GetModuleSettings(module))
			}
			if cfg.IsModuleEnabled(llmfirewall.ModuleName) {
				preview += explainSecondOpinion(cfg.GetModuleSettings(llmfirewall.ModuleName))
			}
			if _, err := fmt.Fprint(os.Stdout, preview); err != nil {
				fmt.Fprintln(os.Stderr, "Could not write AI sharing preview.")
				os.Exit(1)
			}
			os.Exit(0)
		}

		if sourceWarning != "" {
			warnings = append(warnings, sourceWarning)
		}
		for _, warning := range warnings {
			fmt.Fprintln(os.Stderr, "Warning:", warning)
		}
		fmt.Fprintf(os.Stdout, "%s Config valid (%s). %d/%d modules enabled.\n",
			green("✓"), *configPath, enabledModuleCount(cfg), len(allModules))
		os.Exit(0)
	}

	w, cleanup := outputWriter(*output)
	defer cleanup()

	if parseFormat(*format) == FormatJSON {
		var rendered interface{} = core.RedactSecrets(cfg)
		if *showSecrets {
			rendered = cfg.WithoutDatasetReferences()
		}
		data, err := json.MarshalIndent(rendered, "", "  ")
		if err != nil {
			errorf("marshaling config: %v", err)
		}
		fmt.Fprintln(w, string(data))
		return
	}

	var rendered interface{} = core.RedactSecrets(cfg)
	if *showSecrets {
		rendered = cfg.WithoutDatasetReferences()
	}
	data, err := yaml.Marshal(rendered)
	if err != nil {
		errorf("marshaling config: %v", err)
	}
	fmt.Fprint(w, string(data))
}

func cmdConfigSet(args []string) {
	fs := flag.NewFlagSet("config-set", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	profileFlag := fs.String("profile", "", "Named profile to use")
	fs.Parse(args)
	remaining := fs.Args()
	if len(remaining) > 2 { // options may follow the value, which may itself start with a minus
		parseFlags(fs, remaining[2:])
		remaining = remaining[:2]
	}
	private := len(remaining) > 0 && privateDatasetSettingKey(remaining[0])
	if private {
		target, ok := privateDatasetProfileTarget(*profileFlag, envConfig(*configPath))
		if !ok {
			errorf("private dataset reference profile is unavailable; config not changed")
			return
		}
		*configPath = target
	} else {
		*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	}
	if len(remaining) < 2 {
		errorf("usage: 1sec config set <key> <value>\n\nExamples:\n  1sec config set server.port 8080\n  1sec config set logging.level debug\n  1sec config set modules.iot_shield.enabled false")
	}

	key := remaining[0]
	value := remaining[1]
	shownKey := key
	if private {
		shownKey = "private dataset reference"
	}
	cause := func(err error) string {
		if private {
			return "operation failed"
		}
		return err.Error()
	}

	err := editConfigFile(*configPath, func(raw map[string]interface{}) error {
		if err := setNestedValue(raw, strings.Split(key, "."), value); err != nil {
			return fmt.Errorf("setting %s: %w", shownKey, err)
		}
		return nil
	})
	if errors.Is(err, errConfigShape) {
		errorf("%s = %s does not fit; config not changed: %v", shownKey, shownValue(value, private), cause(err))
	}
	if err != nil {
		errorf("%v", cause(err))
	}

	if private {
		fmt.Fprintln(os.Stdout, "Updated private dataset reference.")
		return
	}
	fmt.Fprintf(os.Stdout, "%s Set %s = %s in %s\n", green("✓"), bold(key), value, *configPath)
}

var errConfigShape = errors.New("config does not match the settings")

// editConfigFile changes only what the file itself says. Values that come from
// defaults or the environment, keys among them, never enter it this way.
func editConfigFile(path string, change func(map[string]interface{}) error) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading config: %w", err)
	}
	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parsing config: %w", err)
	}
	if raw == nil { // an empty file
		raw = map[string]interface{}{}
	}
	if err := change(raw); err != nil {
		return err
	}
	out, err := yaml.Marshal(raw)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	if err := configShape(out); err != nil && configShape(data) == nil {
		return fmt.Errorf("%w: %w", errConfigShape, err)
	}
	if err := core.WritePrivateConfig(path, out); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	return nil
}

// configShape reports a key that no setting has, or a value of the wrong kind.
func configShape(data []byte) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(core.DefaultConfig()); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func shownValue(value string, private bool) string {
	if private {
		return "the new value"
	}
	return value
}

// For private settings, selected profiles must resolve to their own regular
// config file. Never print private names or substitute a different config.
func privateDatasetProfileTarget(selected, configPath string) (string, bool) {
	if selected == "" {
		selected = os.Getenv("ONESEC_PROFILE")
	}
	if selected == "" {
		return configPath, true
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", false
	}
	target, err := profilePath(selected)
	if err != nil || target != filepath.Join(home, ".1sec", "profiles", selected+".yaml") {
		return "", false
	}
	// Reject redirects below the operator's home for this private profile. Do
	// not change profile resolution for unrelated config operations.
	for _, parent := range []string{filepath.Join(home, ".1sec"), filepath.Dir(target)} {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", false
		}
	}
	info, err := os.Lstat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	return target, true
}

func privateDatasetSettingKey(key string) bool {
	const prefix = "modules.data_poisoning.settings."
	for _, root := range []string{prefix + "dataset_expectations", prefix + "dataset_revision_plans"} {
		if key == root || strings.HasPrefix(key, root+".") {
			return true
		}
	}
	return false
}

func setNestedValue(m map[string]interface{}, path []string, value string) error {
	if len(path) == 0 {
		return fmt.Errorf("empty key path")
	}

	if len(path) == 1 {
		m[path[0]] = parseValue(value)
		if _, err := strconv.ParseFloat(value, 64); err == nil && m[path[0]] == value {
			// 1.50 or 007: write it as typed; the setting decides what it is.
			m[path[0]] = &yaml.Node{Kind: yaml.ScalarNode, Value: value}
		}
		return nil
	}

	next, ok := m[path[0]]
	if !ok {
		next = map[string]interface{}{}
		m[path[0]] = next
	}

	nextMap, ok := next.(map[string]interface{})
	if !ok {
		return fmt.Errorf("key %q is not a map", path[0])
	}

	return setNestedValue(nextMap, path[1:], value)
}
