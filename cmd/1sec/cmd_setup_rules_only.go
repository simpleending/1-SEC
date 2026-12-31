package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

const rulesOnlySetupContract = "Rules-only setup contract: rules-only-v1"

const rulesOnlySetupPlan = `Rules-only setup plan (no changes)
Use an already installed, verified binary. Choose a new path on your local filesystem.
After review: 1sec setup --rules-only --config ./new-rules.yaml
Safe is the default. The explicit command writes only a new dry-run file without model keys.
Balanced, strict and vps-agent drafts require file quarantine review by default.
Use --quarantine auto-high or auto-critical to preselect a threshold for eligible files.
This plan does not read settings, start 1-SEC, or connect an agent or a model.
Review the draft before a separately approved startup. Keep existing settings intact.
Use 1sec console for local command help. It does not accept keys or check a model.
`

const doctorPlan = `Doctor plan (no diagnostics ran)
Regular doctor loads the effective config, checks ports and storage, and reports AI and API readiness.
It can temporarily bind ports and write a storage test file. Run it separately on an authorized host.
This plan reads no config or keys, opens no port, writes nothing, and cannot confirm health.
`

// Match even malformed forms so the safety option can never fall through to
// the old wizard or to doctor's config, port and storage checks.
func runOnboardingPlan(args []string, out io.Writer, page string) (bool, error) {
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if name != "--plan" && name != "-plan" {
			continue
		}
		if len(args) != 1 || arg != "--plan" {
			return true, errors.New("use --plan by itself")
		}
		_, err := io.WriteString(out, page)
		return true, err
	}
	return false, nil
}

// The explicit mode must be first. Never let a misplaced or negated marker
// drop into the legacy wizard, whose flag parser stops at a positional arg.
func rulesOnlySetupRequested(args []string) (bool, error) {
	found := false
	for i, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		if name != "--rules-only" && name != "-rules-only" {
			continue
		}
		if i != 0 || arg != "--rules-only" {
			return false, fmt.Errorf("put --rules-only first and use it only once")
		}
		found = true
	}
	return found, nil
}

func runRulesOnlySetup(args []string, publish func(string, []byte) error) error {
	var target, preset, quarantine string
	for len(args) > 0 {
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" || strings.HasPrefix(args[1], "-") ||
			strings.ContainsAny(args[1], "\x00\r\n") {
			return errors.New("use setup --rules-only --config <new-path> [--preset <name>]")
		}
		switch args[0] {
		case "--config":
			if target != "" {
				return errors.New("choose only one --config path")
			}
			target = args[1]
		case "--quarantine":
			if quarantine != "" {
				return errors.New("choose only one --quarantine mode")
			}
			quarantine = args[1]
		case "--preset":
			if preset != "" {
				return errors.New("choose only one --preset")
			}
			preset = args[1]
		default:
			return errors.New("use setup --rules-only --config <new-path> [--preset <name>]")
		}
		args = args[2:]
	}
	if target == "" || !localDraftPath(target) {
		return errors.New("rules-only setup requires an explicit unused local --config path")
	}
	if preset == "" {
		preset = core.PresetSafe
	}
	data, err := rulesOnlyDraft(preset, quarantine)
	if err != nil {
		return err
	}
	return publish(target, data)
}

func decodeRulesOnlyConfig(data []byte) (*core.Config, error) {
	cfg := core.DefaultConfig()
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(cfg); err != nil || d.Decode(new(yaml.Node)) != io.EOF {
		return nil, fmt.Errorf("rules-only setup config failed strict validation")
	}
	return cfg, nil
}

func rulesOnlyConfig(preset string) ([]byte, error) {
	return rulesOnlyDraft(preset, "")
}

func rulesOnlyDraft(preset, quarantine string) ([]byte, error) {
	bundle, err := draftPreset(preset, quarantine)
	if err != nil {
		return nil, err
	}

	// Preserve the standard starter's local rule settings. Decode the built-in
	// template directly: LoadConfig would merge environment secrets.
	cfg, err := decodeRulesOnlyConfig([]byte(fullConfig()))
	if err != nil {
		return nil, err
	}
	cfg.Modules["ai_analysis_engine"] = core.ModuleConfig{Enabled: false}
	cfg.Enforcement = &core.EnforcementConfig{
		Enabled: true, DryRun: true, Preset: preset, Policies: bundle.Policies,
	}
	if bundle.ApprovalGate != nil {
		cfg.Enforcement.ApprovalGate = *bundle.ApprovalGate
	}
	if bundle.Escalation != nil {
		cfg.Escalation = *bundle.Escalation
	}
	data, err := marshalRulesOnlyConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("could not encode rules-only config")
	}
	if err := validateRulesOnlyConfig(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Rules-only setup preserves the starter's distinction between omitted and
// explicitly empty settings without changing the shared configuration format.
func marshalRulesOnlyConfig(cfg *core.Config) ([]byte, error) {
	type draftModule struct {
		Enabled  bool            `yaml:"enabled"`
		Settings *map[string]any `yaml:"settings,omitempty"`
	}
	modules := make(map[string]draftModule, len(cfg.Modules))
	for name, entry := range cfg.Modules {
		module := draftModule{Enabled: entry.Enabled}
		if entry.Settings != nil {
			module.Settings = &entry.Settings
		}
		modules[name] = module
	}

	var draft yaml.Node
	if err := draft.Encode(cfg); err != nil {
		return nil, err
	}
	for i := 0; i < len(draft.Content); i += 2 {
		if draft.Content[i].Value == "modules" {
			if err := draft.Content[i+1].Encode(modules); err != nil {
				return nil, err
			}
			return yaml.Marshal(&draft)
		}
	}
	return nil, errors.New("rules-only config is missing its module settings")
}

func validateRulesOnlyConfig(data []byte) error {
	cfg, err := decodeRulesOnlyConfig(data)
	if err != nil {
		return err
	}
	ai, ok := cfg.Modules["ai_analysis_engine"]
	if cfg.Enforcement == nil || !cfg.Enforcement.Enabled || !cfg.Enforcement.GetDryRun() ||
		!cfg.ServerHostIsLoopback() || !ok || ai.Enabled || len(ai.Settings) != 0 ||
		!cfg.Bus.Embedded || cfg.Bus.Token != "" || cfg.Cloud.Enabled || cfg.Cloud.RemoteCommandsEnabled ||
		cfg.Cloud.APIKey != "" || cfg.Cloud.InstanceID != "" || cfg.TokenVault != (core.TokenVaultConfig{}) ||
		cfg.Syslog.Enabled || cfg.Collectors.Enabled || cfg.Operators.Enabled || cfg.Audit.Enabled ||
		cfg.RustEngine.Enabled || cfg.RustEngine.FileHunt || cfg.RustEngine.Capture.Enabled || cfg.Server.TLSKey != "" ||
		cfg.Server.TLSCert != "" || cfg.Server.AllowUnauthenticatedRead || cfg.Server.AllowInsecureLegacyAPIKeys ||
		len(cfg.Server.APIKeys) != 0 || len(cfg.Server.ReadOnlyKeys) != 0 || len(cfg.Alerts.WebhookURLs) != 0 || len(cfg.Alerts.Outputs) != 0 {
		return fmt.Errorf("rules-only config must stay local and dry-run without credentials")
	}
	if _, errs := cfg.Validate(); len(errs) != 0 {
		return fmt.Errorf("rules-only setup config failed validation")
	}
	return nil
}

// Reject explicit network shares and Windows device namespaces before file I/O.
// The caller still must pick a stable, private directory on a local filesystem.
func localDraftPath(path string) bool {
	return !strings.HasPrefix(strings.ReplaceAll(path, `\`, "/"), "//")
}

func writeNewRulesOnlyConfig(path string, data []byte) error {
	if !localDraftPath(path) {
		return errors.New("use an unused local config path")
	}
	target, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("use a valid new config path")
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil || !localDraftPath(dir) {
		return fmt.Errorf("the new config must be in an existing local directory")
	}
	target = filepath.Join(dir, filepath.Base(target))
	// Let the atomic publication decide whether the name is unused. It
	// refuses existing files and symlinks without a separate path lookup.
	if err := publishPresetDraft(target, data); err != nil {
		if errors.Is(err, errPresetPathExists) {
			return fmt.Errorf("existing config was not changed; use an unused --config path")
		}
		return fmt.Errorf("could not publish a private rules-only config without overwriting; check permissions and use an unused path on a local filesystem supporting hard links")
	}
	return nil
}
