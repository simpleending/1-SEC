package main

// ---------------------------------------------------------------------------
// cmd_modules.go — list/inspect/enable/disable defense modules
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/1sec-project/1sec/internal/modules/auth"
	"github.com/1sec-project/1sec/internal/modules/datapoisoning"
	"github.com/1sec-project/1sec/internal/modules/iot"
	"github.com/1sec-project/1sec/internal/modules/network"
	"github.com/1sec-project/1sec/internal/modules/ransomware"
	watcher "github.com/1sec-project/1sec/internal/modules/runtime"
)

type moduleInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tier        int      `json:"tier"`
	TierName    string   `json:"tier_name"`
	EventTypes  []string `json:"event_types,omitempty"`
}

var allModules = moduleCatalog()

func moduleCatalog() []moduleInfo {
	tiers := map[string]int{
		"network_guardian": 1, "api_fortress": 1, "iot_shield": 1,
		"injection_shield": 2, "supply_chain": 2, "ransomware": 2,
		"auth_fortress": 3, "deepfake_shield": 3, "identity_monitor": 3,
		"llm_firewall": 4, "ai_containment": 4, "data_poisoning": 4,
		"quantum_crypto": 5, "runtime_watcher": 6, "cloud_posture": 6,
		"ai_analysis_engine": 0,
	}
	tierNames := []string{"Cross-Cutting", "Network & Perimeter", "Application Layer", "Identity & Access", "AI-Specific Defense", "Cryptography", "Runtime & Infrastructure"}
	modules := builtinModules()
	catalog := make([]moduleInfo, 0, len(modules))
	for _, module := range modules {
		tier := tiers[module.Name()]
		events := module.EventTypes()
		if len(events) == 0 {
			events = []string{"*"}
		}
		catalog = append(catalog, moduleInfo{module.Name(), module.Description(), tier, tierNames[tier], events})
	}
	return catalog
}

// The CLI registers only built-ins. Keep the library registry open to custom modules.
func builtinModuleNames() map[string]bool {
	names := make(map[string]bool, len(allModules))
	for _, m := range allModules {
		names[m.Name] = true
	}
	return names
}

func moduleConfigIssues(cfg *core.Config) []string {
	known := builtinModuleNames()
	var issues []string
	for name := range cfg.Modules {
		if !known[name] {
			issues = append(issues, fmt.Sprintf("unknown module %q in configuration; use 1sec modules to see supported names", name))
		}
	}
	if err := datapoisoning.ValidateDatasetReferenceConfig(cfg); err != nil {
		issues = append(issues, err.Error())
	}
	if err := watcher.ValidateProcessSettings(cfg.GetModuleSettings(watcher.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	if err := watcher.ValidateUSBSettings(cfg.GetModuleSettings(watcher.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	if err := watcher.ValidateStartSettings(cfg.GetModuleSettings(watcher.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	if err := watcher.ValidateFileWatchSettings(cfg.GetModuleSettings(watcher.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	if err := watcher.ValidateKnownFiles(cfg.GetModuleSettings(watcher.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	if cfg.IsModuleEnabled(aiengine.ModuleName) {
		if err := aiengine.ValidateAlertExplainSettings(cfg.GetModuleSettings(aiengine.ModuleName)); err != nil {
			issues = append(issues, "modules.ai_analysis_engine.settings.alert_explain: "+err.Error())
		}
	}
	if err := network.ValidateCountrySettings(cfg); err != nil {
		issues = append(issues, err.Error())
	}
	if _, err := core.ReadDecoyAccounts(cfg); err != nil {
		issues = append(issues, err.Error())
	}
	if err := iot.ValidateSettings(cfg.GetModuleSettings(iot.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	if err := ransomware.ValidateSettings(cfg.GetModuleSettings(ransomware.ModuleName)); err != nil {
		issues = append(issues, err.Error())
	}
	slices.Sort(issues)
	return issues
}

func validateCLIConfig(cfg *core.Config) ([]string, []string) {
	warnings, issues := cfg.Validate()
	warnings = append(warnings, network.CountryWarnings(cfg)...)
	warnings = append(warnings, auth.DecoyWarnings(cfg)...)
	if cfg.IsModuleEnabled(ransomware.ModuleName) {
		warnings = append(warnings, ransomware.SettingWarnings(cfg.GetModuleSettings(ransomware.ModuleName))...)
	}
	return append(warnings, unknownModuleSettings(cfg)...), append(issues, moduleConfigIssues(cfg)...)
}

func enabledModuleCount(cfg *core.Config) int {
	n := 0
	for _, m := range allModules {
		if cfg.IsModuleEnabled(m.Name) {
			n++
		}
	}
	return n
}

func cmdModules(args []string) {
	if len(args) > 0 {
		switch args[0] {
		case "evidence":
			if err := runModuleEvidence(args[1:], os.Stdin, os.Stdout); err != nil {
				errorf("%v", err)
			}
			return
		case "techniques":
			cmdModulesTechniques(args[1:])
			return
		case "info":
			cmdModulesInfo(args[1:])
			return
		case "enable":
			cmdModulesToggle(args[1:], true)
			return
		case "disable":
			cmdModulesToggle(args[1:], false)
			return
		}
	}

	fs := flag.NewFlagSet("modules", flag.ExitOnError)
	format := fs.String("format", "table", "Output format: table, json, csv")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	tier := fs.Int("tier", 0, "Filter by tier (1-6)")
	parseFlags(fs, args)

	if *jsonOut {
		*format = "json"
	}
	outFmt := parseFormat(*format)

	filtered := allModules
	if *tier > 0 {
		filtered = make([]moduleInfo, 0)
		for _, m := range allModules {
			if m.Tier == *tier {
				filtered = append(filtered, m)
			}
		}
	}

	switch outFmt {
	case FormatJSON:
		data, _ := json.MarshalIndent(map[string]interface{}{
			"modules": filtered,
			"total":   len(filtered),
		}, "", "  ")
		fmt.Println(string(data))
		return
	case FormatCSV:
		headers := []string{"name", "tier", "tier_name", "description"}
		rows := make([][]string, 0, len(filtered))
		for _, m := range filtered {
			rows = append(rows, []string{
				m.Name,
				fmt.Sprintf("%d", m.Tier),
				m.TierName,
				m.Description,
			})
		}
		writeCSV(os.Stdout, headers, rows)
		return
	}

	// Table (default) — grouped by tier
	fmt.Printf("%s %s\n%s\n\n", bold("🛡"), moduleCatalogTitle(len(filtered)), moduleCatalogScopeNote)

	tbl := NewTable(os.Stdout, "MODULE", "TIER", "CATEGORY", "DESCRIPTION")
	for _, m := range filtered {
		tierStr := fmt.Sprintf("%d", m.Tier)
		if m.Tier == 0 {
			tierStr = "-"
		}
		desc := m.Description
		if len(desc) > 60 {
			desc = desc[:57] + "..."
		}
		tbl.AddRow(m.Name, tierStr, m.TierName, desc)
	}
	tbl.Render()
	fmt.Println()
}

func cmdModulesInfo(args []string) {
	fs := flag.NewFlagSet("modules-info", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	if *jsonOut {
		*format = "json"
	}

	remaining := fs.Args()
	if len(remaining) == 0 {
		errorf("module name required — usage: 1sec modules info <name>")
	}
	name := remaining[0]

	var found *moduleInfo
	for i := range allModules {
		if allModules[i].Name == name {
			found = &allModules[i]
			break
		}
	}
	if found == nil {
		errorf("unknown module %q — run '1sec modules' to see all available modules", name)
	}

	cfg, loadErr := loadModuleInfoConfig(*configPath)
	if loadErr != nil {
		errorf("%v", loadErr)
		return
	}
	enabled := true
	var settings map[string]interface{}
	if cfg != nil {
		enabled = cfg.IsModuleEnabled(name)
		settings = cfg.WithoutDatasetReferences().GetModuleSettings(name)
	}

	if parseFormat(*format) == FormatJSON {
		data, _ := json.MarshalIndent(moduleInfoFieldsWithScope(map[string]interface{}{
			"name":        found.Name,
			"description": found.Description,
			"tier":        found.Tier,
			"tier_name":   found.TierName,
			"event_types": found.EventTypes,
			"enabled":     enabled,
			"settings":    settings,
		}, name), "", "  ")
		fmt.Println(string(data))
		return
	}

	statusIcon := green("●")
	statusText := green(moduleInfoConfigurationLabel(true))
	if !enabled {
		statusIcon = red("○")
		statusText = red(moduleInfoConfigurationLabel(false))
	}

	fmt.Printf("%s Module: %s\n\n", bold("🛡"), bold(found.Name))
	fmt.Printf("  %-16s %s\n", "Description:", found.Description)
	if found.Tier > 0 {
		fmt.Printf("  %-16s Tier %d: %s\n", "Tier:", found.Tier, found.TierName)
	} else {
		fmt.Printf("  %-16s %s\n", "Tier:", found.TierName)
	}
	fmt.Printf("  %-16s %s %s\n", "Configuration:", statusIcon, statusText)

	if len(found.EventTypes) > 0 {
		fmt.Printf("  %-16s %s\n", "Event Types:", strings.Join(found.EventTypes, ", "))
	}

	renderModuleInfoInputScope(os.Stdout, name)

	if len(settings) > 0 {
		fmt.Printf("\n  %s\n", bold("Settings:"))
		for k, v := range settings {
			fmt.Printf("    %-32s %v\n", k+":", v)
		}
	}
	fmt.Println()
}

func setModuleEnabled(raw map[string]interface{}, name string, enable bool) error {
	if raw["modules"] == nil {
		raw["modules"] = map[string]interface{}{}
	}
	modules, ok := raw["modules"].(map[string]interface{})
	if !ok {
		return errors.New("modules is not a map")
	}
	if modules[name] == nil {
		entry := map[string]interface{}{}
		// An entry in the file replaces the default one, settings included.
		if defaults := core.DefaultConfig().Modules[name].Settings; len(defaults) > 0 {
			entry["settings"] = defaults
		}
		modules[name] = entry
	}
	entry, ok := modules[name].(map[string]interface{})
	if !ok {
		return fmt.Errorf("modules.%s is not a map", name)
	}
	entry["enabled"] = enable
	return nil
}

func cmdModulesToggle(args []string, enable bool) {
	fs := flag.NewFlagSet("modules-toggle", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args)

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))

	remaining := fs.Args()
	if len(remaining) == 0 {
		action := "enable"
		if !enable {
			action = "disable"
		}
		errorf("module name required — usage: 1sec modules %s <name>", action)
	}
	name := remaining[0]

	validModule := false
	for _, m := range allModules {
		if m.Name == name {
			validModule = true
			break
		}
	}
	if !validModule {
		errorf("unknown module %q — run '1sec modules' to see all available modules", name)
	}

	if _, err := core.LoadConfig(*configPath); err != nil {
		errorf("loading config: %v", err)
	}
	if _, err := os.Stat(*configPath); errors.Is(err, os.ErrNotExist) {
		if err := core.WritePrivateConfig(*configPath, nil); err != nil {
			errorf("saving config: %v", err)
		}
	}
	if err := editConfigFile(*configPath, func(raw map[string]interface{}) error {
		return setModuleEnabled(raw, name, enable)
	}); err != nil {
		errorf("saving config: %v", err)
	}

	action := "enabled"
	icon := green("✓")
	if !enable {
		action = "disabled"
		icon = yellow("!")
	}
	fmt.Fprintf(os.Stdout, "%s Module %s %s in %s\n", icon, bold(name), action, *configPath)
}
