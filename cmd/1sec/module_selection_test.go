package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestSelectStartupModulesPreservesDefaultsAndRejectsAtomically(t *testing.T) {
	const fixture = "keep configured tuning"
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{
		"network_guardian": {Enabled: true, Settings: map[string]interface{}{"fixture": fixture}},
		"auth_fortress":    {Enabled: false},
	}}
	for _, input := range []string{"", "unknown_module", "auth_fortress,unknown_module", " , "} {
		err := selectStartupModules(cfg, input)
		if (err != nil) != (input != "") {
			t.Fatalf("input %q: %v", input, err)
		}
		if !cfg.IsModuleEnabled("network_guardian") || cfg.IsModuleEnabled("auth_fortress") ||
			len(cfg.Modules) != 2 || cfg.GetModuleSettings("network_guardian")["fixture"] != fixture {
			t.Fatalf("default or invalid selection mutated the config: %+v", cfg.Modules)
		}
	}

	if err := selectStartupModules(cfg, " auth_fortress,network_guardian,auth_fortress, "); err != nil {
		t.Fatal(err)
	}
	for _, mod := range builtinModules() {
		want := mod.Name() == "auth_fortress" || mod.Name() == "network_guardian"
		if got := cfg.IsModuleEnabled(mod.Name()); got != want {
			t.Errorf("%s enabled = %t, want %t", mod.Name(), got, want)
		}
	}
	if cfg.GetModuleSettings("network_guardian")["fixture"] != fixture {
		t.Fatal("explicit module selection discarded settings")
	}
}

func TestUpDryRunModuleSelection(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "settings.yaml")
	if err := os.WriteFile(cfgPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, selection, want string
		valid                 bool
	}{
		{"defaults", "", "16/16 modules enabled", true},
		{"selective", "network_guardian, auth_fortress", "2/16 modules enabled", true},
		{"unknown", "unknown_module", "unknown module", false},
		{"mixed", "network_guardian,unknown_module", "unknown module", false},
		{"empty-list", " , ", "no module names", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-test.run=^TestUpDryRunModuleFixture$", "--", "--quiet", "--dry-run", "--config", cfgPath}
			if tc.selection != "" {
				args = append(args, "--modules", tc.selection)
			}
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), "ONESEC_TEST_UP_DRY_RUN=1", "ONESEC_API_KEY=", "ONESEC_CLOUD_API_KEY=")
			output, err := cmd.CombinedOutput()
			body := string(output)
			if (err == nil) != tc.valid || !strings.Contains(body, tc.want) {
				t.Fatalf("exit=%v output=%s, want valid=%t and %q", err, body, tc.valid, tc.want)
			}
			if !tc.valid && strings.Contains(body, "Config valid") || strings.Contains(body, "1SEC running") {
				t.Fatalf("dry-run produced a false success/runtime start statement: %s", body)
			}
		})
	}
}

func TestUpDryRunModuleFixture(t *testing.T) {
	if os.Getenv("ONESEC_TEST_UP_DRY_RUN") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			cmdUp(os.Args[i+1:])
			return
		}
	}
	t.Fatal("missing dry-run arguments")
}

func TestModuleConfigNames(t *testing.T) {
	if os.Getenv("ONESEC_TEST_VALIDATE_NAMES") == "1" {
		for i, arg := range os.Args {
			if arg != "--" {
				continue
			}
			switch os.Args[i+1] {
			case "config":
				cmdConfig(os.Args[i+2:])
			case "up":
				cmdUp(os.Args[i+2:])
			}
			return
		}
		t.Fatal("missing command")
	}
	for _, tc := range []struct {
		name, yaml, want string
		ok               bool
	}{
		{"defaults", "", "16/16 modules enabled", true},
		{"missing file", "", "settings.yaml", false},
		{"disabled", "modules:\n  auth_fortress:\n    enabled: false\n", "15/16 modules enabled", true},
		{"relative hunter", "rust_engine:\n  file_hunt: true\n  binary: 1sec-engine\n", "requires an absolute", false},
		{"hold without grant", "management_access:\n  workload_holds:\n    - name: calendar\n      operator: job\n      seconds: 60\n", "workload holds require scoped grants", false},
		{"typo", "modules:\n  legacy_observer:\n    enabled: true\n", "unknown module \"legacy_observer\"", false},
		{"disabled typo", "modules:\n  legacy_observer:\n    enabled: false\n", "unknown module \"legacy_observer\"", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.yaml")
			if tc.name != "missing file" {
				if err := os.WriteFile(path, []byte(tc.yaml), 0600); err != nil {
					t.Fatal(err)
				}
			}
			commands := [][]string{{"config", "--validate"}, {"up", "--dry-run", "--quiet"}}
			if !tc.ok {
				commands = append(commands, []string{"up", "--dry-run", "--quiet", "--modules", "auth_fortress", "--allow-unknown-config-fields"})
			}
			for _, args := range commands {
				argv := append([]string{"-test.run=^TestModuleConfigNames$", "--"}, args...)
				cmd := exec.Command(os.Args[0], append(argv, "--config", path)...)
				cmd.Env = []string{"SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "HOME=" + t.TempDir(), "ONESEC_TEST_VALIDATE_NAMES=1"}
				out, err := cmd.CombinedOutput()
				if (err == nil) != tc.ok || !strings.Contains(string(out), tc.want) || (!tc.ok && strings.Contains(string(out), "Config valid")) {
					t.Errorf("%v returned %v, output %s", args, err, out)
				}
			}
		})
	}
}
