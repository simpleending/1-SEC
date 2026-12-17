package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestRulesOnlySetupMarkerDoesNotFallThrough(t *testing.T) {
	for _, args := range [][]string{
		{"extra", "--rules-only"}, {"--config", "--rules-only"},
		{"--rules-only=false"}, {"-rules-only"}, {"--rules-only", "--config", "new", "--rules-only"},
	} {
		if _, err := rulesOnlySetupRequested(args); err == nil {
			t.Fatalf("marker was accepted out of position: %v", args)
		}
	}
	if got, err := rulesOnlySetupRequested([]string{"--rules-only", "--config", "new"}); !got || err != nil {
		t.Fatal("explicit first marker did not select rules-only setup")
	}
	if got, err := rulesOnlySetupRequested([]string{"--ai-only"}); got || err != nil {
		t.Fatal("legacy flags unexpectedly changed modes")
	}
}

func TestRulesOnlySetupRejectsUnsafeOptionsWithoutPublish(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--config", ""}, {"--config", "--preset"},
		{"--config", "new", "--profile", "prod"}, {"--config", "new", "--live"},
		{"--config", "new", "--ai-only"}, {"--config", "new", "--non-interactive"},
		{"--config", "new", "--preset", "nonsecret-unknown-value"}, {"extra", "--config", "new"},
	} {
		if err := runRulesOnlySetup(args, func(string, []byte) error {
			t.Fatal("unsafe flags reached the writer")
			return nil
		}); err == nil || strings.Contains(err.Error(), "nonsecret-unknown-value") {
			t.Fatalf("unsafe flags missing a redacted error: %v", err)
		}
	}
}

func TestRulesOnlySetupConfigPreservesRulesWithoutSecrets(t *testing.T) {
	const marker = "NONSECRET-RULES-ENV-SENTINEL"
	for _, key := range []string{"GEMINI_API_KEY", "ONESEC_API_KEY", "ONESEC_CLOUD_API_KEY", "AUTH0_CLIENT_SECRET", "ONESEC_CONFIG"} {
		t.Setenv(key, marker)
	}
	starter, err := decodeRulesOnlyConfig([]byte(fullConfig()))
	if err != nil {
		t.Fatal(err)
	}
	delete(starter.Modules, "ai_analysis_engine")

	for _, preset := range core.ValidPresets() {
		args := []string{"--config", "explicit-new.yaml"}
		if preset != core.PresetSafe {
			args = append(args, "--preset", preset)
		}
		published := false
		if err := runRulesOnlySetup(args, func(path string, data []byte) error {
			published = true
			if path != "explicit-new.yaml" || bytes.Contains(data, []byte(marker)) {
				t.Fatal("target or config inherited environment data")
			}
			cfg, err := decodeRulesOnlyConfig(data)
			if err != nil {
				return err
			}
			if cfg.IsModuleEnabled("ai_analysis_engine") || !cfg.ServerHostIsLoopback() ||
				!cfg.Enforcement.GetDryRun() || cfg.Enforcement.Preset != preset ||
				len(cfg.Enforcement.Policies) != len(core.GetPresetPolicies(preset)) {
				t.Fatal("the config lost the local rules-only dry-run boundary")
			}
			delete(cfg.Modules, "ai_analysis_engine")
			if !reflect.DeepEqual(cfg.Modules, starter.Modules) {
				t.Fatal("local rule module configuration changed")
			}
			return nil
		}); err != nil || !published {
			t.Fatalf("could not plan preset %s safely: %v", preset, err)
		}
	}
}

func TestRulesOnlySetupPreservesExplicitEmptySettings(t *testing.T) {
	cfg, err := decodeRulesOnlyConfig([]byte(fullConfig()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Modules["iot_shield"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{}}
	data, err := marshalRulesOnlyConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeRulesOnlyConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Modules["iot_shield"].Settings == nil || len(got.Modules["iot_shield"].Settings) != 0 {
		t.Fatal("explicitly empty module settings did not round-trip")
	}
	if got.Modules["injection_shield"].Settings != nil {
		t.Fatal("omitted module settings became explicit")
	}
	if !reflect.DeepEqual(got.Modules, cfg.Modules) {
		t.Fatal("rules-only encoding changed module settings")
	}
}

func TestRulesOnlySetupPublishesOnlyToNewPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test-new.yaml")
	args := []string{"--config", path}
	if err := runRulesOnlySetup(args, writeNewRulesOnlyConfig); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRulesOnlyConfig(original); err != nil {
		t.Fatal(err)
	}
	if err := runRulesOnlySetup(append(args, "--preset", core.PresetStrict), writeNewRulesOnlyConfig); err == nil {
		t.Fatal("existing path was not rejected")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(original, after) {
		t.Fatal("existing config was changed")
	}
}

func TestOnboardingPlanOnlyAcceptsStandaloneFlag(t *testing.T) {
	for _, page := range []string{rulesOnlySetupPlan, doctorPlan} {
		for _, args := range [][]string{
			{"--config", "--plan"}, {"--plan", "--config", "active.yaml"},
			{"--plan=false"}, {"-plan"}, {"--", "--plan"}, {"--plan", "future-value"},
		} {
			var out bytes.Buffer
			got, err := runOnboardingPlan(args, &out, page)
			if !got || err == nil || out.Len() != 0 || strings.Contains(err.Error(), "active.yaml") {
				t.Fatal("malformed planning flag could fall through or expose arguments")
			}
		}
		var out bytes.Buffer
		if got, err := runOnboardingPlan([]string{"--plan"}, &out, page); err != nil || !got || out.String() != page {
			t.Fatalf("standalone plan did not produce static help: %v", err)
		}
	}
}

func TestSetupDoctorHelpEntryPointsDoNotTouchConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	const marker = "NONSECRET-DO-NOT-READ"
	path := filepath.Join(dir, "1sec.yaml")
	if err := os.WriteFile(path, []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ONESEC_CONFIG", path)
	for _, call := range []struct {
		command func([]string)
		args    []string
		want    string
	}{
		{cmdSetup, []string{"--plan"}, "Rules-only setup plan (no changes)"},
		{cmdSetup, []string{"--local-plan", "llama_cpp"}, "Local advisory plan: llama_cpp"},
		{cmdDoctor, []string{"--plan"}, "Doctor plan (no diagnostics ran)"},
		{cmdSetup, []string{"help"}, rulesOnlySetupContract},
		{cmdDoctor, []string{"help"}, "Use --plan to see what it would do"},
	} {
		out, err := os.CreateTemp(t.TempDir(), "fixture-output-")
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		func() {
			os.Stdout = out
			defer func() { os.Stdout = old }()
			call.command(call.args)
		}()
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out.Name())
		if err != nil || !bytes.Contains(data, []byte(call.want)) || bytes.Contains(data, []byte(marker)) ||
			bytes.Contains(data, []byte(path)) || bytes.Contains(data, []byte("Setup complete")) {
			t.Fatalf("preflight entry did not stay static: %v", err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != marker {
		t.Fatal("plan or reference changed the selected file")
	}
	dirents, err := os.ReadDir(dir)
	if err != nil || len(dirents) != 1 {
		t.Fatal("plan or reference initialized storage")
	}
}

func TestRulesOnlySetupRejectsAmbiguousPathsAndValues(t *testing.T) {
	for _, args := range [][]string{
		{"--config", "first.yml", "--config", "second.yml"},
		{"--config", "new.yml", "--preset", "safe", "--preset", "strict"},
		{"--config", "//fixture.invalid/share/new.yml"},
		{"--config", `\\fixture.invalid\share\new.yml`},
		{"--config", "not\none-file.yml"},
		{"--config", "new.yml", "--plan"},
		{"--config", "new.yml", "--help"},
	} {
		if err := runRulesOnlySetup(args, func(string, []byte) error {
			t.Fatal("ambiguous option reached the writer")
			return nil
		}); err == nil {
			t.Fatal("ambiguous setup options passed")
		}
	}
}

func TestRulesOnlySetupSymlinkAndExistingPathNoClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "already-here.yml")
	if err := os.WriteFile(path, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	draft, err := rulesOnlyConfig(core.PresetSafe)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeNewRulesOnlyConfig(path, draft); err == nil {
		t.Fatal("existing path was accepted")
	}
	dangling := filepath.Join(dir, "dangling.yml")
	dest := filepath.Join(dir, "never-create.yml")
	if err := os.Symlink(dest, dangling); err != nil {
		t.Skip("symlink creation is not permitted by this test host")
	}
	if err := writeNewRulesOnlyConfig(dangling, draft); err == nil {
		t.Fatal("dangling symlink was accepted as a new path")
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		t.Fatal("a symlink redirected the new-file path")
	}
}

func TestConsoleSearchDrawsRulesAndDoctorReferences(t *testing.T) {
	s, err := newConsole(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, name, want string }{
		{"/setup --plan", "setup", "Show a no-execution setup plan"},
		{"/doctor --plan", "doctor", "Use --plan to see what it would do"},
		{"/rules-only", "rules-only", "Enter here displays help only"},
	} {
		consoleType(s, tc.input)
		if got := s.matches(); len(got) == 0 || got[s.cursor(got)].name != tc.name {
			t.Fatal("progressive search did not find the intended reference")
		}
		s.key("enter")
		if !strings.Contains(s.doc, tc.want) {
			t.Fatal("Enter did not open only the expected reference")
		}
	}
}
