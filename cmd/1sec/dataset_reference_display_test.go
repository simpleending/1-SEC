package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// Exercise actual local display commands, not a mock serialization of settings.
func TestDatasetReferencesNotInCLIConfigOrModulesInfo(t *testing.T) {
	// Do not read a user's selected profile or environment credentials into a fixture.
	for _, key := range []string{"ONESEC_PROFILE", "ONESEC_API_KEY", "ONESEC_CORS_ORIGINS", "ONESEC_CLOUD_API_KEY", "ONESEC_CLOUD_API_URL", "AUTH0_DOMAIN", "AUTH0_CLIENT_ID", "AUTH0_CLIENT_SECRET", "ONESEC_RUST_ENGINE", "ONESEC_LOG_LEVEL", "ONESEC_ALLOW_UNKNOWN_CONFIG_FIELDS"} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.yaml")
	cfg := core.DefaultConfig()
	cfg.Modules["data_poisoning"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"ordinary_setting": "neighbor-value", "dataset_expectations": map[string]any{"private-fixture": map[string]any{"source": "fixture-origin", "lineage_id": "fixture-revision", "hash": "sha256:" + strings.Repeat("a", 64)}}}}
	if err := core.SaveConfig(cfg, path); err != nil {
		t.Fatal(err)
	}
	check := func(name string, b []byte) {
		t.Helper()
		if !strings.Contains(string(b), "neighbor-value") {
			t.Fatalf("%s hid unrelated setting", name)
		}
		for _, hidden := range []string{"dataset_expectations", "private-fixture", "fixture-origin", "fixture-revision", "sha256:" + strings.Repeat("a", 64)} {
			if strings.Contains(string(b), hidden) {
				t.Fatalf("%s returned private reference", name)
			}
		}
	}
	for _, format := range []string{"json", "table"} {
		for _, raw := range []bool{false, true} {
			dst := filepath.Join(dir, "cfg-"+format)
			args := []string{"--config", path, "--format", format, "--output", dst}
			if raw {
				args = append(args, "--show-secrets")
			}
			cmdConfig(args)
			b, err := os.ReadFile(dst)
			if err != nil {
				t.Fatal(err)
			}
			check("config "+format, b)
		}
		t.Run("module-"+format, func(t *testing.T) {
			file, err := os.CreateTemp(dir, "info-*")
			if err != nil {
				t.Fatal(err)
			}
			original := os.Stdout
			func() {
				defer func() { os.Stdout = original }()
				os.Stdout = file
				cmdModulesInfo([]string{"--config", path, "--format", format, "data_poisoning"})
			}()
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			check("modules info "+format, b)
		})
	}
}

func TestDatasetReferenceCLIPreflight(t *testing.T) {
	cfg := core.DefaultConfig()
	if issues := moduleConfigIssues(cfg); len(issues) != 0 {
		t.Fatalf("default module settings: %v", issues)
	}
	cfg.Modules["data_poisoning"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"dataset_expectations": map[string]any{"private-sentinel": map[string]any{"source": "s", "lineage_id": "v1", "hash": "private-bad-value"}}}}
	issues := moduleConfigIssues(cfg)
	if len(issues) != 1 || !strings.Contains(issues[0], "dataset_expectations") || strings.Contains(issues[0], "private-") {
		t.Fatal("invalid opt-in must return only a value-free schema error")
	}
	cfg.Modules["unrelated_unknown_module"] = core.ModuleConfig{}
	if issues = moduleConfigIssues(cfg); len(issues) != 2 {
		t.Fatal("preflight lost unrelated module validation")
	}
}

// Use only the test executable and a parent-created fictional config: CLI
// errors exit by design. No server, credential, shell, or provider is involved.
func TestDatasetReferenceSetFeedback(t *testing.T) {
	a := os.Args
	if len(a) >= 6 && a[len(a)-4] == "1sec-private-reference-set-fixture" {
		cmdConfigSet([]string{"--config", a[len(a)-3], a[len(a)-2], a[len(a)-1]})
		return
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "fixture.yaml")
	root := "modules.data_poisoning.settings.dataset_expectations"
	id := "private-dataset-example"
	value := "private-revision-example"
	if err := os.WriteFile(file, []byte("modules: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(key, val string, success bool) string {
		t.Helper()
		c := exec.Command(os.Args[0], "-test.run=^TestDatasetReferenceSetFeedback$", "--", "1sec-private-reference-set-fixture", file, key, val)
		c.Env = append(os.Environ(), "ONESEC_PROFILE=")
		b, err := c.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("unexpected command success=%v", err == nil)
		}
		return string(b)
	}
	check := func(msg string) {
		t.Helper()
		for _, v := range []string{root, id, value, file} {
			if strings.Contains(msg, v) {
				t.Fatal("private command feedback disclosed an argument")
			}
		}
	}
	msg := run(root+"."+id+".lineage_id", value, true)
	check(msg)
	if !strings.Contains(msg, "Updated private dataset reference.") {
		t.Fatal("missing private write acknowledgement")
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), value) || !strings.Contains(string(b), id) {
		t.Fatal("private write did not persist")
	}
	msg = run(root+"."+id+".lineage_id.child", value, false)
	check(msg)
	after, err := os.ReadFile(file)
	if err != nil || string(b) != string(after) {
		t.Fatal("rejected nested write changed config")
	}
	neighbor := "modules.data_poisoning.settings.dataset_expectations_notes"
	msg = run(neighbor, "ordinary-value", true)
	if !strings.Contains(msg, neighbor) || !strings.Contains(msg, "ordinary-value") {
		t.Fatal("unrelated config feedback changed")
	}
}

// Only parent-created fictional paths, profiles and values are used; the
// subprocess captures the CLI's intentional process exits.
func TestDatasetReferenceSelectedProfileCannotWriteFallback(t *testing.T) {
	a := os.Args
	if len(a) >= 7 && a[len(a)-5] == "1sec-private-profile-fixture" {
		args := []string{"--config", a[len(a)-4]}
		if selected := a[len(a)-3]; selected != "" {
			args = append(args, "--profile", selected)
		}
		cmdConfigSet(append(args, a[len(a)-2], a[len(a)-1]))
		return
	}
	const name = "known-fixture"
	const value = "fictional-reference-value"
	const key = "modules.data_poisoning.settings.dataset_expectations.fictional-id.lineage_id"
	const original = "modules: {}\n"
	for _, tc := range []struct {
		name, arg, env string
		ok, ordinary   bool
	}{
		{"missing-flag", "absent-fixture", "", false, false},
		{"invalid-flag-wins-over-valid-env", "invalid/fixture", name, false, false},
		{"missing-env", "", "absent-fixture", false, false},
		{"invalid-env", "", "invalid/fixture", false, false},
		{"non-regular-profile", "directory-fixture", "", false, false},
		{"valid-flag-wins-over-invalid-env", name, "invalid/fixture", true, false},
		{"valid-env", "", name, true, false},
		{"ordinary-setter-never-writes-the-fallback", "absent-fixture", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			home := filepath.Join(dir, "fictional-home")
			profiles := filepath.Join(home, ".1sec", "profiles")
			if err := os.MkdirAll(filepath.Join(profiles, "directory-fixture.yaml"), 0700); err != nil {
				t.Fatal(err)
			}
			fallback := filepath.Join(dir, "fictional-fallback.yaml")
			known := filepath.Join(profiles, name+".yaml")
			for _, file := range []string{fallback, known} {
				if err := os.WriteFile(file, []byte(original), 0600); err != nil {
					t.Fatal(err)
				}
			}
			useKey := key
			if tc.ordinary {
				useKey = "logging.level"
			}
			c := exec.Command(os.Args[0], "-test.run=^TestDatasetReferenceSelectedProfileCannotWriteFallback$", "--", "1sec-private-profile-fixture", fallback, tc.arg, useKey, value)
			c.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "ONESEC_PROFILE="+tc.env, "ONESEC_CONFIG=")
			b, err := c.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected command success=%v", err == nil)
			}
			msg := string(b)
			if !tc.ordinary {
				for _, v := range []string{dir, home, fallback, known, key, "fictional-id", value, tc.arg, tc.env} {
					if v != "" && strings.Contains(msg, v) {
						t.Fatal("private command feedback disclosed an argument or path")
					}
				}
				if !tc.ok && !strings.Contains(msg, "private dataset reference profile is unavailable; config not changed") {
					t.Fatal("missing generic private rejection")
				}
				if tc.ok && !strings.Contains(msg, "Updated private dataset reference.") {
					t.Fatal("missing private acknowledgement")
				}
			} else if !strings.Contains(msg, tc.arg) || !strings.Contains(msg, "not found") {
				t.Fatal("the missing profile was not named")
			}
			check := func(file string, changed bool) {
				t.Helper()
				got, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if changed && !strings.Contains(string(got), value) {
					t.Fatal("intended config not updated")
				}
				if !changed && string(got) != original {
					t.Fatal("non-target config changed")
				}
			}
			check(fallback, false)
			check(known, tc.ok)
			if _, err := os.Stat(filepath.Join(profiles, "absent-fixture.yaml")); !os.IsNotExist(err) {
				t.Fatal("missing profile was created or inaccessible")
			}
		})
	}
}
