package datapoisoning

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestRevisionConfigSourceWarning(t *testing.T) {
	for _, cfg := range []*core.Config{nil, {}} {
		if warning, err := CheckSourceConfig(cfg); err != nil || warning != "" {
			t.Fatal("unexpected issue without settings", warning, err)
		}
	}
	for _, tc := range []struct {
		name     string
		sources  any
		disabled bool
		want     string
	}{
		{"absent", nil, false, ""},
		{"trimmed", []any{" another ", " studio "}, false, ""},
		{"wrong case", []any{"Studio"}, false, "1 of 1"},
		{"reporter only", []any{"publisher"}, false, "1 of 1"},
		{"disabled", []any{"another"}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, row := samplePlan()
			row["source"] = "studio"
			mod := cfg.Modules[ModuleName]
			mod.Enabled = !tc.disabled
			cfg.Modules[ModuleName] = mod
			if tc.sources != nil {
				mod.Settings["trusted_data_sources"] = tc.sources
			}
			before, err := json.Marshal(mod.Settings)
			if err != nil {
				t.Fatal(err)
			}
			got, err := CheckSourceConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
				t.Fatalf("expected %q in warning %q", tc.want, got)
			}
			after, err := json.Marshal(mod.Settings)
			if err != nil || string(before) != string(after) {
				t.Fatal("settings changed")
			}
			if err := ValidateDatasetReferenceConfig(cfg); err != nil {
				t.Fatal("warning rejected a plan", err)
			}
		})
	}
}

func TestRevisionConfigSourceLocation(t *testing.T) {
	cfg, _ := samplePlan()
	settings := cfg.GetModuleSettings(ModuleName)
	settings["trusted_data_sources"] = []any{"publisher"}
	rows := settings[planSetting].(map[string]any)
	for _, name := range []string{"vault-private", "zz-private"} {
		_, row := samplePlan()
		row["source"] = "private-source"
		rows[name] = row
	}
	for range 10 {
		got, err := CheckSourceConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"2 of 3", "dataset 2", "sorted ID order", "trusted_data_sources"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q in %q", want, got)
			}
		}
		for _, secret := range []string{"private", "publisher", "reviews", "team", contentHash("one")} {
			if strings.Contains(got, secret) {
				t.Fatal("warning contains a private field")
			}
		}
	}
}

func TestRevisionConfigFieldErrors(t *testing.T) {
	for _, tc := range []struct {
		field  string
		step   int
		value  any
		reason string
	}{
		{"source", 0, "external", "source"},
		{"reporter", 0, "private value", "reporter"},
		{"tenant_id", 0, nil, "tenant_id"},
		{"revisions", 0, []any{}, "revisions"},
		{"private-field", 0, 1, "unexpected field"},
		{"hash", 2, "private value", "hash"},
		{"hash", 3, "sha256:" + contentHash("one"), "duplicates revision 1"},
		{"record_count", 2, -1, "record_count"},
		{"lineage_id", 3, nil, "lineage_id"},
		{"private-field", 1, 1, "unexpected field"},
	} {
		cfg, row := samplePlan()
		_, first := samplePlan()
		cfg.GetModuleSettings(ModuleName)[planSetting].(map[string]any)["a-private"] = first
		target := row
		if tc.step != 0 {
			target = row["revisions"].([]any)[tc.step-1].(map[string]any)
		}
		if tc.value == nil {
			delete(target, tc.field)
		} else {
			target[tc.field] = tc.value
		}
		err := ValidateDatasetReferenceConfig(cfg)
		if err == nil {
			t.Fatalf("accepted %s", tc.field)
		}
		msg := err.Error()
		if !strings.Contains(msg, "dataset 2 in sorted ID order") || !strings.Contains(msg, tc.reason) ||
			(tc.step > 0 && !strings.Contains(msg, fmt.Sprintf("revision %d", tc.step))) {
			t.Errorf("wrong location or reason for %s: %s", tc.field, msg)
		}
		for _, secret := range []string{"private", "publisher", "team", "reviews", contentHash("one")} {
			if strings.Contains(msg, secret) {
				t.Fatalf("disclosed private value in %s error", tc.field)
			}
		}
		if loaded, e := readPlans(cfg); loaded != nil || e != errPlan {
			t.Fatal("invalid plan changed loader behavior")
		}
	}
}

func TestRevisionConfigTotalLimit(t *testing.T) {
	cfg, row := samplePlan()
	_, second := samplePlan()
	cfg.GetModuleSettings(ModuleName)[planSetting].(map[string]any)["second"] = second
	steps := make([]any, 16384)
	for i := range steps {
		steps[i] = map[string]any{"hash": fmt.Sprintf("sha256:%064x", i+1), "record_count": i, "lineage_id": "weather"}
	}
	row["revisions"] = steps[:16381]
	if err := ValidateDatasetReferenceConfig(cfg); err != nil {
		t.Fatal(err)
	}
	row["revisions"] = steps[:16382]
	if err := ValidateDatasetReferenceConfig(cfg); err == nil || !strings.Contains(err.Error(), "16384") {
		t.Fatal("missing total revision limit", err)
	}
}

// A configuration can have either source list without any revision plan.
// Check malformed, absent and valid examples against the startup parser
// without starting a module or reading a real configuration.
func TestRevisionConfigSourceLists(t *testing.T) {
	for _, key := range []string{"trusted_data_sources", "trusted_rag_sources"} {
		for _, enabled := range []bool{false, true} {
			for _, raw := range []any{
				nil, false, "private-entry", []any{}, []any{"   "},
				[]any{"private-entry", 7}, []any{"private-entry", " another "},
			} {
				settings := map[string]any{key: raw}
				cfg := &core.Config{Modules: map[string]core.ModuleConfig{
					ModuleName: {Enabled: enabled, Settings: settings},
				}}
				_, parseErr := core.TextListSetting(settings, key)
				warning, err := CheckSourceConfig(cfg)
				if warning != "" || (err != nil) != (enabled && parseErr != nil) {
					t.Fatalf("%s validation disagrees with list parser", key)
				}
				if err != nil && (!strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "private-entry")) {
					t.Fatalf("expected only the setting name and reason for %s", key)
				}
			}
		}
	}
	cfg, _ := samplePlan()
	settings := cfg.GetModuleSettings(ModuleName)
	settings["trusted_data_sources"] = []any{"different"}
	settings["trusted_rag_sources"] = []any{" "}
	if warning, err := CheckSourceConfig(cfg); warning != "" || err == nil || !strings.Contains(err.Error(), "trusted_rag_sources") {
		t.Fatal("invalid list must take precedence over an advisory", warning, err)
	}
}
