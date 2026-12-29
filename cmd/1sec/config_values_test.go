package main

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

func TestModuleValuesNumericLimits(t *testing.T) {
	for _, key := range []string{"api_max_rpm", "bola_threshold", "graphql_max_aliases", "graphql_max_depth", "behavior_spike_threshold"} {
		t.Run(key, func(t *testing.T) {
			module := "api_fortress"
			fraction := key == "behavior_spike_threshold"
			if fraction {
				module = "iot_shield"
			}
			for _, tc := range []struct {
				input any
				valid bool
			}{
				{1, true}, {float64(7), true}, {int64(math.MaxInt32), true}, {float64(math.MaxInt32), true},
				{0.5, fraction}, {2.75, fraction}, {math.SmallestNonzeroFloat64, fraction},
				{0, false}, {-2, false}, {int64(math.MaxInt32) + 1, false}, {float64(math.MaxInt32) + 0.25, false},
				{math.NaN(), false}, {math.Inf(1), false}, {math.Inf(-1), false},
				{nil, false}, {true, false}, {"12", false}, {"private-text", false}, {[]any{1}, false}, {map[string]any{"private": true}, false},
			} {
				cfg := &core.Config{Modules: map[string]core.ModuleConfig{
					module: {Enabled: true, Settings: map[string]any{key: tc.input}},
				}}
				warning, issues := checkModuleValues(cfg)
				if warning != "" || (len(issues) == 0) != tc.valid || len(issues) > 1 {
					t.Fatalf("input %T %v produced %q %v", tc.input, tc.input, warning, issues)
				}
				if !tc.valid && (!strings.Contains(issues[0], "modules."+module+".settings."+key) || strings.Contains(issues[0], "private")) {
					t.Fatalf("diagnostic needs a fixed field path and no supplied values: %q", issues[0])
				}
			}
		})
	}
}

func TestModuleValuesYAML(t *testing.T) {
	for _, tc := range []struct {
		count, multiplier string
		want              int
	}{
		{"10", "2.5", 0}, {"10.0", "0.5", 0}, {"0.75", "0.75", 1},
		{"'10'", "0", 2}, {"null", "null", 2}, {"-3", "-1", 2},
	} {
		var cfg core.Config
		raw := fmt.Sprintf("modules:\n  api_fortress:\n    enabled: true\n    settings: {api_max_rpm: %s}\n  iot_shield:\n    enabled: true\n    settings: {behavior_spike_threshold: %s}\n", tc.count, tc.multiplier)
		if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		if warning, issues := checkModuleValues(&cfg); warning != "" || len(issues) != tc.want {
			t.Fatalf("%q: %q %v", raw, warning, issues)
		}
	}
}

func TestModuleValuesGroupsAndOrdering(t *testing.T) {
	if warning, issues := checkModuleValues(&core.Config{}); warning != "" || len(issues) != 0 {
		t.Fatal("absent options must keep defaults")
	}
	api := map[string]any{"graphql_max_depth": 1.5, "graphql_max_aliases": nil, "api_max_rpm": 0, "bola_threshold": "private-count"}
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{
		"api_fortress":   {Enabled: true, Settings: api},
		"iot_shield":     {Enabled: true, Settings: map[string]any{"behavior_spike_threshold": -1}},
		"data_poisoning": {Enabled: true, Settings: map[string]any{"trusted_data_sources": []any{false}}},
	}}
	want := []string{"trusted_data_sources", "api_max_rpm", "bola_threshold", "graphql_max_aliases", "graphql_max_depth", "behavior_spike_threshold"}
	before, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 10 {
		warning, issues := checkModuleValues(cfg)
		if warning != "" || len(issues) != len(want) {
			t.Fatalf("expected all issues in one pass: %q %v", warning, issues)
		}
		for i, key := range want {
			if !strings.Contains(issues[i], key) || strings.Contains(issues[i], "private") {
				t.Fatal(issues)
			}
		}
	}
	after, err := yaml.Marshal(cfg)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("configuration changed during validation")
	}
	for k, m := range cfg.Modules {
		m.Enabled = false
		cfg.Modules[k] = m
	}
	if warning, issues := checkModuleValues(cfg); warning != "" || len(issues) > 0 {
		t.Fatal("disabled modules produced issues")
	}
}

func TestModuleValuesPlanWarning(t *testing.T) {
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{
		"data_poisoning": {Enabled: true, Settings: map[string]any{
			"trusted_data_sources": []any{"first"},
			"dataset_revision_plans": map[string]any{"weather": map[string]any{
				"source": "second", "reporter": "studio", "tenant_id": "orchard",
				"revisions": []any{
					map[string]any{"lineage_id": "morning", "hash": "sha256:" + strings.Repeat("a", 64), "record_count": 1},
					map[string]any{"lineage_id": "noon", "hash": "sha256:" + strings.Repeat("b", 64), "record_count": 2},
				},
			}},
		}},
	}}
	if warning, issues := checkModuleValues(cfg); !strings.Contains(warning, "1 of 1") || len(issues) != 0 {
		t.Fatal(warning, issues)
	}
	cfg.Modules["api_fortress"] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"graphql_max_depth": 0.25}}
	if warning, issues := checkModuleValues(cfg); warning != "" || len(issues) != 1 {
		t.Fatal("an error must take precedence", warning, issues)
	}
}
