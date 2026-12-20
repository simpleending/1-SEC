package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestDraftQuarantineReview(t *testing.T) {
	for _, preset := range core.ValidPresets() {
		t.Run(preset, func(t *testing.T) {
			before := core.GetPresetPolicies(preset)
			var out bytes.Buffer
			if err := runEnforcePreset([]string{preset, "--show", "--format", "json"}, &out, io.Discard, generatePresetConfig); err != nil {
				t.Fatal(err)
			}
			var preview struct {
				Approval *core.ApprovalGateConfig `json:"approval_gate"`
			}
			if err := json.Unmarshal(out.Bytes(), &preview); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "draft.yaml")
			if err := runEnforcePreset([]string{preset, "--config", path, "--dry-run"}, io.Discard, io.Discard, generatePresetConfig); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var setup []byte
			if err := runRulesOnlySetup([]string{"--config", filepath.Join(t.TempDir(), "setup.yaml"), "--preset", preset}, func(_ string, data []byte) error { setup = data; return nil }); err != nil {
				t.Fatal(err)
			}
			for _, source := range [][]byte{data, setup} {
				cfg, err := decodeRulesOnlyConfig(source)
				if err != nil {
					t.Fatal(err)
				}
				ec := cfg.Enforcement
				if ec == nil || !ec.Enabled || !ec.GetDryRun() {
					t.Fatal("draft must be dry-run")
				}
				gate := core.NewApprovalGate(zerolog.Nop(), ec.ApprovalGate)
				defer gate.Stop()
				count := 0
				for _, p := range ec.Policies {
					for _, a := range p.Actions {
						if a.Action != string(core.ActionQuarantineFile) {
							continue
						}
						count++
						if a.SkipApproval || !gate.RequiresApprovalForRule(core.ActionQuarantineFile, core.SeverityCritical, a.SkipApproval) {
							t.Fatal("quarantine must require a decision even at critical severity")
						}
					}
				}
				switch preset {
				case core.PresetLax, core.PresetSafe:
					if count != 0 || preview.Approval != nil || ec.ApprovalGate.Enabled {
						t.Fatal("unexpected quarantine or gate")
					}
				default:
					if count != 2 || preview.Approval == nil || !reflect.DeepEqual(*preview.Approval, ec.ApprovalGate) {
						t.Fatal("quarantine gate missing or preview disagrees")
					}
					if len(ec.ApprovalGate.RequireApproval) != 1 || ec.ApprovalGate.AutoApproveAbove != "" {
						t.Fatal("changed unrelated rules or automatic threshold")
					}
				}
			}
			if !reflect.DeepEqual(before, core.GetPresetPolicies(preset)) {
				t.Fatal("existing policies changed")
			}
		})
	}
}

func TestAutomaticQuarantineDraftThresholds(t *testing.T) {
	for _, tc := range []struct {
		mode, threshold            string
		reviewHigh, reviewCritical bool
	}{
		{"review", "", true, true},
		{"auto-high", "HIGH", false, false},
		{"auto-critical", "CRITICAL", true, false},
	} {
		for _, preset := range []string{core.PresetBalanced, core.PresetStrict, core.PresetVPSAgent} {
			t.Run(preset+"/"+tc.mode, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "draft.yaml")
				var out bytes.Buffer
				if err := runEnforcePreset([]string{"--quarantine", tc.mode, preset, "--show", "--format=json"}, &out, io.Discard, generatePresetConfig); err != nil {
					t.Fatal(err)
				}
				var preview struct {
					Gate core.ApprovalGateConfig `json:"approval_gate"`
				}
				if err := json.Unmarshal(out.Bytes(), &preview); err != nil || preview.Gate.AutoApproveAbove != tc.threshold {
					t.Fatal("preview threshold")
				}
				if err := runEnforcePreset([]string{preset, "--config", path, "--quarantine=" + tc.mode}, io.Discard, io.Discard, generatePresetConfig); err != nil {
					t.Fatal(err)
				}
				generated, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var setup []byte
				if err := runRulesOnlySetup([]string{"--config", "fixture.yaml", "--preset", preset, "--quarantine", tc.mode}, func(_ string, data []byte) error { setup = data; return nil }); err != nil {
					t.Fatal(err)
				}
				for _, data := range [][]byte{generated, setup} {
					cfg, err := decodeRulesOnlyConfig(data)
					if err != nil {
						t.Fatal(err)
					}
					ec := cfg.Enforcement
					if !ec.GetDryRun() || !reflect.DeepEqual(preview.Gate, ec.ApprovalGate) {
						t.Fatal("draft differs from preview or is live")
					}
					if len(ec.ApprovalGate.RequireApproval) != 1 || ec.ApprovalGate.RequireApproval[0] != "quarantine_file" {
						t.Fatal("threshold scope changed")
					}
					g := core.NewApprovalGate(zerolog.Nop(), ec.ApprovalGate)
					defer g.Stop()
					if !g.RequiresApprovalForRule(core.ActionQuarantineFile, core.SeverityMedium, false) ||
						g.RequiresApprovalForRule(core.ActionQuarantineFile, core.SeverityHigh, false) != tc.reviewHigh ||
						g.RequiresApprovalForRule(core.ActionQuarantineFile, core.SeverityCritical, false) != tc.reviewCritical {
						t.Fatal("wrong eligibility at threshold")
					}
					defaults := core.GetPresetBundle(preset)
					for mod, p := range ec.Policies {
						for i, a := range p.Actions {
							if a.MinSeverity != defaults.Policies[mod].Actions[i].MinSeverity || a.Action == "quarantine_file" && a.SkipApproval {
								t.Fatal("policy severity changed or review bypassed")
							}
						}
					}
				}
			})
		}
	}
}

func TestUnsupportedQuarantineSettingsNeverWrite(t *testing.T) {
	for _, args := range [][]string{
		{"safe", "--quarantine", "auto-critical"},
		{"lax", "--quarantine", "auto-high"},
		{"balanced", "--quarantine", "yes"},
		{"strict", "--quarantine", "review", "--quarantine", "auto-high"},
		{"vps-agent", "--quarantine", ""},
	} {
		never := func(string, string, *core.PresetBundle) error { t.Fatal("unexpected write"); return nil }
		if runEnforcePreset(append(args, "--config", "fixture.yaml"), io.Discard, io.Discard, never) == nil {
			t.Fatal("invalid enforcement policy accepted")
		}
		setup := append([]string{"--config", "fixture.yaml", "--preset"}, args...)
		if runRulesOnlySetup(setup, func(string, []byte) error { t.Fatal("unexpected publish"); return nil }) == nil {
			t.Fatal("invalid setup policy accepted")
		}
	}
}
