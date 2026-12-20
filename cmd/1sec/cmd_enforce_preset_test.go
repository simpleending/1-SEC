package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

func TestEnforcePresetPreviewNeverReachesWriter(t *testing.T) {
	for _, args := range [][]string{
		{"balanced", "--show", "--format", "json"},
		{"--show", "--format=json", "balanced"},
		{"--config", "unused-fixture.yaml", "balanced", "--show=true", "--format", "json"},
		{"balanced", "--show", "--dry-run=false", "--format", "json"},
	} {
		var out bytes.Buffer
		neverGenerate := func(string, string, *core.PresetBundle) error {
			t.Fatal("show reached the config writer")
			return nil
		}
		if err := runEnforcePreset(args, &out, io.Discard, neverGenerate); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(out.String(), `"preset": "balanced"`) {
			t.Fatalf("%v did not return a JSON preview", args)
		}
	}
}

func TestEnforcePresetRejectsUnsafeArgumentsBeforeWrites(t *testing.T) {
	for _, args := range [][]string{
		{"balanced", "--sho"},
		{"balanced", "--config", "--show"},
		{"--config", "--show", "balanced"},
		{"balanced", "--format", "--show"},
		{"balanced", "--dry-run=invalid"},
		{"--show", "balanced", "--show=false"},
		{"balanced", "--show", "--show=false"},
		{"balanced", "--dry-run=true", "--dry-run=false"},
		{"balanced", "--", "--show"},
		{"--", "balanced", "--show"},
		{"balanced", "extra"},
		{"balanced"},
		{"balanced", "--config", "unused.yaml", "--dry-run=false"},
	} {
		neverGenerate := func(string, string, *core.PresetBundle) error {
			t.Fatalf("unsafe options reached the config writer: %v", args)
			return nil
		}
		if err := runEnforcePreset(args, io.Discard, io.Discard, neverGenerate); err == nil {
			t.Fatalf("unsafe form did not report an error: %v", args)
		}
	}
}

func TestEnforcePresetRejectsDuplicateConfigWithoutSelectingOrEchoingPath(t *testing.T) {
	const first = "fixture-primary.yaml"
	const second = "fixture-alternative.yaml"
	for _, args := range [][]string{
		{"--config", first, "--config", second, "balanced"},
		{"balanced", "--config", first, "--config=" + second},
		{"--config=" + first, "balanced", "--config", second},
		{"balanced", "--config", first, "--config", first},
		{"--config", first, "balanced", "--show", "--config=" + second},
	} {
		var output bytes.Buffer
		generated := 0
		err := runEnforcePreset(args, &output, &output, func(string, string, *core.PresetBundle) error {
			generated++
			return nil
		})
		if err == nil || err.Error() != "choose only one --config path" || generated != 0 || output.Len() != 0 {
			t.Fatal("ambiguous config did not fail before a preview or write")
		}
	}
}

func TestEnforcePresetHonorsExplicitDraftPathInBothOrders(t *testing.T) {
	t.Setenv("ONESEC_CONFIG", "expected-not-to-be-used.yaml")
	for _, args := range [][]string{
		{"lax", "--config", "configs/default.yaml", "--dry-run"},
		{"--config", "configs/default.yaml", "--dry-run", "lax"},
	} {
		calls := 0
		var out bytes.Buffer
		generate := func(path, name string, _ *core.PresetBundle) error {
			calls++
			if path != "configs/default.yaml" || name != "lax" {
				t.Fatal("explicit path or preset lost")
			}
			return nil
		}
		if err := runEnforcePreset(args, &out, io.Discard, generate); err != nil || calls != 1 || !strings.Contains(out.String(), "DRY RUN") {
			t.Fatalf("expected a new dry-run draft: calls=%d error=%v", calls, err)
		}
	}
}

func TestPresetDraftNeverSerializesEnvironment(t *testing.T) {
	const marker = "SYNTHETIC-PRESET-ENV-SENTINEL"
	for _, key := range []string{"ONESEC_API_KEY", "ONESEC_CLOUD_API_KEY", "AUTH0_CLIENT_SECRET", "ONESEC_LOG_LEVEL"} {
		t.Setenv(key, marker)
	}
	path := filepath.Join(t.TempDir(), "draft.yaml")
	if err := generatePresetConfig(path, "lax", core.GetPresetBundle("lax")); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := yaml.Unmarshal(saved, &fields); err != nil || len(fields) != 1 || fields["enforcement"] == nil ||
		!bytes.Contains(saved, []byte("dry_run: true")) || bytes.Contains(saved, []byte(marker)) {
		t.Fatal("draft must contain only the dry-run preset fields")
	}
}

func TestPresetDraftValidationRejectsInvalidKnownFieldsAndUnknownFields(t *testing.T) {
	const dry = "enforcement: {enabled: true, dry_run: true}\n"
	if err := validatePresetDraft([]byte(dry)); err != nil {
		t.Fatal(err)
	}
	const marker = "fixture-detail-not-for-diagnostics"
	for _, body := range []string{
		dry + "server: [" + marker + "]\n",
		dry + marker + ": value\n",
		dry + "---\n{}\n",
		"enforcement: {enabled: true, dry_run: false}\n",
	} {
		if err := validatePresetDraft([]byte(body)); err == nil || strings.Contains(err.Error(), marker) {
			t.Fatal("invalid draft was accepted or exposed fixture details")
		}
	}
}

func TestPresetDraftDoesNotAlterAnExistingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.yaml")
	original := []byte("enforcement: {enabled: true, dry_run: false}\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	var preview bytes.Buffer
	if err := runEnforcePreset([]string{"lax", "--config", path, "--show"}, &preview, io.Discard, generatePresetConfig); err != nil {
		t.Fatalf("preview depended on existing file mode: %v", err)
	}
	if err := generatePresetConfig(path, "lax", core.GetPresetBundle("lax")); !errors.Is(err, errPresetPathExists) {
		t.Fatalf("existing path was not safely rejected: %v", err)
	}
	if err := publishPresetDraft(path, []byte("replacement fixture data")); err == nil {
		t.Fatal("a new config attempt clobbered an existing path")
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, original) {
		t.Fatal("existing live mode or file content changed")
	}
}
