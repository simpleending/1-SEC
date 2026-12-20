package builtin

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/iot"
	"github.com/1sec-project/1sec/internal/modules/supplychain"
)

func TestInputEvidenceSettings(t *testing.T) {
	for _, key := range []string{"ONESEC_API_KEY", "ONESEC_CORS_ORIGINS", "ONESEC_CLOUD_API_KEY", "ONESEC_CLOUD_API_URL", "AUTH0_DOMAIN", "AUTH0_CLIENT_ID", "AUTH0_CLIENT_SECRET", "ONESEC_RUST_ENGINE", "ONESEC_LOG_LEVEL"} {
		t.Setenv(key, "")
	}
	path := filepath.Join(t.TempDir(), "inventory.yaml")
	const example = `modules:
  iot_shield:
    enabled: true
    settings:
      firmware_expectations:
        office:
          vendor: example
          model: branch
          release_train: stable
          firmware_version: "1.5"
  supply_chain:
    enabled: true
    settings:
      build_expectations:
        calendar:
          issuer: example
          workflow_id: build
          source_revision: "revision-1"
          artifact_digest: "digest-reference"
`
	if err := os.WriteFile(path, []byte(example), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := core.LoadConfigWithOptions(path, core.LoadConfigOptions{RequireFile: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []core.Module{iot.New(), supplychain.New()} {
		if err := m.Start(context.Background(), nil, nil, cfg); err != nil {
			t.Fatal(err)
		}
		inv := m.(core.InputReporter).InputSummary().Inventory
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
		if inv == nil || inv.Expected != 1 || inv.Unknown != 1 {
			t.Fatal("missing denominator")
		}
	}
	cfg.GetModuleSettings("iot_shield")["firmware_expectations"] = fields{"office": fields{"vendor": "example"}}
	if err := iot.New().Start(context.Background(), nil, nil, cfg); err == nil {
		t.Fatal("accepted partial inventory")
	}
}

func BenchmarkInputEvidenceCounter(b *testing.B) {
	var m core.InputMonitor
	b.ReportAllocs()
	for b.Loop() {
		m.RecordInput(core.InputReported)
	}
}
