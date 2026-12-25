package datapoisoning

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

func refConfig(entries any) *core.Config {
	c := core.DefaultConfig()
	c.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"dataset_expectations": entries, "ordinary_setting": "still-present"}}
	return c
}

func TestDatasetReferenceLocalReadback(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := refConfig(map[string]any{"local-fixture": map[string]any{"source": "fixture-publisher", "lineage_id": "rev-1", "hash": digest}})
	g := New()
	if err := g.Start(context.Background(), nil, nil, cfg); err != nil {
		t.Fatal(err)
	}
	defer g.Stop()
	now := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	check := func(match, different, unknown int) {
		t.Helper()
		v := g.InputSummary().Inventory
		if v == nil || v.Expected != 1 || v.ReportedMatches != match || v.Different != different || v.Unknown != unknown {
			t.Fatalf("aggregate %+v; want 1/%d/%d/%d", v, match, different, unknown)
		}
	}
	send := func(offset int, update func(*core.SecurityEvent)) {
		t.Helper()
		e := core.NewSecurityEvent("fixture_report", "dataset_update", core.SeverityInfo, "fictional profile")
		e.Source, e.ObservationOnly = "fixture-publisher", true
		e.Details = map[string]any{"dataset_id": "local-fixture", "source": "fixture-publisher", "lineage_id": "rev-1", "hash": digest, "record_count": 3, "observed_at": now.Add(time.Duration(offset) * time.Second).Format(time.RFC3339)}
		if update != nil {
			update(e)
		}
		if err := g.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	check(0, 0, 1)
	send(1, nil)
	check(1, 0, 0)
	for _, key := range [...]string{"tenant_id", "host_id", "workload_id", "sensor_id", "process_host", "hostname", "syslog_hostname"} {
		send(2, func(e *core.SecurityEvent) { e.Details[key] = "another"; e.Details["lineage_id"] = "different" })
		check(1, 0, 0)
	}
	send(3, func(e *core.SecurityEvent) { e.Source = "other"; e.Details["lineage_id"] = "different" })
	check(1, 0, 0)
	send(4, func(e *core.SecurityEvent) { e.Source = "external"; e.Details["lineage_id"] = "different" })
	check(1, 0, 0)
	send(5, func(e *core.SecurityEvent) { e.ObservationOnly = false; e.Details["lineage_id"] = "other" })
	check(1, 0, 0)
	send(6, func(e *core.SecurityEvent) { e.Details["lineage_id"] = "rev-2" })
	check(0, 1, 0)
	send(0, nil)
	check(0, 1, 0)
	send(6, nil)
	check(0, 0, 1)
	send(7, nil)
	check(1, 0, 0)
	send(8, func(e *core.SecurityEvent) { e.Details["hash"] = "not-a-digest" })
	check(0, 0, 1)
	send(9, func(e *core.SecurityEvent) { e.Details["record_count"] = -1 })
	check(0, 0, 1)
	send(10, nil)
	check(1, 0, 0)
	s := g.InputSummary()
	if s.Samples != 18 {
		t.Fatalf("one existing input outcome per receipt; got %d", s.Samples)
	}
	b, err := json.Marshal(s)
	if err != nil || strings.Contains(string(b), "fixture-publisher") || strings.Contains(string(b), digest) {
		t.Fatal("raw reference escaped aggregate")
	}
}

func TestDatasetReferenceConfigProjectionsAndSave(t *testing.T) {
	hash := "sha256:" + strings.Repeat("b", 64)
	cfg := refConfig(map[string]any{"private-id": map[string]any{"source": "private-source", "lineage_id": "revision", "hash": hash}})
	for _, view := range []any{core.RedactConfig(cfg), core.RedactSecrets(cfg), core.RedactSecrets(*cfg)} {
		b, err := json.Marshal(view)
		if err != nil || strings.Contains(string(b), "dataset_expectations") || strings.Contains(string(b), "private-id") || strings.Contains(string(b), hash) || !strings.Contains(string(b), "still-present") {
			t.Fatal("redacted projection changed unrelated settings or returned references")
		}
	}
	path := filepath.Join(t.TempDir(), "fixture.yaml")
	if err := core.SaveConfig(cfg, path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var read core.Config
	if err := yaml.Unmarshal(b, &read); err != nil {
		t.Fatal(err)
	}
	opts := read.GetModuleSettings(ModuleName)
	table, ok := opts["dataset_expectations"].(map[string]any)
	if !ok || len(table) != 1 || opts["ordinary_setting"] != "still-present" {
		t.Fatal("private config roundtrip lost a value")
	}
	row, ok := table["private-id"].(map[string]any)
	if !ok || row["source"] != "private-source" || row["lineage_id"] != "revision" || row["hash"] != hash {
		t.Fatal("private config roundtrip altered reference")
	}
}

func TestDatasetReferenceOptInAndValidation(t *testing.T) {
	g := New()
	if err := g.Start(context.Background(), nil, nil, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	if g.InputSummary().Inventory != nil {
		t.Fatal("unset reference must not create a denominator")
	}
	g.Stop()
	hash := "sha256:" + strings.Repeat("c", 64)
	for _, bad := range []any{nil, []string{}, map[string]any{}, map[string]any{"bad/id": map[string]any{"source": "local", "lineage_id": "v1", "hash": hash}}, map[string]any{"one": map[string]any{"source": "external", "lineage_id": "v1", "hash": hash}}, map[string]any{"one": map[string]any{"source": "local", "lineage_id": "v1", "hash": "bad"}}, map[string]any{"one": map[string]any{"source": "local", "lineage_id": "v1", "hash": hash, "extra": "forbidden"}}} {
		if err := New().Start(context.Background(), nil, nil, refConfig(bad)); err == nil {
			t.Fatal("malformed opt-in accepted")
		}
	}
}
