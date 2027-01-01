package builtin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/1sec-project/1sec/internal/modules/network"
	"github.com/rs/zerolog"
)

type fields = map[string]any

func offlineModule(t *testing.T, m core.Module) (*core.ModuleRegistry, *core.AlertPipeline) {
	t.Helper()
	registry := core.NewModuleRegistry(zerolog.Nop())
	if err := registry.Register(m); err != nil {
		t.Fatal(err)
	}
	p := core.NewAlertPipeline(zerolog.Nop(), 32)
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{"runtime_watcher": {Enabled: true, Settings: fields{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}}}}
	if err := registry.StartAll(context.Background(), nil, p, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(registry.StopAll)
	if registry.ActiveCount() != 1 {
		t.Fatal("module inactive")
	}
	return registry, p
}

func TestInputEvidenceCatalog(t *testing.T) {
	now := time.Now().UTC()
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	tests := map[string]struct {
		kind            string
		sample, partial fields
		expected        core.InputState
	}{
		"network_guardian":   {"network_connection", fields{}, fields{}, core.InputMissing},
		"api_fortress":       {"http_request", fields{"path": "/reports", "method": "GET", "tenant_id": "east"}, fields{"path": "/reports", "method": "GET"}, core.InputMissing},
		"auth_fortress":      {"login_success", fields{"username": "person", "auth_method": "passkey", "session_id": "opaque"}, fields{"username": "person"}, core.InputMissing},
		"identity_monitor":   {"service_account_activity", fields{"tenant_id": "east", "account_id": "reports", "principal_id": "revision-1", "action": "read", "resource": "calendar"}, fields{"account_id": "reports"}, core.InputMissing},
		"runtime_watcher":    {"process_start", fields{"process_name": "editor", "parent_process": "desktop", "host_id": "workstation", "dropped_events": 0}, fields{"process_name": "editor", "dropped_events": 1}, core.InputUnavailable},
		"cloud_posture":      {"config_scan", fields{"provider": "example", "region": "west", "scope_id": "project", "resource_count": 5, "scan_complete": true, "critical_count": 0, "high_count": 0, "observed_at": stamp(-time.Hour)}, fields{"provider": "example", "region": "west", "scope_id": "project", "scan_complete": false}, core.InputUnavailable},
		"iot_shield":         {"firmware_check", fields{"device_id": "office", "vendor": "example", "model": "router", "release_train": "stable", "firmware_version": "1", "observed_at": stamp(-time.Hour)}, fields{"device_id": "lab", "vendor": "example", "model": "router", "release_train": "stable", "firmware_version": "1", "observed_at": stamp(-48 * time.Hour)}, core.InputStale},
		"data_poisoning":     {"dataset_update", fields{"dataset_id": "flowers", "source": "nursery", "lineage_id": "winter", "hash": "ref", "record_count": 44, "observed_at": stamp(-time.Hour)}, fields{"dataset_id": "garden", "record_count": 0.5}, core.InputInconsistent},
		"quantum_crypto":     {"crypto_inventory", fields{"asset_id": "office", "owner_id": "platform", "observed_at": stamp(-time.Hour), "total_algorithms": 3, "pqc_ready_count": 3, "vulnerable_count": 0}, fields{"total_algorithms": 3, "pqc_ready_count": 2, "vulnerable_count": 0}, core.InputUnavailable},
		"ransomware":         {"backup_status", fields{"asset_id": "calendar", "backup_id": "copy-1", "restore_test_backup_id": "copy-1", "backup_at": stamp(-time.Hour), "restore_test_at": stamp(-time.Minute), "restore_test_result": "passed"}, fields{"asset_id": "calendar", "backup_id": "copy-2", "restore_test_backup_id": "copy-1", "restore_test_result": "passed"}, core.InputInconsistent},
		"supply_chain":       {"build_artifact", fields{"artifact_name": "editor", "signature": "ref", "provenance": "record", "source_revision": "revision", "artifact_digest": "digest-ref", "workflow_id": "builder", "issuer": "build-service", "provenance_policy_result": "passed"}, fields{"artifact_name": "editor"}, core.InputMissing},
		"injection_shield":   {"http_request", fields{"path": "/calendar", "body": "meeting"}, fields{"path": "/calendar", "body": fields{"room": "north"}}, core.InputUnavailable},
		"llm_firewall":       {"llm_input", fields{"prompt": "What is on the calendar?"}, fields{"prompt": strings.Repeat("meeting ", 33000)}, core.InputTruncated},
		"ai_containment":     {"agent_identity_delegation", fields{"tenant_id": "east", "agent_id": "calendar", "delegated_by": "owner", "owner_id": "owner", "purpose": "schedule", "grant_id": "grant", "policy_version": "1", "target": "desk", "action": "read", "tool": "calendar", "scopes": "read", "expires_at": stamp(time.Hour), "attestation": "record", "attestation_verified": true}, fields{"agent_id": "calendar"}, core.InputMissing},
		"ai_analysis_engine": {"capacity_notice", fields{"tenant_id": "east"}, fields{}, core.InputMissing},
		"deepfake_shield":    {"voice_call", fields{}, fields{}, core.InputUnavailable},
	}
	mods := New()
	if len(mods) != 16 || len(tests) != len(mods) {
		t.Fatal("catalog changed")
	}
	for _, mod := range mods {
		t.Run(mod.Name(), func(t *testing.T) {
			tc, ok := tests[mod.Name()]
			if !ok {
				t.Fatal("missing fixture")
			}
			if mod.Name() == aiengine.ModuleName {
				mod = aiengine.NewCorrelationOnly()
			}
			r, p := offlineModule(t, mod)
			reporter := mod.(core.InputReporter)
			if s := reporter.InputSummary(); s.Samples != 0 || s.LastReceipt != nil {
				t.Fatal("nonempty initial summary")
			}
			seenAlerts := map[string]bool{}
			for i, d := range []fields{tc.sample, tc.partial} {
				e := core.NewSecurityEvent("reports", tc.kind, core.SeverityMedium, "Calendar entry")
				e.Details = d
				e.SourceIP = "10.0.0.2"
				e.RequestID = "read-1"
				if i == 0 {
					e.DestIP = "10.0.0.3"
				}
				r.RouteEvent(e, zerolog.Nop())
				expected := core.InputReported
				if i == 1 || mod.Name() == "deepfake_shield" {
					expected = tc.expected
				}
				if s := reporter.InputSummary(); s.Samples != uint64(i+1) || s.Last != expected || s.LastReceipt == nil {
					t.Fatalf("expected %s, got %+v", expected, s)
				}
				// These are ordinary records, including incomplete reports. None proves
				// an incident. Distinguish useful data-quality notices from decisions.
				want := map[string]core.Severity{}
				switch {
				case mod.Name() == "deepfake_shield":
					want["audio_analysis_unavailable"] = core.SeverityInfo
				case i == 1 && mod.Name() == "supply_chain":
					want["missing_provenance"] = core.SeverityMedium
					want["unsigned_artifact"] = core.SeverityHigh
				case i == 1 && mod.Name() == "quantum_crypto":
					want["crypto_inventory_incomplete"] = core.SeverityInfo
				case i == 1 && mod.Name() == "llm_firewall":
					want["input_partly_checked"] = core.SeverityLow
				case i == 1 && mod.Name() == "ai_containment":
					want["delegation_evidence_missing"] = core.SeverityInfo
				}
				for _, a := range p.GetAlerts(core.SeverityInfo, 32) {
					if seenAlerts[a.ID] {
						continue
					}
					seenAlerts[a.ID] = true
					if a.Metadata["parent_event_id"] != e.ID {
						t.Fatalf("fixture %d: unlinked notice %q", i, a.Type)
					}
					severity, ok := want[a.Type]
					if !ok || severity != a.Severity || !a.ObservationOnly {
						t.Fatalf("fixture %d: unexpected notice %q severity=%v observation_only=%v", i, a.Type, a.Severity, a.ObservationOnly)
					}
					delete(want, a.Type)
				}
				if len(want) != 0 {
					t.Fatalf("fixture %d: missing notices: %v", i, want)
				}
				if e.ObservationOnly {
					t.Fatal("parent was mutated")
				}
			}
			if errs := r.GetMetrics()["module_errors"].(map[string]int64); len(errs) > 0 {
				t.Fatal(errs)
			}
			if mod.Name() == "supply_chain" {
				alerts := p.GetAlerts(core.SeverityInfo, 32)
				if len(alerts) != 2 {
					t.Fatalf("got %d artifact notices", len(alerts))
				}
				for _, a := range alerts {
					if !a.ObservationOnly {
						t.Fatal("absent evidence enabled intervention")
					}
				}
			}
		})
	}
}

func TestInputEvidenceSpecialAddress(t *testing.T) {
	g := network.New()
	r, p := offlineModule(t, g)
	for _, listed := range []bool{false, true} {
		e := core.NewSecurityEvent("reports", "request_completed", core.SeverityInfo, "completed")
		e.SourceIP = "192.0.2.4"
		if listed {
			g.GetIPReputation().AddMalicious(e.SourceIP)
		}
		r.RouteEvent(e, zerolog.Nop())
		found := false
		for _, a := range p.GetAlerts(core.SeverityInfo, 8) {
			if a.Type == "ip_reputation" && a.Metadata["parent_event_id"] == e.ID {
				found = true
				if a.ObservationOnly == listed || e.ObservationOnly {
					t.Fatalf("wrong authority for listed=%t", listed)
				}
			}
		}
		if !found {
			t.Fatalf("no advisory for listed=%t", listed)
		}
	}
}
