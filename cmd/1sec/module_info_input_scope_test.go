package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The module-information view describes a catalog contract. None of these
// cases needs a running engine, a sample event, a credential or a network.
func TestModuleInfoSelectedInputScope(t *testing.T) {
	tests := []struct{ module, events, truncated, limit string }{
		{"network_guardian", "network_connection connection_established", "", "packet capture"},
		{"api_fortress", "http_request api_request", "graphql_request", "schema or token"},
		{"iot_shield", "firmware_update firmware_check", "", "device coverage"},
		{"injection_shield", "http_request api_request query graphql_request scan", "", "file uploads"},
		{"supply_chain", "build_artifact artifact_deploy", "", "installed artifact"},
		{"ransomware", "backup_status", "", "recovery"},
		{"auth_fortress", "login_success auth_success", "", "session revocation"},
		{"deepfake_shield", "voice_call audio_message audio_upload audio_analysis", "email_received email_sent message_received", "speaker"},
		{"identity_monitor", "service_account_activity api_key_usage", "", "controlled the account"},
		{"llm_firewall", "llm_input prompt llm_request scan", "", "model response"},
		{"ai_containment", "agent_identity_delegation", "agent_memory_write context_update rag_inject agent_web_fetch llms_txt_access agent_markdown_ingest", "tool call"},
		{"data_poisoning", "training_update training_data_update dataset_update dataset_change data_ingestion", "", "data quality"},
		{"quantum_crypto", "crypto_scan crypto_inventory", "", "migration"},
		{"runtime_watcher", "process_start process_exec", "", "kernel visibility"},
		{"cloud_posture", "config_scan posture_check", "", "compliance"},
		{"ai_analysis_engine", "", "", "model ran"},
	}
	if len(tests) != 16 || len(tests) != len(allModules) {
		t.Fatal("review selected inputs for each built-in")
	}
	for i, tc := range tests {
		if tc.module != allModules[i].Name {
			t.Fatal("unexpected catalog order", tc.module)
		}
		t.Run(tc.module, func(t *testing.T) {
			fields := map[string]interface{}{"name": tc.module, "enabled": false, "event_types": []string{"unchanged"}}
			wire, err := json.Marshal(moduleInfoFieldsWithScope(fields, tc.module))
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				Enabled bool             `json:"enabled"`
				Events  []string         `json:"event_types"`
				Scope   moduleInputScope `json:"selected_input_scope"`
			}
			if json.Unmarshal(wire, &result) != nil || result.Enabled || !slices.Equal(result.Events, []string{"unchanged"}) {
				t.Fatal("catalog metadata changed existing event or configuration fields")
			}
			scope := result.Scope
			events, truncated := strings.Fields(tc.events), strings.Fields(tc.truncated)
			if scope.Kind != "catalog_reference" || scope.SampledEvents == nil ||
				!slices.Equal(scope.SampledEvents, events) || !slices.Equal(scope.TruncationOnlyEvents, truncated) ||
				scope.Summary == "" || scope.Means == "" || !strings.Contains(scope.Limit, tc.limit) {
				t.Fatalf("unexpected scope: %+v", scope)
			}
			if strings.Contains(string(wire), "\"truncation_only_events\"") != (len(truncated) > 0) {
				t.Fatal("empty truncation list should be omitted")
			}
			subscribed := allModules[i].EventTypes
			seen := map[string]bool{}
			for _, event := range slices.Concat(events, truncated) {
				if seen[event] || !slices.Contains(subscribed, "*") && !slices.Contains(subscribed, event) {
					t.Fatalf("duplicate or unsubscribed selected input %q", event)
				}
				seen[event] = true
			}
			var human bytes.Buffer
			renderModuleInfoInputScope(&human, tc.module)
			text := human.String()
			for _, phrase := range []string{"not live status", scope.Summary, scope.Means, scope.Limit} {
				if !strings.Contains(text, phrase) {
					t.Errorf("missing matching table scope %q", phrase)
				}
			}
			if len(events) == 0 {
				if strings.Contains(text, "Sampled events") || !strings.Contains(text, "medium severity or higher") || !strings.Contains(text, "local correlation") {
					t.Error("a conditional path must not claim every event type")
				}
			} else if !strings.Contains(text, "Sampled events  "+strings.Join(events, ", ")+"\n") {
				t.Error("main event list differs between text and JSON")
			}
			if marker := "Only when text is truncated  "; strings.Contains(text, marker) != (len(truncated) != 0) ||
				len(truncated) != 0 && !strings.Contains(text, marker+strings.Join(truncated, ", ")+"\n") {
				t.Error("missing or unexpected condition")
			}
		})
	}
	for _, name := range []string{"", "unknown", "network_guardian ", "NETWORK_GUARDIAN", "unknown\nmodule"} {
		t.Run("no_card_"+name, func(t *testing.T) {
			fields := moduleInfoFieldsWithScope(map[string]interface{}{"name": name}, name)
			var human bytes.Buffer
			renderModuleInfoInputScope(&human, name)
			if _, exists := fields["selected_input_scope"]; exists || human.Len() != 0 || len(fields) != 1 {
				t.Error("unsupported module gained a field or a display claim")
			}
		})
	}
}

func TestModuleInfoOwnsItsReference(t *testing.T) {
	for _, m := range allModules {
		before := moduleInputScopeFor(m.Name)
		if before == nil {
			t.Fatal("missing reference", m.Name)
		}
		before.Means = "changed"
		for i := range before.SampledEvents {
			before.SampledEvents[i] = "changed"
		}
		for i := range before.TruncationOnlyEvents {
			before.TruncationOnlyEvents[i] = "changed"
		}
		after := moduleInputScopeFor(m.Name)
		if after.Means == "changed" || slices.Contains(after.SampledEvents, "changed") || slices.Contains(after.TruncationOnlyEvents, "changed") {
			t.Fatal("mutating one result changed another", m.Name)
		}
	}
}
