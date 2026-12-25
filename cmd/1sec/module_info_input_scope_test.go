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
	for _, tc := range []struct {
		module string
		events []string
		limit  string
	}{
		{"api_fortress", []string{"http_request", "api_request"}, "schema or token"},
		{"injection_shield", []string{"http_request", "api_request", "query"}, "file uploads"},
		{"auth_fortress", []string{"login_success", "auth_success"}, "session revocation"},
	} {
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
			if scope.Kind != "catalog_reference" || !slices.Equal(scope.SampledEvents, tc.events) || scope.Means == "" || !strings.Contains(scope.Limit, tc.limit) {
				t.Fatalf("unexpected scope: %+v", scope)
			}
			var human bytes.Buffer
			renderModuleInfoInputScope(&human, tc.module)
			for _, phrase := range []string{"not live status", strings.Join(tc.events, ", "), scope.Means, scope.Limit} {
				if !strings.Contains(human.String(), phrase) {
					t.Errorf("missing matching table scope %q", phrase)
				}
			}
		})
	}
	for _, name := range []string{"", "unknown", "network_guardian"} {
		t.Run("no_card_"+name, func(t *testing.T) {
			fields := moduleInfoFieldsWithScope(map[string]interface{}{"name": name}, name)
			var human bytes.Buffer
			renderModuleInfoInputScope(&human, name)
			if _, exists := fields["selected_input_scope"]; exists || human.Len() != 0 || len(fields) != 1 {
				t.Error("unsupported or unreviewed module gained a field or a display claim")
			}
		})
	}
}
