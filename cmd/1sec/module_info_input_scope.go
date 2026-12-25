package main

import (
	"fmt"
	"io"
	"strings"
)

// This static reference describes what contributes to an existing module's
// selected-input counters, not everything the module handles. It has no
// configuration, telemetry, settings, provider or permission dependency.
type moduleInputScope struct {
	Kind          string   `json:"kind"`
	SampledEvents []string `json:"sampled_events"`
	Means         string   `json:"means"`
	Limit         string   `json:"limit"`
}

func moduleInputScopeFor(name string) *moduleInputScope {
	var scope moduleInputScope
	scope.Kind = "catalog_reference"
	switch name {
	case "api_fortress":
		scope.SampledEvents = []string{"http_request", "api_request"}
		scope.Means = "One sample per supplied HTTP or API request. Reported means tenant, method, path and request ID were present with a consistent scope."
		scope.Limit = "These counts do not verify schema or token validation, a blocked request, or its outcome."
	case "injection_shield":
		scope.SampledEvents = []string{"http_request", "api_request", "query"}
		scope.Means = "One sample per supplied request or query. Missing, unavailable and truncated describe the selected text input."
		scope.Limit = "These counts exclude file uploads and do not certify that input was safe or blocked."
	case "auth_fortress":
		scope.SampledEvents = []string{"login_success", "auth_success"}
		scope.Means = "One sample per supplied successful-login record. Reported means username, sign-in method, session ID and source address were present."
		scope.Limit = "These counts do not establish issuer verification, failed-login coverage or session revocation."
	default:
		return nil
	}
	return &scope
}

// fields is the freshly allocated public module-info object. Unreviewed
// modules retain the existing JSON shape instead of receiving invented data.
func moduleInfoFieldsWithScope(fields map[string]interface{}, name string) map[string]interface{} {
	if scope := moduleInputScopeFor(name); scope != nil {
		fields["selected_input_scope"] = scope
	}
	return fields
}

func renderModuleInfoInputScope(w io.Writer, name string) {
	if scope := moduleInputScopeFor(name); scope != nil {
		fmt.Fprintln(w, "\n  Selected-input evidence (catalog reference, not live status)")
		fmt.Fprintf(w, "    Sampled events: %s\n    %s\n    %s\n", strings.Join(scope.SampledEvents, ", "), scope.Means, scope.Limit)
	}
}
