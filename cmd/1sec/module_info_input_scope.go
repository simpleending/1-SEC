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
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
	// An empty list means selection by a condition described in Summary.
	// A separate list keeps occasional truncations out of the main set.
	SampledEvents        []string `json:"sampled_events"`
	TruncationOnlyEvents []string `json:"truncation_only_events,omitempty"`
	Means                string   `json:"means"`
	Limit                string   `json:"limit"`
}

func moduleInputScopeFor(name string) *moduleInputScope {
	scope := moduleInputScope{Kind: "catalog_reference"}
	switch name {
	case "network_guardian":
		scope.Summary = "Network connections"
		scope.SampledEvents = []string{"network_connection", "connection_established"}
		scope.Means = "Reported means both source and destination addresses were present."
		scope.Limit = "A connection record cannot confirm packet capture or traffic coverage."
	case "api_fortress":
		scope.Summary = "HTTP and API requests, plus truncated GraphQL queries"
		scope.SampledEvents = []string{"http_request", "api_request"}
		scope.TruncationOnlyEvents = []string{"graphql_request"}
		scope.Means = "Reported means the tenant, method, path and request ID were present and the scope was consistent."
		scope.Limit = "These counts do not verify schema or token validation, a blocked request, or its outcome."
	case "iot_shield":
		scope.Summary = "Device firmware observations"
		scope.SampledEvents = []string{"firmware_update", "firmware_check"}
		scope.Means = "Reported means a recent observation identified the device, vendor, model, release train and firmware version."
		scope.Limit = "Submitted records cannot establish full device coverage or a successful update."
	case "injection_shield":
		scope.Summary = "Request and query text, including submitted checks"
		scope.SampledEvents = []string{"http_request", "api_request", "query", "graphql_request", "scan"}
		scope.Means = "Reported means the selected text was available for assessment. Missing, unavailable and truncated describe the input."
		scope.Limit = "These counts exclude file uploads and do not certify that input was safe or blocked."
	case "supply_chain":
		scope.Summary = "Build and deployment reports"
		scope.SampledEvents = []string{"build_artifact", "artifact_deploy"}
		scope.Means = "Reported means the artifact, digest, revision, workflow, issuer, signature and provenance fields were supplied with a passing policy result. Configured checks also apply."
		scope.Limit = "A reported result alone cannot authenticate the installed artifact."
	case "ransomware":
		scope.Summary = "Backup and restore test reports"
		scope.SampledEvents = []string{"backup_status"}
		scope.Means = "Reported means an asset and backup ID were supplied with a recent successful restore test for that same backup. Both timestamps must be valid."
		scope.Limit = "A restore report cannot establish recovery of every file or a successful containment action."
	case "auth_fortress":
		scope.Summary = "Successful sign-in records"
		scope.SampledEvents = []string{"login_success", "auth_success"}
		scope.Means = "Reported means the username, sign-in method, session ID and source address were present."
		scope.Limit = "These counts do not establish issuer verification, failed-login coverage or session revocation."
	case "deepfake_shield":
		scope.Summary = "Audio submissions, plus truncated message bodies"
		scope.SampledEvents = []string{"voice_call", "audio_message", "audio_upload", "audio_analysis"}
		scope.TruncationOnlyEvents = []string{"email_received", "email_sent", "message_received"}
		scope.Means = "Reported means there was enough supported audio for the local check and that check was not truncated."
		scope.Limit = "This does not verify a speaker's identity or the authenticity of a recording."
	case "identity_monitor":
		scope.Summary = "Service account and API key activity"
		scope.SampledEvents = []string{"service_account_activity", "api_key_usage"}
		scope.Means = "Reported means tenant, account, principal, action and resource were supplied with a usable scope."
		scope.Limit = "These records cannot establish who actually controlled the account."
	case "llm_firewall":
		scope.Summary = "Submitted prompts and user input"
		scope.SampledEvents = []string{"llm_input", "prompt", "llm_request", "scan"}
		scope.Means = "Reported means an explicit input fit within the text limit. A fallback summary does not qualify."
		scope.Limit = "The count cannot establish a safe model response or a blocked request."
	case "ai_containment":
		scope.Summary = "Delegations, plus truncated memory and page text"
		scope.SampledEvents = []string{"agent_identity_delegation"}
		scope.TruncationOnlyEvents = []string{"agent_memory_write", "context_update", "rag_inject", "agent_web_fetch", "llms_txt_access", "agent_markdown_ingest"}
		scope.Means = "Reported means a current delegation supplied the required identity, scope, operation context and attestation details consistently."
		scope.Limit = "A delegation report cannot verify that a tool call was authorized or stopped."
	case "data_poisoning":
		scope.Summary = "Dataset and training updates"
		scope.SampledEvents = []string{"training_update", "training_data_update", "dataset_update", "dataset_change", "data_ingestion"}
		scope.Means = "Reported means a recent record supplied the dataset, source, lineage, hash and a valid record count."
		scope.Limit = "A complete record cannot establish data quality or approval of the change."
	case "quantum_crypto":
		scope.Summary = "Submitted cryptography inventories"
		scope.SampledEvents = []string{"crypto_scan", "crypto_inventory"}
		scope.Means = "Reported means a recent asset and owner inventory supplied counts that account for every listed algorithm."
		scope.Limit = "Inventory coverage cannot confirm a completed migration."
	case "runtime_watcher":
		scope.Summary = "Process start and execution records"
		scope.SampledEvents = []string{"process_start", "process_exec"}
		scope.Means = "Reported means the host, process and parent were identified and the record explicitly reported zero dropped events."
		scope.Limit = "Short processes can be missed between polls. The count cannot establish continuous kernel visibility."
	case "cloud_posture":
		scope.Summary = "Cloud scan summaries, excluding individual findings"
		scope.SampledEvents = []string{"config_scan", "posture_check"}
		scope.Means = "Reported means a recent, complete summary identified provider, region and scope with a positive resource count and valid critical and high counts."
		scope.Limit = "A complete summary can contain findings. It does not establish compliance or full account coverage."
	case "ai_analysis_engine":
		scope.Summary = "Events of medium severity or higher reaching local correlation"
		scope.SampledEvents = []string{}
		scope.Means = "Selection depends on severity and routing. Reported means the event supplied a tenant and at least one address with a consistent scope."
		scope.Limit = "These counts exclude separate advisory routes and cannot confirm a model ran or returned a useful answer."
	default:
		return nil
	}
	return &scope
}

// Only the static catalog reference is added to the module-info result.
// Callers own their copy, including both lists of event names.
func moduleInfoFieldsWithScope(fields map[string]interface{}, name string) map[string]interface{} {
	if scope := moduleInputScopeFor(name); scope != nil {
		fields["selected_input_scope"] = scope
	}
	return fields
}

func renderModuleInfoInputScope(w io.Writer, name string) {
	scope := moduleInputScopeFor(name)
	if scope == nil {
		return
	}
	fmt.Fprintln(w, "\n  Selected inputs (catalog reference, not live status)")
	fmt.Fprintln(w, "    "+scope.Summary)
	if len(scope.SampledEvents) > 0 {
		fmt.Fprintln(w, "    Sampled events  "+strings.Join(scope.SampledEvents, ", "))
	}
	if len(scope.TruncationOnlyEvents) > 0 {
		fmt.Fprintln(w, "    Only when text is truncated  "+strings.Join(scope.TruncationOnlyEvents, ", "))
	}
	fmt.Fprintf(w, "    %s\n    %s\n", scope.Means, scope.Limit)
}
