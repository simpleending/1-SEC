package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// knownSettings are the names under modules.<name>.settings that the engine
// reads. The AI engine is not here: it refuses unknown routes by itself and
// accepts settings of extensions.
var knownSettings = map[string][]string{
	"ai_containment":   {"allowed_domains", "allowed_mcp_servers", "approved_tools", "assistant_check", "role_policy_file"},
	"api_fortress":     {"api_max_rpm", "bola_threshold", "exceptions", "flows", "graphql_max_aliases", "graphql_max_cost", "graphql_max_depth", "graphql_max_fields", "graphql_max_length", "graphql_max_repeats", "jwt", "openapi_report_undeclared", "openapi_spec", "outcome_sources", "outcome_timeout_seconds", "sign_in_page"},
	"auth_fortress":    {"decoy_accounts", "leaked_passwords", "lockout_duration_seconds", "max_failures_per_minute", "session_state", "sign_in_history", "stuffing_threshold"},
	"cloud_posture":    {"cluster_deploy_accounts", "resource_baselines"},
	"data_poisoning":   {"allowed_model_formats", "allowed_model_publishers", "dataset_expectations", "dataset_lineage", "dataset_revision_plans", "trusted_data_sources", "trusted_rag_sources"},
	"deepfake_shield":  {"content_credentials", "mail", "max_levenshtein", "trusted_domains"},
	"identity_monitor": {"account_lifecycle", "admin_accounts", "service_account_memory"},
	"injection_shield": {"exceptions", "outcome_sources", "outcome_timeout_seconds", "probe_missing_pages", "probe_refused_signins"},
	"iot_shield": {"allowed_flows", "behavior_spike_threshold", "csaf_advisories", "device_inventory", "device_inventory_stale_days", "device_list", "device_list_keep_days", "firmware_expectations", "forbidden_flows", "important_devices", "known_firmware",
		"learn_contacts_days", "maker_files", "setpoint_limits", "vulnerable_firmware", "zones"},
	"llm_firewall":     {"answer_links", "chat_check", "model_prices", "model_questions", "outcome_sources", "outcome_timeout_seconds", "own_rules", "second_opinion", "sensitive_text", "token_budget_per_hour", "usage_limits"},
	"network_guardian": {"allowed_countries", "blocked_countries", "burst_size", "geo_mode", "ip_country_file", "max_requests_per_minute", "segment_coverage", "threat_feed"},
	"quantum_crypto":   {"cbom", "scan"},
	"ransomware": {"backup_state_file", "backups", "block_share_clients", "canary_check_seconds", "canary_dirs", "canary_state_file", "encryption_threshold", "exfil_mb_threshold",
		"share_clients_allowed", "stop_program", "watch_documents", "watch_documents_skip"},
	"runtime_watcher": {"autostart_poll_seconds", "autostart_watch", "file_integrity_ignore", "file_integrity_presets", "kernel_call_watch", "kernel_process_events", "known_bad_files", "process_max_events_per_minute", "process_monitor", "process_poll_seconds",
		"realtime_enabled", "realtime_watch_paths", "scan_interval_seconds", "sensitive_file_watch", "usb_allowed", "usb_watch", "watch_paths"},
	"supply_chain": {"build_expectations", "pipeline_users", "provenance_verification", "trusted_action_owners"},
}

// unknownModuleSettings names settings that nothing reads, usually a typing
// mistake. Without this the person believes that a check is on.
func unknownModuleSettings(cfg *core.Config) (warnings []string) {
	builtin := builtinModuleNames()
	for _, module := range slices.Sorted(maps.Keys(cfg.Modules)) {
		if module == aiengine.ModuleName || !builtin[module] {
			continue
		}
		known := knownSettings[module]
		for _, name := range slices.Sorted(maps.Keys(cfg.GetModuleSettings(module))) {
			if slices.Contains(known, name) {
				continue
			}
			text := fmt.Sprintf("modules.%s.settings.%s is unknown and does nothing", module, core.PlainText(name, 60))
			if near := nearest(name, known); near != "" {
				text += fmt.Sprintf("; did you mean %s?", near)
			}
			warnings = append(warnings, text)
		}
	}
	return warnings
}

// nearest gives the known name with at most three typing mistakes, or "".
func nearest(name string, known []string) string {
	best, at := "", 4
	for _, k := range known {
		if d := typingDistance(strings.ToLower(name), k); d < at && d < len(k)/2 {
			best, at = k, d
		}
	}
	return best
}

func typingDistance(a, b string) int {
	if len(a) > 64 {
		return len(a)
	}
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		left := row[0]
		row[0]++
		for j := range len(b) {
			change := left
			if a[i] != b[j] {
				change++
			}
			left = row[j+1]
			row[j+1] = min(change, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(b)]
}

// deliveryProblems asks a running engine which alert receivers do not get
// their alerts.
func deliveryProblems(base, key string) []string {
	body, err := readOperatorStatus(base+"/api/v1/status", key, 3*time.Second)
	if err != nil {
		return nil // the engine runs, but this key may not read it
	}
	var s statusDelivery
	if json.Unmarshal(body, &s) != nil {
		return nil
	}
	s.RemoteSources = nil
	return s.view(78).warnings
}
