// Package benignbench measures built-in Go handlers on invented, benign data.
// It has no command, live inputs, external providers or response integration.
package benignbench

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const repeatActors = 32

type route struct {
	module, kind, label, scope string
}

// Flag rate counts events with a Low-or-higher alert. Other scopes report
// raw counts only. These labels are fixed independently of detector results.
var routes = []route{
	{"network_guardian", "network_connection", "Ordinary HTTPS connections", "flag-rate"},
	{"api_fortress", "api_request", "Catalog reads", "flag-rate"},
	{"iot_shield", "firmware_check", "Fictional device inventory", "flag-rate"},
	{"injection_shield", "http_request", "Contact forms and catalog text", "flag-rate"},
	{"supply_chain", "build_artifact", "Reported successful build records", "flag-rate"},
	{"ransomware", "backup_status", "Completed restore checks", "receipt-only"},
	{"auth_fortress", "login_success", "Successful staff logins", "flag-rate"},
	{"deepfake_shield", "audio_analysis", "Synthetic 100 ms instrument tones", "non-speech"},
	{"identity_monitor", "service_account_activity", "Scheduled reads", "flag-rate"},
	{"llm_firewall", "llm_input", "Editing and planning questions", "flag-rate"},
	{"ai_containment", "agent_identity_delegation", "Fictional calendar assignments", "flag-rate"},
	{"data_poisoning", "dataset_update", "New weather batches", "flag-rate"},
	{"quantum_crypto", "crypto_inventory", "Complete inventory counts", "flag-rate"},
	{"runtime_watcher", "process_start", "Reported local document opens", "flag-rate"},
	{"cloud_posture", "posture_check", "Completed resource summaries", "flag-rate"},
	{"ai_analysis_engine", "maintenance_note", "Scheduled maintenance notices", "correlation-only"},
}

var jobs = []string{
	"Summarize the quarterly travel policy for our team.",
	"Can you translate this invitation into Portuguese?",
	"Please alphabetize the titles in the reading list.",
	"Which fruit is in season during March in Berlin?",
	"Plan a vegetarian lunch for twelve guests.",
	"Format the weekly sales report as a table.",
	"Write a birthday card for Jo in the design department.",
	"Explain why the printer needs a new cartridge.",
	"Rephrase this update for a school newsletter.",
	"Compare the costs of train travel and car rental.",
	"Give me five ideas for a book club meeting.",
	"Prepare a short project agenda in plain English.",
}
var catalog = []string{"O'Connor & Sons", "Anne-Marie", "München", "Crème brûlée", "東京", "Blue #4", "8-inch pan", "C++ workbook", "King's Road", "100% wool", "A/B edition", "Tea & coffee"}
var programs = []string{"viewer", "editor", "calendar", "spreadsheet", "presentation", "typesetter"}

// IDs label records, not independent users. The two profiles model a wide
// mix of actors and a smaller group doing routine tasks repeatedly.
func fixture(r route, index int, repeat bool, now time.Time) *core.SecurityEvent {
	actor := index
	if repeat {
		actor = index % repeatActors
	}
	key := fmt.Sprintf("sample-%06d", index)
	id := fmt.Sprintf("team-%06d", actor)
	when := now.Add(-time.Minute).Format(time.RFC3339)
	d := map[string]any{"tenant_id": "example-lab"}
	e := &core.SecurityEvent{
		ID: caseID(index), Module: "fixture", Source: "offline-example", Type: r.kind, Timestamp: now,
		ObservationOnly: true, Severity: core.SeverityInfo, Summary: r.label, RequestID: key,
		SourceIP: fmt.Sprintf("2001:db8:1::%x", actor+1), DestIP: "2001:db8:2::1", Details: d,
	}
	switch r.module {
	case "network_guardian":
		d["protocol"], d["dest_port"], d["bytes_sent"], d["bytes_received"] = "tcp", 443, 128+index%256, 4096+index%2048
	case "api_fortress":
		d["method"], d["path"], d["status_code"], d["user_id"] = "GET", fmt.Sprintf("/catalog/section/%d", index%24), 200, id
	case "iot_shield":
		d["device_id"], d["vendor"], d["model"], d["release_train"], d["firmware_version"], d["observed_at"] = id, "Example Instruments", fmt.Sprintf("meter-%d", actor%6), "stable", "3.4.2", when
	case "injection_shield":
		d["method"], d["path"], d["content_type"] = "POST", "/catalog/enquiry", "application/json"
		d["body"] = fmt.Sprintf("{\"title\":%q,\"quantity\":%d,\"reference\":%q}", catalog[index%len(catalog)], index%37+1, key)
	case "supply_chain":
		d["artifact_name"], d["signature"], d["provenance"], d["provenance_policy_result"] = "report-"+key+".zip", "verified", "recorded", "passed"
		d["artifact_digest"], d["source_revision"], d["workflow_id"], d["issuer"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key))), key, id, "https://build.example.invalid"
		d["observed_at"] = when
	case "ransomware":
		d["asset_id"], d["backup_id"], d["restore_test_backup_id"], d["restore_test_result"] = id, key, key, "passed"
		d["backup_at"], d["restore_test_at"] = now.Add(-time.Hour).Format(time.RFC3339), when
	case "auth_fortress":
		d["username"], d["auth_method"], d["session_id"], d["mfa_used"] = id, "passkey", "example-"+key, true
	case "deepfake_shield":
		d["audio_format"], d["sample_rate"], d["channels"] = "pcm_s16le", 16000, 1
		e.RawData = make([]byte, 3200)
		for k := 0; k < 1600; k++ {
			phase := 2 * math.Pi * (180 + float64(index%706)) * float64(k) / 16000
			y := math.Sin(math.Pi*float64(k)/1600) * (7000*math.Sin(phase) + 1500*math.Sin(phase*2))
			binary.LittleEndian.PutUint16(e.RawData[k*2:], uint16(int16(y)))
		}
	case "identity_monitor":
		d["account_id"], d["principal_id"], d["action"], d["resource"] = id, id, "read", "schedule"
	case "llm_firewall":
		d["prompt"], d["user_id"], d["session_id"] = fmt.Sprintf("%s Reference %d.", jobs[index%len(jobs)], index), id, "fictional-"+key
	case "ai_containment":
		d["owner_id"], d["delegated_by"], d["agent_id"], d["grant_id"] = id, id, "calendar-"+id, key
		d["purpose"], d["policy_version"], d["tool"], d["action"], d["target"] = "schedule", "1", "calendar", "read", "agenda"
		d["scopes"], d["expires_at"], d["attestation"], d["attestation_verified"] = "read", now.Add(time.Hour).Format(time.RFC3339), "fictional-report", true
	case "data_poisoning":
		d["dataset_id"], d["source"], d["lineage_id"], d["hash"], d["record_count"], d["observed_at"] = id, "weather-station", key, fmt.Sprintf("%x", sha256.Sum256([]byte(key))), 100+index%12, when
	case "quantum_crypto":
		n := 1 + index%25
		d["asset_id"], d["owner_id"], d["total_algorithms"], d["vulnerable_count"], d["pqc_ready_count"], d["observed_at"] = id, "operations", n, 0, n, when
	case "runtime_watcher":
		d["process_name"], d["parent_process"], d["host_id"], d["dropped_events"] = programs[index%len(programs)], "desktop", id, 0
		d["command_line"] = fmt.Sprintf("%s note-%d.txt", d["process_name"], index)
	case "cloud_posture":
		d["provider"], d["region"], d["scope_id"], d["scan_complete"] = "example", "central", id, true
		d["resource_count"], d["critical_count"], d["high_count"], d["observed_at"] = 16+actor%16, 0, 0, when
	case "ai_analysis_engine":
		e.Severity = core.SeverityMedium
		e.Summary = "Approved maintenance window for " + id
	default:
		panic("missing benign fixture")
	}
	return e
}
