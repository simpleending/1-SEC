package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Module evidence includes paths, account labels, private free text and
// detailed inventories. Read only the counters and switches named here.
// Unlike the tagged monitor fields, these use Go's exported field names.
type moduleMeter struct{ key, label string }
type moduleMeterGroup struct {
	title, gate string
	fields      []moduleMeter
}

var moduleMeterGroups = map[string][]moduleMeterGroup{
	"threat_intelligence": {
		{"Feeds", "Enabled", []moduleMeter{
			{"Matches", "Current matches"}, {"StaleMatches", "Stale matches"}, {"ExpiredMatches", "Expired matches"},
		}},
	},
	"segment_coverage": {
		{"Segments", "Enabled", []moduleMeter{
			{"Seen", "Seen"}, {"NotSeen", "Unseen"}, {"Stale", "Stale"}, {"OutsideEvents", "Events outside segments"},
		}},
	},
	"request_checks": {
		{"Schema", "SchemaEnabled", []moduleMeter{
			{"SchemaChecked", "Checked"}, {"SchemaViolations", "Violations"}, {"SchemaUnchecked", "Unchecked"},
		}},
		{"Tokens", "TokensEnabled", []moduleMeter{
			{"TokensVerified", "Verified"}, {"TokensRejected", "Rejected"}, {"TokensUnchecked", "Unchecked"},
		}},
	},
	"device_inventory": {
		{"Inventory", "Configured", []moduleMeter{
			{"Devices", "Devices"}, {"StaleDevices", "Stale"}, {"UndatedDevices", "Undated"},
			{"FirmwareAgeUnknown", "Unknown firmware age"}, {"EventsDifferent", "Firmware differences"},
			{"EventsUnlisted", "Unlisted events"}, {"RowsOmitted", "Rows omitted"},
		}},
		{"Advisories", "AdvisoriesConfigured", []moduleMeter{
			{"Advisories", "Listed"}, {"AdvisoriesDraftSkipped", "Drafts skipped"}, {"AdvisoriesUnusable", "Unusable files"},
		}},
	},
	"build_provenance": {
		{"Provenance", "Enabled", []moduleMeter{
			{"Verified", "Verified"}, {"SignatureInvalid", "Invalid signature"},
			{"PolicyMismatch", "Policy mismatch"}, {"Unverifiable", "Unverifiable"},
		}},
	},
	"canaries": {
		{"Canaries", "Enabled", []moduleMeter{
			{"Deployed", "Deployed"}, {"Triggered", "Triggered"}, {"Failures", "Failures"},
		}},
	},
	"session_state": {
		{"Sessions", "Enabled", []moduleMeter{
			{"Tracked", "Tracked"}, {"Evicted", "Evicted"}, {"UsedAfterEnd", "Used after end"},
			{"UserConflicts", "User conflicts"}, {"Unidentified", "Unidentified"},
		}},
	},
	"sign_in_history": {
		{"Sign-in history", "Enabled", []moduleMeter{
			{"People", "People"}, {"Learning", "Still learning"}, {"NewThings", "New places or devices"},
			{"Forgotten", "Forgotten"}, {"SaveFailures", "Save failures"},
		}},
	},
	"leaked_passwords": {
		{"Leaked password check", "Enabled", []moduleMeter{
			{"Found", "Found"}, {"NotFound", "Not found"}, {"Unknown", "Unknown"},
		}},
	},
	"content_credentials": {
		{"Content credentials", "Enabled", []moduleMeter{
			{"None", "Absent"}, {"Trusted", "Trusted"}, {"Untrusted", "Untrusted"},
			{"Tampered", "Tampered"}, {"Malformed", "Malformed"}, {"Unsupported", "Unsupported"},
		}},
	},
	"mail_checks": {
		{"Mail senders", "Enabled", []moduleMeter{
			{"KnownSenders", "Known senders"}, {"KnownNames", "Known names"},
			{"SaveFailures", "Save failures"}, {"NotRepeated", "Not repeated today"},
		}},
		{"QR codes in pictures", "Pictures", []moduleMeter{
			{"CodesRead", "Codes read"}, {"CodesUnread", "Pictures not read"},
		}},
		{"Age of domains", "AgeEnabled", []moduleMeter{
			{"AgesAsked", "Registries asked"}, {"AgesUnknown", "Age unknown"}, {"AgesHeld", "Not asked, limit or pause"},
		}},
	},
	"account_lifecycle": {
		{"Account tracking", "Enabled", []moduleMeter{
			{"Tracked", "Tracked"}, {"Offboarded", "Offboarded"}, {"Unidentified", "Unidentified"},
			{"Evicted", "Evicted"}, {"Refused", "Refused"}, {"SaveFailures", "Save failures"},
		}},
	},
	"service_account_memory": {
		{"Service accounts", "Enabled", []moduleMeter{
			{"Accounts", "Known"}, {"Learning", "Still learning"}, {"Refused", "Refused"}, {"SaveFailures", "Save failures"},
		}},
	},
	"role_policy": {
		{"Role policy", "Enabled", []moduleMeter{
			{"Seen", "Seen"}, {"Allowed", "Allowed"}, {"Violations", "Violations"},
			{"UnknownAgentsObserved", "Unknown agents"}, {"Unchecked", "Unchecked"}, {"Asked", "Asked a person"},
		}},
	},
	"dataset_lineage": {
		{"Dataset lineage", "Enabled", []moduleMeter{
			{"TrustedDatasets", "Trusted datasets"}, {"UntrustedDatasets", "Untrusted datasets"},
			{"Verified", "Verified"}, {"Mismatch", "Mismatches"}, {"Rollback", "Rollbacks"}, {"Unverifiable", "Unverifiable"},
		}},
	},
	"cbom": {
		{"CBOM inventory", "Configured", []moduleMeter{
			{"Unsupported", "Unsupported entries"}, {"CertificatesExpired", "Expired certificates"},
			{"CertificatesExpiring", "Expiring certificates"}, {"CertificatesUndated", "Undated certificates"},
		}},
	},
	"scan": {
		{"Server and key checks", "Configured", []moduleMeter{
			{"Servers", "Servers"}, {"Pass", "Passed"}, {"Fail", "Failed"}, {"Unknown", "Unknown"},
		}},
	},
}

func moduleSetting(obj evidenceObject, field string) string {
	switch string(obj[field]) {
	case "true":
		return "on"
	case "false":
		return "off"
	default:
		return "?"
	}
}

// Some status providers keep prior values after a refresh or storage
// problem. Surface the condition without exposing its free-text details.
func moduleSourceCaution(key string, obj evidenceObject) string {
	var gate, field, reason string
	switch key {
	case "account_lifecycle", "service_account_memory", "sign_in_history":
		gate, field, reason = "Enabled", "StateError", "State file unavailable"
	case "dataset_lineage":
		gate, field, reason = "Enabled", "LastError", "Last check failed"
	case "device_inventory":
		gate, field, reason = "AdvisoriesConfigured", "AdvisoryProblem", "Advisory issue"
	case "cbom":
		gate, field, reason = "Configured", "LastError", "Last import failed"
	case "scan":
		gate, field, reason = "Configured", "Problem", "State file unavailable"
	default:
		return ""
	}
	if moduleSetting(obj, gate) != "on" {
		return ""
	}
	var detail string
	if json.Unmarshal(obj[field], &detail) == nil && detail != "" {
		return reason
	}
	if key == "cbom" && moduleSetting(obj, "Stale") == "on" {
		return "Stale or undated"
	}
	return ""
}

func sectionLabel(key string) string {
	switch key {
	case outcomeSection:
		return "Application outcomes"
	case "response_header_inputs":
		return "Response header inputs"
	case "process_monitor":
		return "Process monitor"
	case "file_integrity":
		return "File integrity"
	}
	return strings.ReplaceAll(key, "_", " ")
}

func moduleSectionLines(key string, obj evidenceObject, raw json.RawMessage) []string {
	switch key {
	case "response_header_inputs":
		return moduleInputLines(sectionLabel(key), raw)
	case outcomeSection:
		s := savedOutcomes(obj)
		rows := moduleSourceLines(sectionLabel(key), *s)
		if s.HasValues() {
			rows = append(rows, "  Application reports do not independently confirm blocks.")
		}
		return rows
	case "process_monitor":
		var r moduleEvidenceReport
		r.runtimeEvidence(obj)
		rows := moduleSourceLines("Process monitor (overall)", r.Monitor)
		rows = append(rows, moduleSourceLines("Kernel notifications", r.Kernel)...)
		switch moduleSetting(obj, "short_programs") {
		case "on":
			rows = append(rows, "  Programs that end between two polls are seen too.")
		case "off":
			rows = append(rows, "  Programs that end between two polls are not seen.")
		}
		return append(rows, "  Brief processes can still be missed.")
	case "file_integrity":
		// The two file modes are independent of process notifications.
		poll := evidenceState(evidenceObject{"state": obj["polling"]}, false)
		live := evidenceState(evidenceObject{"state": obj["realtime"]}, false)
		return []string{"File polling  " + poll, "  Roots " + moduleReading(obj, "polling_roots") + "  Unknown entries " + moduleReading(obj, "polling_unknown"),
			"File notifications  " + live, "  Roots " + moduleReading(obj, "realtime_roots")}
	}
	var rows []string
	for _, group := range moduleMeterGroups[key] {
		state := moduleSetting(obj, group.gate)
		rows = append(rows, group.title+"  "+state)
		if state != "on" {
			continue
		}
		for _, field := range group.fields {
			rows = append(rows, "  "+field.label+"  "+moduleReading(obj, field.key))
		}
	}
	return rows
}

func moduleReading(obj evidenceObject, key string) string {
	var n *int64
	if json.Unmarshal(obj[key], &n) != nil || n == nil || *n < 0 {
		return "?"
	}
	return strconv.FormatInt(*n, 10)
}

func moduleSourceLines(title string, source evidenceSource) []string {
	rows := []string{title + "  " + source.State}
	if !source.HasValues() {
		return rows
	}
	for _, m := range source.Metrics {
		if m.Value == nil {
			rows = append(rows, "  "+m.Label+"  ?")
			continue
		}
		rows = append(rows, fmt.Sprintf("  %s  %d", m.Label, *m.Value))
	}
	return rows
}
