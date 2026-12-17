package fleetoutbox

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type item struct {
	kind, ref, alertRef                  string
	seq, first                           uint64
	when                                 time.Time
	detector, category, severity, source string
	observationOnly                      bool
	action, decision, execution, reason  string
}

// Field order is intentional for the private displayed-order comparison
// vector. Only this fixed shape is encoded; never marshal Alert/ResponseRecord.
type wireItem struct {
	Kind            string `json:"kind"`
	Seq             uint64 `json:"seq"`
	Ref             string `json:"ref,omitempty"`
	ObservedAt      string `json:"observed_at,omitempty"`
	Detector        string `json:"detector,omitempty"`
	Category        string `json:"category,omitempty"`
	Severity        string `json:"severity,omitempty"`
	Source          string `json:"source,omitempty"`
	ObservationOnly *bool  `json:"observation_only,omitempty"`
	AlertRef        string `json:"alert_ref,omitempty"`
	Action          string `json:"action,omitempty"`
	Decision        string `json:"decision,omitempty"`
	Execution       string `json:"execution,omitempty"`
	Effect          string `json:"effect,omitempty"`
	First           uint64 `json:"first_seq,omitempty"`
	Last            uint64 `json:"last_seq,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

func gap(first, last uint64, reason string) item {
	return item{kind: "gap", seq: last, first: first, reason: reason}
}

func (r item) wire() wireItem {
	w := wireItem{Kind: r.kind, Seq: r.seq}
	if r.kind == "gap" {
		w.First, w.Last, w.Reason = r.first, r.seq, r.reason
		return w
	}
	w.Ref, w.ObservedAt = r.ref, r.when.UTC().Truncate(time.Minute).Format(time.RFC3339)
	if r.kind == "alert" {
		w.Detector, w.Category, w.Severity, w.Source = r.detector, r.category, r.severity, r.source
		w.ObservationOnly = &r.observationOnly
	} else {
		w.AlertRef, w.Action, w.Decision, w.Execution, w.Effect = r.alertRef, r.action, r.decision, r.execution, "unverified"
	}
	return w
}

func (s *spool) ref(prefix, id string) string {
	h := hmac.New(sha256.New, s.refKey[:])
	_, _ = h.Write([]byte(s.binding))
	_, _ = h.Write(strconv.AppendUint(nil, s.grant.scope.epoch, 10))
	_, _ = h.Write([]byte(prefix))
	_, _ = h.Write([]byte(id))
	return prefix + hex.EncodeToString(h.Sum(nil)[:16])
}

func (s *spool) projectAlert(a *core.Alert) (item, bool) {
	if s == nil || a == nil || !safeLabel(a.ID) || a.Severity < core.SeverityInfo || a.Severity > core.SeverityCritical {
		return item{}, false
	}
	var detector, cat string
	switch a.Module {
	case "auth_fortress":
		switch a.Type {
		case "brute_force", "credential_stuffing", "impossible_travel", "mfa_fatigue", "auth_method_downgrade":
			detector, cat = "auth_fortress", "sign_in"
		}
	case "ransomware":
		if a.Type == "data_exfiltration" {
			detector, cat = "ransomware", "outbound_transfer"
		}
	case "runtime_watcher":
		switch a.Type {
		case "memory_injection", "process_hollowing", "fileless_execution", "file_integrity_violation":
			detector, cat = "runtime_watcher", "workload"
		}
	}
	if detector == "" {
		return item{}, false
	}
	source := "engine"
	if a.Sensor != nil {
		source = "sensor"
	} // reported provenance only, never verification
	return item{kind: "alert", ref: s.ref("a_", a.ID), detector: detector, category: cat,
		severity: a.Severity.String(), source: source, observationOnly: a.ObservationOnly || a.Sensor != nil}, true
}

func (s *spool) tryAlert(a *core.Alert) offerResult {
	row, ok := s.projectAlert(a)
	if !ok {
		return offerIgnored
	}
	return s.append(a.Timestamp, row)
}

func (s *spool) tryResponse(r *core.ResponseRecord) offerResult {
	if s == nil || r == nil || !safeLabel(r.ID) || !safeLabel(r.AlertID) {
		return offerIgnored
	}
	var action, decision, execution string
	switch r.Action {
	case core.ActionBlockIP, core.ActionKillProcess, core.ActionDropConnection, core.ActionDisableUser, core.ActionQuarantineFile:
		action = string(r.Action)
	default:
		return offerIgnored
	}
	switch r.Status {
	case core.ActionStatusSuccess:
		decision, execution = "eligible", "executed"
	case core.ActionStatusFailed:
		decision, execution = "eligible", "failed"
	case core.ActionStatusDryRun:
		decision, execution = "dry_run", "not_executed"
	case core.ActionStatusSkipped, core.ActionStatusCooldown:
		// The legacy record's prose is not trusted structured approval data.
		decision, execution = "unknown", "not_executed"
	default:
		return offerIgnored
	}
	return s.append(r.Timestamp, item{kind: "response", ref: s.ref("r_", r.ID), alertRef: s.ref("a_", r.AlertID),
		action: action, decision: decision, execution: execution})
}
