package core

import (
	"slices"
	"time"
)

// protectionParts shows what 1-SEC does about an attack and what waits for a
// person. It names no address, because the hosted dashboard may get it.
func (e *Engine) protectionParts() map[string]any {
	parts := map[string]any{"protection": e.protection(), "approvals": "off", "action chains": "none", "alert grouping": "off",
		"rust scanner": "off", "syslog receiver": "off", "operators": "off", "website sharing": "off"}
	if e.Pipeline != nil {
		open := e.Pipeline.OpenAlerts()
		counts := map[string]any{"kept": e.Pipeline.Count(), "limit": e.Pipeline.maxStore}
		for severity, label := range map[Severity]string{SeverityCritical: "critical open", SeverityHigh: "high open", SeverityMedium: "medium open", SeverityLow: "low open", SeverityInfo: "info open"} {
			counts[label] = open[severity.String()]
		}
		parts["alerts"] = counts
	}
	if re := e.ResponseEngine; re != nil {
		if re.ApprovalGate != nil {
			s := re.ApprovalGate.Stats()
			parts["approvals"] = map[string]any{"waiting": s["pending_count"], "approved": s["total_approved"], "rejected": s["total_rejected"], "expired": s["total_expired"]}
		}
		if re.Chains != nil {
			if s := re.Chains.Stats(); s["registered_chains"] != 0 {
				parts["action chains"] = map[string]any{"set up": s["registered_chains"], "runs": s["total_executions"], "results": s["by_status"]}
			}
		}
	}
	if e.AlertBatcher != nil {
		s := e.AlertBatcher.Stats() // its batches name addresses
		parts["alert grouping"] = map[string]any{"seconds per summary": s["window_seconds"], "open groups": s["active_batches"]}
	}
	if e.Config == nil {
		return parts
	}
	if e.Config.RustEngine.Enabled && e.RustSidecar != nil {
		s := e.RustSidecar.Status()
		rust := map[string]any{"state": liveLabel(string(s.State)), "restarts": s.Restarts}
		if s.Reason != "" {
			rust["reason"] = liveLabel(s.Reason)
		}
		parts["rust scanner"] = rust
	}
	if e.Config.Syslog.Enabled {
		parts["syslog receiver"] = map[string]any{"protocol": e.Config.Syslog.Protocol, "port": e.Config.Syslog.Port, "tls_port": e.Config.Syslog.TLSPort}
	}
	if e.Operators != nil {
		active, revoked := 0, 0
		for _, operator := range e.Operators.List() {
			if operator.RevokedAt == nil {
				active++
			} else {
				revoked++
			}
		}
		parts["operators"] = map[string]any{"active": active, "revoked": revoked}
	}
	if cloud := e.Config.Cloud; cloud.Enabled && cloud.APIKey != "" {
		parts["website sharing"] = map[string]any{"live view": cloud.ShareLiveView, "log": cloud.ShareLiveLog, "remote commands": cloud.RemoteCommandsEnabled}
	}
	return parts
}

// BlockingState says whether 1-SEC would really block an address now.
type BlockingState struct {
	Works   bool       `json:"works"`
	Problem string     `json:"problem,omitempty"` // why it would not
	Blocked int        `json:"blocked_now"`
	NextEnd *time.Time `json:"next_block_ends,omitempty"`
}

func (e *Engine) Blocking() (state BlockingState) {
	if e.Config == nil || e.Config.Enforcement == nil || !e.Config.Enforcement.Enabled || e.ResponseEngine == nil {
		state.Problem = "automatic responses are off"
		return state
	}
	switch {
	case e.Config.Enforcement.GetDryRun():
		state.Problem = "it only records"
	case !e.ResponseEngine.hasBlockRule():
		state.Problem = "no active rule blocks addresses"
	default:
		state.Problem = BlockingProblem()
	}
	state.Works = state.Problem == ""
	if blocks := e.ResponseEngine.blocks; blocks != nil && blocks.ledger != nil {
		count, next := blocks.ledger.summary()
		if state.Blocked = count; count > 0 {
			next = next.UTC()
			state.NextEnd = &next
		}
	}
	return state
}

func (e *Engine) protection() map[string]any {
	blocking := e.Blocking()
	view := map[string]any{"state": "off", "can block": "yes", "addresses blocked now": blocking.Blocked}
	if !blocking.Works {
		view["can block"] = "no, " + blocking.Problem
	}
	if blocking.NextEnd != nil {
		view["next block ends"] = blocking.NextEnd.Format(time.RFC3339)
	}
	if e.Config == nil || e.Config.Enforcement == nil || !e.Config.Enforcement.Enabled || e.ResponseEngine == nil {
		return view
	}
	view["state"] = "on"
	if e.Config.Enforcement.GetDryRun() {
		view["state"] = "only recording"
	}
	if preset := e.Config.Enforcement.Preset; preset != "" {
		view["preset"] = preset
	}
	return view
}

// hasBlockRule reports whether any policy would really block an address.
func (re *ResponseEngine) hasBlockRule() bool {
	var chains map[string]*ActionChain
	if re.Chains != nil {
		chains = re.Chains.GetChains()
	}
	re.mu.RLock()
	defer re.mu.RUnlock()
	for _, policy := range re.policies {
		if !policy.Enabled || policy.DryRun {
			continue
		}
		for _, rule := range policy.Actions {
			if rule.DryRun {
				continue
			}
			if rule.Action == ActionBlockIP {
				return true
			}
			if chain := chains[rule.Params["name"]]; rule.Action == ActionChainRun && chain != nil &&
				slices.ContainsFunc(chain.Steps, func(step ChainStep) bool { return step.Action == ActionBlockIP }) {
				return true
			}
		}
	}
	return false
}
