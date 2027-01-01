package core

import "testing"

// A collector that forgets to say "observation only" must not reach the firewall.
func TestAuditRecordsNeverAllowAnAction(t *testing.T) {
	marked := func(mark any, source string) *SecurityEvent {
		event := NewSecurityEvent("fixture", "role_change", SeverityCritical, "x")
		event.Source, event.SourceIP = source, "203.0.113.9"
		event.Details["audit_record"] = mark
		return event
	}
	for name, c := range map[string]struct {
		event *SecurityEvent
		may   bool
	}{
		"audit record":  {marked(true, "collector:cloud"), false},
		"no mark":       {marked(nil, "collector:cloud"), true},
		"not a mark":    {marked("true", "collector:cloud"), true},
		"from a sender": {marked(true, "syslog"), true}, // who sends such a line must not escape a block with it
	} {
		derived := NewDerivedEvent(c.event, "identity_monitor", "x", SeverityCritical, "x")
		if c.event.Source == "syslog" {
			derived.Source = "syslog"
		}
		for _, event := range []*SecurityEvent{c.event, derived, NewDerivedEvent(derived, "cloud_posture", "x", SeverityCritical, "x")} {
			if EventMayAffectLocalResponse(event) != c.may {
				t.Errorf("%s: %s may prepare an action: %v", name, event.Module, !c.may)
			}
			alert := NewAlert(event, "x", "x")
			for _, action := range []ActionType{ActionBlockIP, ActionKillProcess, ActionQuarantineFile, ActionDropConnection, ActionDisableUser, ActionCommand, ActionChainRun} {
				if responseActionAllowed(alert, action) != c.may {
					t.Errorf("%s: %s from %s: %v", name, action, event.Module, !c.may)
				}
			}
			if !responseActionAllowed(alert, ActionLog) || !responseActionAllowed(alert, ActionWebhook) {
				t.Errorf("%s: nobody would be told", name)
			}
		}
	}
}
