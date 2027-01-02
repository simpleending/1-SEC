package injection

import (
	"slices"

	"github.com/1sec-project/1sec/internal/core"
)

// shellRule names a request that uses a web shell, as in the alert about it.
const shellRule = "web_shell_command"

// JudgeWeb answers the door. The alert comes later, from the event that the door
// writes, so nothing is counted here.
func (s *Shield) JudgeWeb(event *core.SecurityEvent, found func(core.WebFinding)) (partly bool) {
	quiet := &Shield{patterns: s.patterns, exceptions: s.exceptions}
	fields, state := quiet.inspect(event, func(f finding) {
		for _, d := range f.hits {
			found(core.WebFinding{Rule: d.PatternName, Group: d.Category, Severity: d.Severity, Field: f.field})
		}
	})
	// One upload must not close a page of the same name for everybody else.
	if call, ok := s.scriptCall(event); ok && !call.stranger {
		found(core.WebFinding{Rule: shellRule, Group: shellRule, Severity: call.severity})
	}
	// "Unavailable" is a file in a form. Its name and its bytes were searched with
	// the whole body, so an ordinary upload is nothing to be unsure about.
	partly = state == core.InputTruncated || state == core.InputInconsistent
	for _, value := range fields {
		partly = partly || len(value) > core.LongText
	}
	return partly
}

// withDoorFindings adds what the door found and the event does not show, because
// it stood in a head line that is secret or in a part that was cut.
func withDoorFindings(event *core.SecurityEvent, found []finding) []finding {
	for _, f := range core.DoorFindings(event) {
		if f.Group == "api" || f.Group == shellRule { // these have an alert of their own
			continue
		}
		at := slices.IndexFunc(found, func(have finding) bool { return have.field == f.Field })
		if at < 0 {
			at, found = len(found), append(found, finding{field: f.Field})
		}
		if !slices.ContainsFunc(found[at].hits, func(d Detection) bool { return d.PatternName == f.Rule }) {
			found[at].hits = append(found[at].hits, Detection{PatternName: f.Rule, Category: f.Group, Severity: f.Severity, Source: f.Field})
		}
	}
	return found
}

func (s *Shield) WebRules() []string { return s.ruleNames() }

// doorAnswer tells the reader of an alert what happened to the request.
func doorAnswer(event *core.SecurityEvent) string {
	switch core.DetailText(event, core.WebDoorMark) {
	case "refused":
		return " The web door refused this request, so it did not reach the application."
	case "reported":
		return " The web door let this request pass and only reports it."
	case "late":
		return " The check took longer than web_door.time_limit_ms, so the web door had answered before this was found, and the request may have reached the application."
	}
	return ""
}
