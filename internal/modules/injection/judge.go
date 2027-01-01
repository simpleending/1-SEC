package injection

import (
	"github.com/1sec-project/1sec/internal/core"
)

// JudgeWeb answers the door. The alert comes later, from the event that the door
// writes, so nothing is counted here.
func (s *Shield) JudgeWeb(event *core.SecurityEvent) (out []core.WebFinding, partly bool) {
	quiet := &Shield{patterns: s.patterns, exceptions: s.exceptions}
	found, fields, state := quiet.inspect(event)
	for _, f := range found {
		for _, d := range f.hits {
			out = append(out, core.WebFinding{Rule: d.PatternName, Group: d.Category, Severity: d.Severity, Field: f.field})
		}
	}
	partly = state == core.InputTruncated || state == core.InputInconsistent || state == core.InputUnavailable
	for _, value := range fields {
		partly = partly || len(value) > core.LongText
	}
	return out, partly
}

func (s *Shield) WebRules() []string { return s.ruleNames() }

// doorAnswer tells the reader of an alert what happened to the request.
func doorAnswer(event *core.SecurityEvent) string {
	switch core.DetailText(event, core.WebDoorMark) {
	case "refused":
		return " The web door refused this request, so it did not reach the application."
	case "reported":
		return " The web door let this request pass and only reports it."
	}
	return ""
}
