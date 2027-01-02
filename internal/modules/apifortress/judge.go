package apifortress

import (
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// JudgeWeb answers the door: known ways around a sign-in, requests that do not
// fit the OpenAPI file, and tokens that fail the check against your keys.
func (f *Fortress) JudgeWeb(event *core.SecurityEvent, found func(core.WebFinding)) (partly bool) {
	path := getStringDetail(event, "path")
	page := core.ExceptionPage(event, path)
	add := func(rule string, severity core.Severity, field, note string) {
		for _, e := range f.exceptions.For(page) {
			if e.Covers(rule, "", severity) {
				return
			}
		}
		found(core.WebFinding{Rule: rule, Group: "api", Severity: severity, Field: field, Note: note})
	}
	body := getStringDetail(event, "body")
	if knownBypass(event, path, body) != "" {
		add("known_auth_bypass", core.SeverityHigh, "", "")
	}
	// The module that looks for ways out of a folder raises the alert about a detour
	// in the address. At the door it is a known hole like the others.
	if knownExploit(event, path, body) != "" || core.GatewayDetour(path) {
		add("known_exploit", core.SeverityHigh, "", "")
	}
	graphql, partly := f.graphqlIn(event)
	for _, finding := range graphql {
		add(finding.AlertType, finding.Severity, "", "")
	}
	c := &f.contracts
	if c.tokens != nil {
		for _, token := range bearerTokens(event) {
			if v := c.tokens.verify(token); !v.unchecked && !v.verified {
				add(v.alertType, v.severity, "authorization", v.reason)
			}
		}
	}
	if c.schema != nil {
		req, complete := schemaRequest(event)
		result := c.schema.check(req)
		if len(result.violations) > 0 && (result.route != "" || c.reportUndeclared) {
			add("schema_violation", core.SeverityMedium, "", "")
		}
		partly = partly || !complete
	}
	return partly
}

func (f *Fortress) WebRules() []string {
	return []string{"api", "graphql_alias_abuse", "graphql_batch", "graphql_cost", "graphql_dangerous_mutation", "graphql_depth", "graphql_fields", "graphql_fragment_loop",
		"graphql_introspection", "graphql_length", "graphql_repeats", "jwt_claims_invalid", "jwt_signature_invalid", "known_auth_bypass", "known_exploit", "schema_violation"}
}

// schemaRequest gives a request in the form of the checker, and false when its
// body was cut or is no text.
func schemaRequest(event *core.SecurityEvent) (apiRequest, bool) {
	req := apiRequest{
		method:         strings.TrimSpace(getStringDetail(event, "method")),
		target:         getStringDetail(event, "path"),
		headers:        event.Details["headers"],
		partialHeaders: core.WithHTTPTruncation(core.InputReported, event.Details, "headers_truncated") != core.InputReported,
		contentType:    getStringDetail(event, "content_type"),
	}
	if query, ok := event.Details["query"].(string); ok {
		req.query = &query
	}
	state := core.WithHTTPTruncation(core.InputReported, event.Details, "body_truncated")
	if raw, supplied := event.Details["body"]; supplied && state == core.InputReported {
		if body, ok := raw.(string); ok {
			req.body = &body
		} else {
			state = core.InputUnavailable
		}
	}
	return req, state == core.InputReported
}
