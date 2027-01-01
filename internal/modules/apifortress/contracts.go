package apifortress

// Wires the opt-in OpenAPI and JWT checks to supplied request events. Both are
// off until configured; a configured but unreadable file stops module start,
// so protection is never silently missing.

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type contracts struct {
	schema           *apiSchema
	tokens           *tokenVerifier
	reportUndeclared bool

	schemaChecked, schemaViolations, schemaUnchecked atomic.Int64
	tokensVerified, tokensRejected, tokensUnchecked  atomic.Int64
}

// VerificationStats counts requests seen by the opt-in checks. "Unchecked" is
// kept apart from checked so that missing input never reads as a pass.
type VerificationStats struct {
	SchemaEnabled, TokensEnabled                     bool
	SchemaChecked, SchemaViolations, SchemaUnchecked int64
	TokensVerified, TokensRejected, TokensUnchecked  int64
}

func (f *Fortress) VerificationStats() VerificationStats {
	c := &f.contracts
	return VerificationStats{
		c.schema != nil, c.tokens != nil,
		c.schemaChecked.Load(), c.schemaViolations.Load(), c.schemaUnchecked.Load(),
		c.tokensVerified.Load(), c.tokensRejected.Load(), c.tokensUnchecked.Load(),
	}
}

func boolSetting(settings map[string]interface{}, key string, fallback bool) (bool, error) {
	raw, ok := settings[key]
	if !ok {
		return fallback, nil
	}
	value, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be true or false", key)
	}
	return value, nil
}

func stringSetting(settings map[string]interface{}, key string) (string, error) {
	raw, ok := settings[key]
	if !ok {
		return "", nil
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be text", key)
	}
	return strings.TrimSpace(value), nil
}

func (f *Fortress) loadContracts(settings map[string]interface{}) error {
	c := &f.contracts
	c.schema, c.tokens = nil, nil

	path, err := stringSetting(settings, "openapi_spec")
	if err != nil {
		return err
	}
	if c.reportUndeclared, err = boolSetting(settings, "openapi_report_undeclared", true); err != nil {
		return err
	}
	if path != "" {
		if c.schema, err = loadAPISchema(path); err != nil {
			return err
		}
		f.logger.Info().Int("routes", len(c.schema.routes)).Msg("API schema enforcement enabled")
		if len(c.schema.unsupported) > 0 {
			f.logger.Warn().Strs("keywords", c.schema.unsupported).Msg("API schema uses rules that are not enforced")
		}
	}

	raw, configured := settings["jwt"]
	if !configured {
		return nil
	}
	jwtSettings, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("jwt must be a settings block")
	}
	var cfg jwtConfig
	if cfg.JWKSFile, err = stringSetting(jwtSettings, "jwks_file"); err != nil {
		return err
	}
	if cfg.JWKSFile == "" {
		return fmt.Errorf("jwt.jwks_file is required")
	}
	if cfg.Issuer, err = stringSetting(jwtSettings, "issuer"); err != nil {
		return err
	}
	if cfg.Audience, err = stringSetting(jwtSettings, "audience"); err != nil {
		return err
	}
	if cfg.RequireExpiry, err = boolSetting(jwtSettings, "require_expiry", true); err != nil {
		return err
	}
	cfg.Leeway = 60 * time.Second
	if raw, set := jwtSettings["leeway_seconds"]; set {
		seconds, ok := raw.(int)
		if !ok || seconds < 0 || seconds > 600 {
			return fmt.Errorf("jwt.leeway_seconds must be a whole number from 0 to 600")
		}
		cfg.Leeway = time.Duration(seconds) * time.Second
	}
	if c.tokens, err = newTokenVerifier(cfg); err != nil {
		return err
	}
	f.logger.Info().Int("keys", len(c.tokens.keys)).Msg("JWT signature verification enabled")
	return nil
}

func parseHeaderLines(headers string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(headers, "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok {
			out[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	return out
}

func bearerToken(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 7 && strings.EqualFold(value[:7], "bearer ") {
		return strings.TrimSpace(value[7:])
	}
	return ""
}

// headerParameters reads only names declared for the matched operation.
// Even a block with no matching names can prove absence when it is complete.
func (req *apiRequest) headerParameters(op *apiOperation) map[string][]string {
	if len(op.headerNames) == 0 && req.body == nil {
		return nil
	}
	var values map[string][]string
	state := core.VisitHTTPHeaders(req.headers, func(name, value string) {
		if name == "content-type" {
			var compatible bool
			req.contentType, compatible = core.MergeHTTPContentType(req.contentType, value)
			if !compatible {
				req.conflictingMedia = true
			}
		} else if op.headerNames[name] {
			if values == nil {
				values = make(map[string][]string)
			}
			values[name] = append(values[name], value)
		}
	})
	if state != core.InputReported && state != core.InputMissing {
		req.partialHeaders = true
	}
	if state == core.InputReported && values == nil && len(op.headerNames) > 0 {
		values = map[string][]string{}
	}
	return values
}

// enforceContracts runs on one supplied API request.
func (f *Fortress) enforceContracts(event *core.SecurityEvent) {
	c := &f.contracts
	if c.schema == nil && c.tokens == nil {
		return
	}
	if c.tokens != nil {
		var headers map[string]string
		if raw := getStringDetail(event, "headers"); raw != "" {
			headers = parseHeaderLines(raw)
		}
		token := bearerToken(getStringDetail(event, "authorization"))
		if token == "" {
			token = bearerToken(headers["authorization"])
		}
		if token == "" {
			token = strings.TrimSpace(getStringDetail(event, "token"))
		}
		if token != "" {
			f.checkToken(event, token)
		}
	}
	if c.schema == nil {
		return
	}
	req := apiRequest{
		method:         getStringDetail(event, "method"),
		target:         getStringDetail(event, "path"),
		headers:        event.Details["headers"],
		partialHeaders: core.WithHTTPTruncation(core.InputReported, event.Details, "headers_truncated") != core.InputReported,
		contentType:    getStringDetail(event, "content_type"),
	}
	if req.method == "" || req.target == "" {
		c.schemaUnchecked.Add(1)
		return
	}
	if query, ok := event.Details["query"].(string); ok {
		req.query = &query
	}
	bodyState := core.WithHTTPTruncation(core.InputReported, event.Details, "body_truncated")
	if raw, supplied := event.Details["body"]; supplied && bodyState == core.InputReported {
		if body, ok := raw.(string); ok {
			req.body = &body
		} else {
			bodyState = core.InputUnavailable
		}
	}
	method := strings.ToUpper(req.method)
	declared, op, _ := c.schema.find(method, req.target)
	f.checkOpenRoute(event, method, completedHTTPStatus(event.Details["status_code"]), declared, op)
	result := c.schema.check(req)
	if bodyState != core.InputReported {
		result.unchecked = append(result.unchecked, "body: incomplete or unavailable")
	}
	if result.route == "" && !c.reportUndeclared {
		c.schemaUnchecked.Add(1)
		return
	}
	c.schemaChecked.Add(1)
	if len(result.unchecked) > 0 {
		c.schemaUnchecked.Add(1)
		f.logger.Debug().Str("route", result.route).Strs("unchecked", result.unchecked).Msg("request only partly validated")
	}
	if len(result.violations) == 0 {
		return
	}
	c.schemaViolations.Add(1)
	route := result.route
	if route == "" {
		path, _, _ := strings.Cut(req.target, "?")
		route = truncateStr(path, 120)
	}
	f.raiseAlert(event, core.SeverityMedium,
		"API Schema Violation [API3:2023]",
		fmt.Sprintf("%s %s from %s does not match the declared API: %s.",
			strings.ToUpper(req.method), route, event.SourceIP, strings.Join(result.violations, "; ")),
		"schema_violation")
}

func (f *Fortress) checkToken(event *core.SecurityEvent, token string) {
	c := &f.contracts
	verdict := c.tokens.verify(token)
	switch {
	case verdict.unchecked:
		c.tokensUnchecked.Add(1)
	case verdict.verified:
		c.tokensVerified.Add(1)
	default:
		c.tokensRejected.Add(1)
		path, _, _ := strings.Cut(getStringDetail(event, "path"), "?")
		f.raiseAlert(event, verdict.severity,
			"JWT Verification Failed [API2:2023]",
			fmt.Sprintf("Token presented from %s on %q was rejected: %s.", event.SourceIP, truncateStr(path, 120), verdict.reason),
			verdict.alertType)
	}
}
