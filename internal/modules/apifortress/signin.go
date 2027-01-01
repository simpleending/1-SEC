package apifortress

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// signIn tells whether a request came with any proof of who sent it. A log that
// leaves headers out must never make a route look open.
type signIn int

const (
	signInUnknown signIn = iota
	signInSent
	signInNone
)

func (s signIn) String() string { return [...]string{"unknown", "sent", "none"}[s] }

// signInScheme is one way to sign in, from the securitySchemes of the file.
type signInScheme struct {
	in, name string // "header", "query" or "cookie"; "" when nobody can see it from outside
}

// signInRule is the security part of one operation.
type signInRule struct {
	demanded bool
	schemes  []signInScheme
}

func (s *apiSchema) parseSignIn(node map[string]any, unsupported map[string]bool) signInRule {
	raw, own := node["security"]
	if !own {
		raw = s.doc["security"]
	}
	list, _ := raw.([]any)
	rule := signInRule{demanded: len(list) > 0}
	components, _ := s.doc["components"].(map[string]any)
	known, _ := components["securitySchemes"].(map[string]any)
	for _, entry := range list {
		option, _ := entry.(map[string]any)
		if len(option) == 0 { // {} allows a visitor without a sign-in
			return signInRule{}
		}
		for name := range option {
			scheme, err := s.resolveObject(known[name])
			if err != nil {
				unsupported["security scheme "+name] = true
				rule.schemes = append(rule.schemes, signInScheme{})
				continue
			}
			kind, _ := scheme["type"].(string)
			switch strings.ToLower(kind) {
			case "apikey":
				in, _ := scheme["in"].(string)
				field, _ := scheme["name"].(string)
				if strings.EqualFold(in, "header") {
					field = strings.ToLower(field)
				}
				rule.schemes = append(rule.schemes, signInScheme{strings.ToLower(in), field})
			case "http", "oauth2", "openidconnect":
				rule.schemes = append(rule.schemes, signInScheme{"header", "authorization"})
			default: // mutualTLS and whatever comes later
				rule.schemes = append(rule.schemes, signInScheme{})
			}
		}
	}
	return rule
}

var (
	signInHeader = regexp.MustCompile(`^(?:(?:proxy-)?authorization|(?:x-)?api-?key|x-(?:auth|access|session|user|amz-security|csrf|xsrf)-?token|x-amz-date|x-goog-api-key|ocp-apim-subscription-key)$`)
	certHeader   = regexp.MustCompile(`^(?:x-forwarded-client-cert|(?:x-)?(?:ssl-)?client-cert.*|x-ssl-client.*|ssl-client.*|x-arr-clientcert|x-amzn-mtls.*|signature(?:-input)?|x-(?:hub-|shopify-|slack-|twilio-)?(?:hmac.*|signature.*)|stripe-signature)$`)
	signInQuery  = regexp.MustCompile(`(?i)^(?:api[-_]?key|access[-_]?token|token|key|sig|signature|ticket|auth|jwt|x-amz-signature|x-goog-signature)$`)
	nobody       = regexp.MustCompile(`(?i)^(?:-|0|null|none|nil|undefined|anonymous|guest|unknown|public)?$`)
	// Some programs answer 200 and write the refusal into the text.
	saysNo = regexp.MustCompile(`(?i)\b(?:un-?authori[sz]ed|un-?authenticated|not[ _-](?:authori[sz]ed|authenticated|logged|signed)|(?:log|sign)[ _-]?in[ _-](?:required|first|again)|(?:authentication|authorization|token|session|login)[ _-](?:is[ _-])?(?:required|missing|expired|failed|invalid)|invalid[ _-](?:token|session|credentials|api[ _-]?key)|access[ _-]denied|forbidden|please[ _-](?:log|sign)[ _-]?in)\b`)
)

// signInOf looks for a proof of identity. rule may be empty when nobody knows
// what the route demands.
func (f *Fortress) signInOf(event *core.SecurityEvent, rule signInRule) signIn {
	for _, key := range []string{"user_id", "username", "user", "session_id", "user_role", "client_cert"} {
		if !nobody.MatchString(strings.TrimSpace(getStringDetail(event, key))) {
			return signInSent
		}
	}
	for _, key := range []string{"authorization", "token"} {
		if getStringDetail(event, key) != "" {
			return signInSent
		}
	}
	want := map[signInScheme]bool{}
	hidden := false
	for _, scheme := range rule.schemes {
		want[scheme] = true
		hidden = hidden || scheme.in == ""
	}
	sent, maybe := false, false
	cookies := func(text string) {
		for pair := range strings.SplitSeq(text, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			maybe = true // it may be a session under another name
			if value != "" && want[signInScheme{"cookie", name}] {
				sent = true
				f.signInsShown.Add(event.Source+"|cookie|"+name, struct{}{})
			}
		}
	}
	state := core.VisitHTTPHeaders(event.Details["headers"], func(name, value string) {
		switch {
		case value == "":
		case name == "cookie":
			cookies(value)
		case certHeader.MatchString(name):
			maybe = true
		case signInHeader.MatchString(name) || want[signInScheme{"header", name}]:
			sent = true
			f.signInsShown.Add(event.Source+"|header|"+name, struct{}{})
		}
	})
	if text := getStringDetail(event, "cookie") + ";" + getStringDetail(event, "cookies"); text != ";" {
		cookies(text)
	} else if event.Details["cookies"] != nil {
		maybe = true
	}
	_, query, asked := strings.Cut(getStringDetail(event, "path"), "?")
	if own, ok := event.Details["query"].(string); ok && !asked {
		query, asked = strings.TrimPrefix(own, "?"), true
	}
	values, _ := url.ParseQuery(query)
	for name, list := range values {
		if (signInQuery.MatchString(name) || want[signInScheme{"query", name}]) && strings.Join(list, "") != "" {
			sent = true
		}
	}
	state = core.WithHTTPTruncation(state, event.Details, "headers_truncated")
	switch {
	case sent:
		return signInSent
	case maybe || hidden || state != core.InputReported:
		return signInUnknown
	}
	// Good log writers leave keys out. Only a source that has shown this kind of
	// sign-in before can show that it is not there.
	if len(rule.schemes) == 0 {
		if !f.signInsShown.Contains(event.Source + "|header|authorization") {
			return signInUnknown
		}
		return signInNone
	}
	for scheme := range want {
		if scheme.in == "query" && !asked || scheme.in != "query" && !f.signInsShown.Contains(event.Source+"|"+scheme.in+"|"+scheme.name) {
			return signInUnknown
		}
	}
	return signInNone
}

// checkOpenRoute reports a route that answered although the OpenAPI file demands
// a sign-in and none was sent.
func (f *Fortress) checkOpenRoute(event *core.SecurityEvent, method string, status int, route *apiRoute, op *apiOperation) {
	if op == nil || !op.signIn.demanded || method == "OPTIONS" || status < 200 || status > 299 {
		return
	}
	if f.signInOf(event, op.signIn) != signInNone {
		return
	}
	body, _ := core.ScanText(getStringDetail(event, "response_body"), core.LongText)
	if saysNo.MatchString(body) && len(body) < 4<<10 {
		return
	}
	severity, note := core.SeverityMedium, "The record does not show the answer itself: some programs answer 200 and write a refusal into the text."
	if strings.TrimSpace(body) != "" {
		severity, note = core.SeverityHigh, "The answer held data."
	}
	if f.excepted(event, "open_route", severity) || !f.toldOpen.Add(method+" "+route.template+" "+severity.String(), "x") {
		return
	}
	f.raiseAlert(event, severity,
		"Route Answers Without A Sign-in [API2:2023]",
		fmt.Sprintf("%s %s answered %d to %s without any sign-in, although your OpenAPI file demands one. %s Check the sign-in of this route, and what others read there. MITRE ATT&CK T1190.",
			method, truncateStr(route.template, 200), status, event.SourceIP, note),
		"open_route")
}
