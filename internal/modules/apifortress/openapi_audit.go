package apifortress

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// SpecFinding is one weak place in an OpenAPI file. The file says what an
// application means to do, not what it does.
type SpecFinding struct {
	Level  string `json:"level"` // high, medium or low
	Where  string `json:"where"`
	Text   string `json:"text"`
	Advice string `json:"advice"`
}

var (
	// These pages have to work for a visitor who is not signed in yet.
	openByNature = regexp.MustCompile(`(?i)/(?:log-?in|sign-?in|sign-?up|regist(?:er|ration)|auth|oauth2?|token|refresh|password(?:-?reset)?|forgot[^/]*|verify[^/]*|health[a-z]*|ready|readiness|live|liveness|status|ping|version|webhooks?|callbacks?|docs|openapi[^/]*|\.well-known)(?:/|$)`)
	secretName   = regexp.MustCompile(`(?i)^(?:(?:hashed_?|user_?|plain_?)?pass(?:word|wd|phrase)(?:_?hash)?|secret(?:_?key)?|client_?secret|private_?key|cvv2?|cvc|card_?number|(?:totp|mfa|otp)_?secret|salt|ssn|pin(?:_?code)?)$`)
)

// AuditOpenAPI reads a file and lists its weak places.
func AuditOpenAPI(path string) ([]SpecFinding, error) {
	s, err := loadAPISchema(path)
	if err != nil {
		return nil, err
	}
	return s.audit(), nil
}

func (s *apiSchema) audit() []SpecFinding {
	found := []SpecFinding{}
	add := func(level, where, text, advice string) {
		found = append(found, SpecFinding{level, where, text, advice})
	}
	components, _ := s.doc["components"].(map[string]any)
	schemes, _ := components["securitySchemes"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(schemes)) {
		scheme, err := s.resolveObject(schemes[name])
		if err != nil {
			continue
		}
		where := "security scheme " + name
		if scheme["type"] == "apiKey" && scheme["in"] == "query" {
			add("medium", where, "The key is part of the address, so it ends up in logs and in the history of browsers.", "Send it in a head line such as Authorization.")
		}
		if kind, _ := scheme["scheme"].(string); scheme["type"] == "http" && strings.EqualFold(kind, "basic") {
			add("low", where, "Basic sends the password with every request.", "Use short-lived tokens.")
		}
	}
	servers, _ := s.doc["servers"].([]any)
	for _, entry := range servers {
		server, _ := entry.(map[string]any)
		raw, _ := server["url"].(string)
		if at, err := url.Parse(raw); err == nil && strings.EqualFold(at.Scheme, "http") && !slices.Contains([]string{"localhost", "127.0.0.1", "::1", "host.docker.internal"}, at.Hostname()) && !strings.HasSuffix(at.Hostname(), ".local") {
			add("medium", "server "+raw, "This address has no encryption.", "Use https.")
		}
	}

	_, everywhere := s.doc["security"]
	paths, _ := s.doc["paths"].(map[string]any)
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		item, err := s.resolveObject(paths[path])
		if err != nil {
			continue
		}
		for _, method := range httpMethods {
			node, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			where := strings.ToUpper(method) + " " + path
			rule := s.parseSignIn(node, map[string]bool{})
			raw, own := node["security"]
			list, _ := raw.([]any)
			for _, entry := range list {
				option, _ := entry.(map[string]any)
				for name := range option {
					if schemes[name] == nil {
						add("medium", where, fmt.Sprintf("The sign-in %q is not described under components.securitySchemes, so nobody can check it.", name), "Describe it, or correct the name.")
					}
				}
			}
			changes := slices.Contains([]string{"post", "put", "patch", "delete"}, method)
			if !rule.demanded && !openByNature.MatchString(path) {
				switch {
				case own && len(list) == 0 && !changes: // said to be public
				case own && len(list) == 0:
					add("low", where, "Everybody may change something here: the file says that no sign-in is needed.", "Check that this is meant.")
				case own:
					add("low", where, "The sign-in is optional here.", "Check that this is meant.")
				case changes:
					add("high", where, "The file demands no sign-in for a change.", "Add security, or write security: [] when everybody may do this.")
				case !everywhere:
					add("medium", where, "The file demands no sign-in.", "Add security, or write security: [] when everybody may read this.")
				}
			}
			s.auditBody(where, node, add)
			s.auditAnswers(where, node, add)
		}
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	slices.SortStableFunc(found, func(a, b SpecFinding) int { return rank[a.Level] - rank[b.Level] })
	return found
}

func (s *apiSchema) auditBody(where string, node map[string]any, add func(level, where, text, advice string)) {
	body, err := s.resolveObject(node["requestBody"])
	if err != nil {
		return
	}
	content, _ := body["content"].(map[string]any)
	var unlimited, open []string
	for _, media := range slices.Sorted(maps.Keys(content)) {
		entry, _ := content[media].(map[string]any)
		s.eachProperty(entry["schema"], "", 0, map[string]bool{}, func(name string, schema map[string]any) {
			_, listed := schema["enum"]
			_, fixed := schema["const"]
			kind := schemaKind(schema)
			_, most := schema["maxItems"]
			_, longest := schema["maxLength"]
			_, shape := schema["pattern"]
			format, _ := schema["format"].(string)
			if kind == "array" && !most || kind == "string" && !longest && !shape && !listed && !fixed && !slices.Contains([]string{"uuid", "date", "date-time", "time", "ipv4", "ipv6", "binary"}, format) {
				unlimited = append(unlimited, name)
			}
			more, set := schema["additionalProperties"]
			closed := set && more != true || schema["unevaluatedProperties"] == false
			if _, fields := schema["properties"]; fields && !closed {
				open = append(open, name)
			}
		})
	}
	if len(unlimited) > 0 {
		add("low", where, "No upper limit for "+someNames(unlimited)+".", "Set maxLength and maxItems, so that a huge request is refused early.")
	}
	if len(open) > 0 {
		add("low", where, "Unknown fields are accepted in "+someNames(open)+". A visitor may try to set fields that the program did not expect.", "Set additionalProperties: false.")
	}
}

func (s *apiSchema) auditAnswers(where string, node map[string]any, add func(level, where, text, advice string)) {
	answers, _ := node["responses"].(map[string]any)
	var secrets []string
	for _, code := range slices.Sorted(maps.Keys(answers)) {
		answer, err := s.resolveObject(answers[code])
		if err != nil {
			continue
		}
		content, _ := answer["content"].(map[string]any)
		for _, media := range slices.Sorted(maps.Keys(content)) {
			entry, _ := content[media].(map[string]any)
			s.eachProperty(entry["schema"], "", 0, map[string]bool{}, func(name string, schema map[string]any) {
				last := name[strings.LastIndex(name, ".")+1:]
				if secretName.MatchString(last) && schema["writeOnly"] != true && !slices.Contains(secrets, name) {
					secrets = append(secrets, name)
				}
			})
		}
	}
	if len(secrets) > 0 {
		add("medium", where, "The answer may hold "+someNames(secrets)+".", "Leave such fields out of answers, or mark them writeOnly.")
	}
}

func schemaKind(schema map[string]any) string {
	switch kind := schema["type"].(type) {
	case string:
		return kind
	case []any: // OpenAPI 3.1: [string, "null"]
		for _, one := range kind {
			if text, _ := one.(string); text != "null" {
				return text
			}
		}
	}
	return ""
}

// eachProperty visits a schema and everything inside it once.
func (s *apiSchema) eachProperty(raw any, name string, depth int, seen map[string]bool, visit func(name string, schema map[string]any)) {
	schema, ok := raw.(map[string]any)
	if !ok || depth > 20 || len(seen) > 2000 {
		return
	}
	if ref, _ := schema["$ref"].(string); ref != "" {
		if seen[ref] {
			return
		}
		seen[ref] = true
		target, err := s.resolve(ref)
		if err != nil {
			return
		}
		s.eachProperty(target, name, depth+1, seen, visit)
		return
	}
	shown := name
	if shown == "" {
		shown = "the body"
	}
	visit(shown, schema)
	for _, word := range []string{"allOf", "anyOf", "oneOf"} {
		list, _ := schema[word].([]any)
		for _, one := range list {
			s.eachProperty(one, name, depth+1, seen, visit)
		}
	}
	s.eachProperty(schema["items"], name+"[]", depth+1, seen, visit)
	fields, _ := schema["properties"].(map[string]any)
	for _, field := range slices.Sorted(maps.Keys(fields)) {
		s.eachProperty(fields[field], strings.TrimPrefix(name+"."+field, "."), depth+1, seen, visit)
	}
}

func someNames(names []string) string {
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return strings.Join(names, ", ")
}
