package injection

import (
	"cmp"
	"encoding/json"
	"maps"
	"mime"
	"net/url"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// ruleNames lists every rule and group that an exception may name.
func (s *Shield) ruleNames() []string {
	names := []string{"sqli_always_true", "sqli", "deser_packed_object", shellRule}
	for _, r := range familyRules() {
		names = append(names, r.Name, r.Category)
	}
	for _, p := range slices.Concat(s.patterns, evasionRules()) {
		names = append(names, p.Name, p.Category)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// finding is what one field of a request holds.
type finding struct {
	field string
	hits  []Detection
}

// inspect looks at every field of a request and leaves out what the exceptions
// of the owner cover. It raises nothing, so the door can ask too.
func (s *Shield) inspect(event *core.SecurityEvent, found func(finding)) (fields map[string]string, state core.InputState) {
	extras := make(map[string][]string)
	fields, state = requestFields(event, extras)
	// The address line first, then from short to long: who waits for an answer
	// gets the most of it, and padding in one field does not delay the others.
	rank := func(name string) int {
		if name == "path" || name == "query" || name == "url" {
			return 0
		}
		return len(fields[name])
	}
	names := slices.SortedFunc(maps.Keys(fields), func(a, b string) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a, b)) })
	for _, name := range names {
		if hits := s.fieldDetections(fields[name], name, extras[name]); len(hits) > 0 {
			for _, f := range s.withoutExcepted(event, []finding{{name, hits}}) {
				found(f)
			}
		}
	}
	return fields, state
}

// withoutExcepted looks at the request again without the excepted parameter. Only
// what is gone then stood in that parameter and nowhere else.
func (s *Shield) withoutExcepted(event *core.SecurityEvent, found []finding) []finding {
	page := core.DetailText(event, "path")
	if page == "" {
		page = core.DetailText(event, "url")
	}
	for _, exception := range s.exceptions.For(core.ExceptionPage(event, page)) {
		covered := func(d Detection) bool { return exception.Covers(d.PatternName, d.Category, d.Severity) }
		if !slices.ContainsFunc(found, func(f finding) bool { return slices.ContainsFunc(f.hits, covered) }) {
			continue
		}
		rest, ok := withoutParameter(event, exception.Parameter())
		if !ok {
			continue
		}
		extras := make(map[string][]string)
		fields, _ := requestFields(rest, extras)
		var left []finding
		for _, f := range found {
			still := map[string]bool{}
			for _, d := range s.fieldDetections(fields[f.field], f.field, extras[f.field]) {
				still[d.PatternName] = true
			}
			var hits []Detection
			for _, d := range f.hits {
				if covered(d) && !still[d.PatternName] {
					exception.Hit()
					continue
				}
				hits = append(hits, d)
			}
			if len(hits) > 0 {
				left = append(left, finding{f.field, hits})
			}
		}
		event, found = rest, left
	}
	return found
}

// withoutParameter copies a request and empties one parameter wherever it may
// stand. It gives false when the parameter is nowhere to be found.
func withoutParameter(event *core.SecurityEvent, name string) (*core.SecurityEvent, bool) {
	rest := *event
	rest.Details = maps.Clone(event.Details)
	done := false
	set := func(key, old, text string) {
		if text == old {
			return
		}
		rest.Details[key] = text
		if len(old) >= 4 {
			rest.Summary = strings.ReplaceAll(rest.Summary, old, text)
		}
		done = true
	}
	if header, ok := strings.CutPrefix(name, "header "); ok {
		if strings.EqualFold(header, "user-agent") && rest.UserAgent != "" {
			rest.UserAgent, done = "", true
		}
		kept := map[string][]string{}
		core.VisitHTTPHeaders(event.Details["headers"], func(key, value string) {
			if key == strings.ToLower(header) {
				done = true
				return
			}
			kept[key] = append(kept[key], value)
		})
		rest.Details["headers"] = kept
		return &rest, done
	}
	if cookie, ok := strings.CutPrefix(name, "cookie "); ok {
		kept := map[string][]string{}
		core.VisitHTTPHeaders(event.Details["headers"], func(key, value string) {
			if key == "cookie" {
				short := emptyPairs(value, ";", cookie)
				done = done || short != value
				value = short
			}
			kept[key] = append(kept[key], value)
		})
		if event.Details["headers"] != nil {
			rest.Details["headers"] = kept
		}
		for _, key := range []string{"cookie", "cookies"} {
			switch value := event.Details[key].(type) {
			case string:
				set(key, value, emptyPairs(value, ";", cookie))
			case map[string]any:
				if _, there := value[cookie]; there {
					value = maps.Clone(value)
					delete(value, cookie)
					rest.Details[key], done = value, true
				}
			}
		}
		return &rest, done
	}

	for _, key := range []string{"path", "url"} {
		if text, _ := event.Details[key].(string); text != "" {
			if page, query, asked := strings.Cut(text, "?"); asked {
				set(key, text, page+"?"+emptyPairs(query, "&", name))
			}
		}
	}
	for _, key := range []string{"query", "query_string"} {
		if text, _ := event.Details[key].(string); text != "" {
			set(key, text, emptyPairs(text, "&", name))
		}
	}
	media, _ := event.Details["content_type"].(string)
	core.VisitHTTPHeaders(event.Details["headers"], func(key, value string) {
		if key == "content-type" && media == "" {
			media = value
		}
	})
	for _, key := range []string{"body", "request_body", "json_body", "form_data"} {
		if text, _ := event.Details[key].(string); text != "" {
			set(key, text, emptyInBody(text, media, name))
		}
	}
	if requestTextNames[name] && !slices.Contains([]string{"url", "path", "query", "body", "header", "cookie", "request_body", "query_string", "form_data", "json_body", "xml_body"}, name) {
		if _, there := rest.Details[name]; there { // the source names the value itself
			delete(rest.Details, name)
			done = true
		}
	}
	if variables, ok := event.Details["variables"].(map[string]any); ok {
		if _, there := variables[name]; there {
			variables = maps.Clone(variables)
			delete(variables, name)
			rest.Details["variables"], done = variables, true
		}
	}
	return &rest, done
}

// emptyPairs keeps the name and empties the value of each pair with this name.
func emptyPairs(text, between, name string) string {
	parts := strings.Split(text, between)
	for i, part := range parts {
		key, value, found := strings.Cut(part, "=")
		plain, err := url.QueryUnescape(strings.TrimSpace(key))
		if err == nil && found && value != "" && plain == name {
			parts[i] = key + "="
		}
	}
	return strings.Join(parts, between)
}

func emptyInBody(raw, contentType, name string) string {
	media, params, _ := mime.ParseMediaType(contentType)
	start := strings.TrimLeft(raw, " \t\r\n")
	switch {
	case media == "multipart/form-data":
		return emptyPart(raw, params["boundary"], name)
	case strings.HasSuffix(media, "json"), media == "" && strings.HasPrefix(start, "{"):
		return emptyInJSON(raw, name)
	case media == "application/x-www-form-urlencoded", media == "" && !strings.ContainsAny(start, "{[<"):
		return emptyPairs(raw, "&", name)
	}
	return raw
}

// emptyPart empties a form field that was sent with a file form. Everything else
// stays as it was sent, also what a parser would skip.
func emptyPart(raw, boundary, name string) string {
	if boundary == "" {
		return raw
	}
	parts := strings.Split(raw, "--"+boundary)
	for i, part := range parts {
		head, _, found := strings.Cut(part, "\r\n\r\n")
		if !found || i == 0 {
			continue
		}
		line := ""
		same := 0
		for text := range strings.SplitSeq(head, "\r\n") {
			if key, value, ok := strings.Cut(text, ":"); ok && strings.EqualFold(strings.TrimSpace(key), "content-disposition") {
				line = value
				same++
			}
		}
		_, attributes, err := mime.ParseMediaType(strings.TrimSpace(line))
		if _, file := attributes["filename"]; err == nil && same == 1 && !file && attributes["name"] == name {
			parts[i] = head + "\r\n\r\n\r\n"
		}
	}
	return strings.Join(parts, "--"+boundary)
}

// emptyInJSON cuts the values of one key out of the text. A nested key is written
// as post.content. Broken JSON stays whole.
func emptyInJSON(raw, name string) string {
	type level struct {
		object, value bool // value: the next token belongs to key
		key           string
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var levels []level
	var out strings.Builder
	copied, cutDepth := 0, -1
	where := func() string {
		var names []string
		for _, l := range levels {
			if l.object {
				names = append(names, l.key)
			}
		}
		return strings.Join(names, ".")
	}
	for {
		before := int(dec.InputOffset())
		token, err := dec.Token()
		if err != nil || len(levels) > 64 {
			return raw
		}
		top := len(levels) - 1
		delim, _ := token.(json.Delim)
		if top >= 0 && levels[top].object && !levels[top].value && delim == 0 {
			levels[top].key, _ = token.(string)
			levels[top].value = true
			continue
		}
		opens := delim == '{' || delim == '['
		if delim == '}' || delim == ']' {
			levels = levels[:top]
			top--
		} else if cutDepth < 0 && top >= 0 && levels[top].object && where() == name {
			at := before + strings.IndexFunc(raw[before:], func(r rune) bool { return !strings.ContainsRune(" \t\r\n:,", r) })
			out.WriteString(raw[copied:at])
			cutDepth = len(levels)
		}
		if opens {
			levels = append(levels, level{object: delim == '{'})
			continue
		}
		// A whole value ends here.
		if cutDepth == len(levels) {
			out.WriteString("null")
			copied, cutDepth = int(dec.InputOffset()), -1
		}
		if top >= 0 && levels[top].object {
			levels[top].value = false
		}
		if len(levels) == 0 {
			out.WriteString(raw[copied:])
			return out.String()
		}
	}
}
