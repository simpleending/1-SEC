package apifortress

import (
	"fmt"
	"maps"
	"mime"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxAnswerItems  = 20
	maxAnswerFields = 10
)

// answers reads what an operation promises to send back. A file whose answers
// cannot be read still checks requests, so the mistake is only noted.
func (s *apiSchema) answers(node map[string]any, unsupported map[string]bool) map[string]any {
	responses, _ := node["responses"].(map[string]any)
	out := map[string]any{}
	for code, entry := range responses {
		answer, err := s.resolveObject(entry)
		if err != nil {
			unsupported["some answers"] = true
			continue
		}
		content, _ := answer["content"].(map[string]any)
		for media, entry := range content {
			media, _, _ = mime.ParseMediaType(media)
			if object, _ := entry.(map[string]any); object["schema"] != nil && (media == "application/json" || strings.HasSuffix(media, "+json")) {
				out[strings.ToUpper(code)] = object["schema"]
			}
		}
	}
	return out
}

// answer gives the schema for a status, or nil when the file promises none.
func (op *apiOperation) answer(status int) any {
	for _, key := range []string{strconv.Itoa(status), strconv.Itoa(status/100) + "XX", "DEFAULT"} {
		if schema, ok := op.answers[key]; ok {
			return schema
		}
	}
	return nil
}

// answerFields collects what the schemas name for one object. open is true when
// a schema allows any other field, or says nothing about fields.
type answerFields struct {
	named map[string][]any
	open  bool
	items []any
}

func (s *apiSchema) answerShape(schema any, out *answerFields, depth int) {
	object, err := s.resolveObject(schema)
	if err != nil || depth > maxSchemaDepth {
		out.open = true
		return
	}
	known := false
	if properties, ok := object["properties"].(map[string]any); ok {
		known = true
		for name, property := range properties {
			out.named[name] = append(out.named[name], property)
		}
	}
	if more, set := object["additionalProperties"]; set && more != false || object["patternProperties"] != nil || object["unevaluatedProperties"] != nil && object["unevaluatedProperties"] != false {
		out.open = true
	}
	if object["items"] != nil {
		known = true
		out.items = append(out.items, object["items"])
	}
	for _, key := range []string{"allOf", "anyOf", "oneOf"} {
		list, _ := object[key].([]any)
		for _, entry := range list {
			known = true
			s.answerShape(entry, out, depth+1)
		}
	}
	for _, key := range []string{"then", "else"} {
		if object[key] != nil {
			known = true
			s.answerShape(object[key], out, depth+1)
		}
	}
	kinds := schemaTypes(object)
	if !known && (len(kinds) == 0 || kinds["object"]) {
		out.open = true
	}
}

// undeclaredFields lists fields of an answer that the OpenAPI file never names,
// and those that it calls writeOnly. Values are never kept.
func (s *apiSchema) undeclaredFields(schemas []any, value any, at string, depth int, found map[string]bool) {
	if depth > 20 || len(found) >= 200 {
		return
	}
	shape := answerFields{named: map[string][]any{}}
	for _, schema := range schemas {
		s.answerShape(schema, &shape, 0)
	}
	switch value := value.(type) {
	case []any:
		if len(shape.items) > 0 {
			for _, item := range value[:min(len(value), maxAnswerItems)] {
				s.undeclaredFields(shape.items, item, at+"[]", depth+1, found)
			}
		}
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(value)) {
			where := strings.TrimPrefix(at+"."+safeName(name), ".")
			properties, named := shape.named[name]
			if !named {
				if !shape.open {
					found[where] = false
				}
				continue
			}
			for _, property := range properties {
				if object, err := s.resolveObject(property); err == nil && object["writeOnly"] == true {
					found[where] = true
				}
			}
			s.undeclaredFields(properties, value[name], where, depth+1, found)
		}
	}
}

var privateField = regexp.MustCompile(`(?i)(pass(word|wd|code|phrase)|secret|token|hash|salt|private|api_?key|ssn|social_?security|tax_?(id|number)|passport|birth|salary|iban|card_?(number|no)|cvv|bank|diagnos|internal|is_?admin|permission)`)

// checkAnswerFields reports fields that an answer holds and the OpenAPI file does
// not promise, once a day for each route and field.
func (f *Fortress) checkAnswerFields(event *core.SecurityEvent, method, path, body string, status int) {
	s := f.contracts.schema
	if s == nil || status == 0 || len(body) < 2 || len(body) > maxCheckedBody {
		return
	}
	route, op, _ := s.find(method, path)
	if op == nil {
		return
	}
	schema := op.answer(status)
	if schema == nil {
		return
	}
	value, _, err := decodeStrictJSON([]byte(body))
	if err != nil {
		return
	}
	found := map[string]bool{}
	s.undeclaredFields([]any{schema}, value, "", 0, found)
	severity := core.SeverityLow
	var fields []string
	for _, name := range slices.Sorted(maps.Keys(found)) {
		grade := core.SeverityLow
		if found[name] || privateField.MatchString(name[strings.LastIndexByte(name, '.')+1:]) {
			grade = core.SeverityMedium
		}
		if f.excepted(event, "undeclared_answer_field", grade) || !f.toldAnswers.Add("field "+method+" "+route.template+" "+name, "x") {
			continue
		}
		severity = max(severity, grade)
		fields = append(fields, name)
	}
	if len(fields) == 0 {
		return
	}
	more := ""
	if len(fields) > maxAnswerFields {
		more = fmt.Sprintf(" and %d more", len(fields)-maxAnswerFields)
		fields = fields[:maxAnswerFields]
	}
	f.raiseAlert(event, severity, "Answer Holds Fields That The API File Does Not Promise",
		fmt.Sprintf("The answer of %s %s holds %s%s. Your OpenAPI file does not name them for this answer, or says that they are never sent back. Data often leaks this way. If they are right, add them to the file.", method, route.template, strings.Join(fields, ", "), more),
		"undeclared_answer_field")
}
