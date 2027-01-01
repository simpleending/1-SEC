package aiengine

import (
	"cmp"
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

// A person asks in their own words, and the connected model answers with the
// filter of a search. It never sees a record, and its answer is only read as a
// filter: each value is checked before anybody searches with it.

const (
	askLongest = 500  // bytes of a question
	askTypes   = 2600 // bytes of type names; the small models have little room

	askObject = `{"type":"object","properties":{"look_in":{"type":"string","enum":["alerts","events","none"]},"since":{"type":"string"},"until":{"type":"string"},"ip":{"type":"string"},"user":{"type":"string"},"module":{"type":"string"},"type":{"type":"string"},"min_severity":{"type":"string"},"text":{"type":"string"}},"required":["look_in","since","until","ip","user","module","type","min_severity","text"],"additionalProperties":false}`
	askPrompt = `You turn the question of a person into a search filter for security records. You do not answer the question yourself.
The user message is JSON: the question, the time now, and the names of modules, alert types and event types that exist.
Answer with one JSON object and nothing else:
{"look_in":"alerts","since":"","until":"","ip":"","user":"","module":"","type":"","min_severity":"","text":""}
Rules:
- look_in is "alerts" for warnings, attacks and threats, "events" for ordinary records such as sign-ins, started programs and connections, and "none" if a search cannot answer the question.
- Every field that the question does not ask for stays "". Never guess a value. A filter that nobody asked for hides records.
- since and until are a time ago such as 24h or 7d, or a local time such as 2027-01-31T08:00. Work out words such as "yesterday" from the time now.
- ip is one address or one network. user is one exact user name.
- module and type are copied from the lists, or "". An alert type belongs to "alerts" and an event type to "events". module is only for "alerts"; for "events" it is always "".
- min_severity is LOW, MEDIUM, HIGH or CRITICAL, and "" unless the question asks for serious ones.
- text is one word or name that the record must contain, such as a computer, a file or a program. Use it only for what fits no other field.
- Names such as USER_1 or PUBLIC_ADDRESS_2 stand for real ones. Copy them unchanged.`
)

var askFields = []string{"look_in", "since", "until", "ip", "user", "module", "type", "min_severity", "text"}

// SearchQuestion is what the model made of a question. Nobody has searched yet.
type SearchQuestion struct {
	Usable     bool              `json:"usable"`
	Reason     string            `json:"reason,omitempty"` // a fixed code, if there is no filter
	Message    string            `json:"message,omitempty"`
	Connection string            `json:"connection,omitempty"`
	Model      string            `json:"model,omitempty"`
	Cloud      bool              `json:"cloud"`
	LookIn     string            `json:"look_in,omitempty"` // alerts or events
	Filters    map[string]string `json:"filters,omitempty"` // as GET /api/v1/events takes them

	Destination string            `json:"destination,omitempty"` // only with showPrompt
	Request     string            `json:"request,omitempty"`     // the exact bytes
	Names       map[string]string `json:"placeholders,omitempty"`
}

// AskSearch asks the model for the filter that fits a question. With showPrompt
// it contacts nobody and returns what would be sent.
func (x *AlertExplainer) AskSearch(ctx context.Context, pipeline *core.AlertPipeline, modules []string, question string, showPrompt bool) SearchQuestion {
	out := SearchQuestion{Connection: x.route, Model: x.model, Cloud: x.cloud}
	fail := func(reason string) SearchQuestion {
		out.Reason, out.Message = reason, askMessage(reason, x)
		return out
	}
	question = strings.TrimSpace(question)
	switch {
	case utf8.RuneCountInString(question) < 3 || len(question) > askLongest || !utf8.ValidString(question):
		return fail("question_length")
	case holdsSecret(question, x.secrets):
		return fail("secret_in_question")
	}
	question = readable(question, askLongest)
	if x.route == "" {
		return fail("no_model_connected")
	}
	alerts := pipeline.GetAlerts(core.SeverityInfo, int(^uint(0)>>1))
	hidden := x.hiddenInQuestion(question, alerts)
	types := searchTypes{alerts: map[string]string{}, events: map[string]string{}}
	for _, a := range alerts {
		if plainType.MatchString(a.Type) {
			types.alerts[a.Type] = ""
		}
	}
	for _, schema := range core.CanonicalEventSchemas() {
		types.events[schema.Type] = schema.Description
	}
	now := x.now()
	data, _ := json.Marshal(map[string]any{
		"question": hidden.hide(question), "now": now.Format("Monday 2006-01-02T15:04"), "modules": modules,
		"alert_types": fittingTypes(types.alerts, question, askTypes/2), "event_types": fittingTypes(types.events, question, askTypes/2)})
	task := modelTask{askPrompt, askObject, "search_filter_v1"}
	request := x.body(task, data)
	if len(data) > explainData || request == nil {
		return fail("request_not_prepared")
	}
	if showPrompt {
		out.Destination, out.Request = x.destination, string(request)
		if hidden != nil {
			out.Names = hidden.value
		}
		return out
	}
	if reason := x.allowed(); reason != "" {
		return fail(reason)
	}
	defer x.end()
	problem := ""
	reason := x.question(ctx, task, data, func(content string) string {
		if out.LookIn, out.Filters, problem = readFilter(content, hidden, modules, types, now); out.Filters == nil && problem == "" {
			return ""
		}
		return "ok"
	})
	x.mu.Lock()
	defer x.mu.Unlock()
	if reason = cmp.Or(reason, problem); reason != "" {
		x.counts.Unusable++
		out.LookIn, out.Filters = "", nil
		return fail(reason)
	}
	x.counts.Answered++
	out.Usable = true
	return out
}

var fileHash = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{64}|[0-9a-f]{40})\b`)

// holdsSecret keeps a pasted password away from the model. Replacing it would
// not help: the search would look for the replacement.
func holdsSecret(question string, secrets []string) bool {
	if core.RedactString(question, secrets) != question {
		return true
	}
	question = fileHash.ReplaceAllString(question, "hash") // people do search for these
	return core.RedactText(question, nil) != question
}

var quoted = regexp.MustCompile(`"([^"]+)"`)

// hiddenInQuestion knows the names in a question that 1-SEC has seen in an
// alert, and all that stands in quotes. It is nil for a model on this computer.
func (x *AlertExplainer) hiddenInQuestion(question string, alerts []*core.Alert) *placeholders {
	if !x.cloud {
		return nil
	}
	hidden := newPlaceholders()
	for _, part := range quoted.FindAllStringSubmatch(question, -1) {
		hidden.know("RESOURCE", part[1])
	}
	small := strings.ToLower(question)
	for _, a := range alerts {
		about := a.About()
		if about.User != "" && strings.Contains(small, strings.ToLower(about.User)) {
			hidden.know("USER", about.User)
		}
		if short, _, _ := strings.Cut(about.Host, "."); short != "" && strings.Contains(small, strings.ToLower(short)) {
			hidden.know("HOST", about.Host)
		}
	}
	return hidden
}

type searchTypes struct{ alerts, events map[string]string } // name and description

var plainType = regexp.MustCompile(`^[a-z][a-z0-9_]{1,59}$`)

// fittingTypes picks names up to a number of bytes, first those that share a
// word with the question.
func fittingTypes(types map[string]string, question string, room int) []string {
	var words []string
	for _, word := range strings.FieldsFunc(strings.ToLower(question), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if runes := []rune(word); len(runes) > 2 {
			words = append(words, string(runes[:min(len(runes), 4)])) // failed, failure
		}
	}
	shared := map[string]int{}
	names := []string{}
	for name, description := range types {
		text := name + " " + strings.ToLower(description)
		for _, word := range words {
			if strings.Contains(text, word) {
				shared[name]++
			}
		}
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(shared[b]-shared[a], strings.Compare(a, b)) })
	for i, name := range names {
		if room -= len(name) + len(`"",`); room < 0 {
			return names[:i]
		}
	}
	return names
}

// readFilter accepts exactly the asked form. Without a filter, problem says
// why; if that is empty too, the answer had another form.
func readFilter(content string, hidden *placeholders, modules []string, types searchTypes, now time.Time) (lookIn string, filters map[string]string, problem string) {
	fields := exactLocalObject([]byte(withoutFence(content)), askFields...)
	if len(fields) != len(askFields) {
		return "", nil, ""
	}
	q := url.Values{}
	for name, raw := range fields {
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return "", nil, ""
		}
		if value = strings.TrimSpace(hidden.restore(value)); hidden != nil && strings.Contains(value, "[unknown name]") {
			return "", nil, "invented_name"
		}
		if name == "min_severity" {
			value = strings.ToUpper(value)
		}
		if value = readable(value, 300); value != "" && name != "look_in" {
			q.Set(name, value)
		}
	}
	known := types.alerts
	switch lookIn = localJSONString(fields["look_in"]); lookIn {
	case "alerts":
	case "events":
		known = types.events
	case "none":
		return "", nil, "not_a_search"
	default:
		return "", nil, ""
	}
	if _, found := known[q.Get("type")]; !found && q.Has("type") || q.Has("module") && !slices.Contains(modules, q.Get("module")) {
		return "", nil, "invented_name"
	}
	if lookIn == "events" {
		q.Del("module") // an event has the name of its source there, so the name of a module would hide them all
	}
	filter, err := core.ParseSearch(q, now, 1)
	if err != nil {
		return "", nil, "filter_rejected"
	}
	filters = map[string]string{}
	for name := range q {
		filters[name] = q.Get(name)
	}
	for name, at := range map[string]time.Time{"since": filter.Since, "until": filter.Until} {
		if !at.IsZero() {
			filters[name] = at.UTC().Format(time.RFC3339) // the same moment on every computer
		}
	}
	return lookIn, filters, ""
}

func askMessage(reason string, x *AlertExplainer) string {
	switch reason {
	case "question_length":
		return "Ask one question of 3 to 500 characters."
	case "secret_in_question":
		return "The question holds what looks like a password or a key. Nothing was sent. Ask without it."
	case "not_a_search":
		return "A search cannot answer this. Ask for alerts or events: who, what, when, from which address. To understand one alert, use 1sec alerts explain."
	case "invented_name", "filter_rejected":
		return "No usable answer: the model named something that does not exist here. Ask in other words, or search yourself with 1sec events search or 1sec alerts."
	}
	return explainMessage(reason, x)
}
