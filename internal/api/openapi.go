package api

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const openAPIPath = "/api/v1/openapi.json"

// apiRoute describes one call for programs that use this API. query and body
// are lists of name:type, with text as the type when there is none and * for
// what is required. Who may call it comes from the code that decides it.
type apiRoute struct{ method, path, about, query, body string }

const searchQuery = "since until ip user module type min_severity text limit:integer before"

var apiRoutes = []apiRoute{
	{"GET", "/live", "Say that the process answers. Needs no key.", "", ""},
	{"GET", "/health", "Say if the engine is healthy. Needs no key.", "", ""},
	{"GET", openAPIPath, "This description.", "", ""},
	{"GET", "/api/v1/status", "State of the engine, its modules and its event bus.", "", ""},
	{"GET", "/api/v1/modules", "Modules with their settings, event counts and activity.", "", ""},
	{"GET", "/api/v1/config", "The configuration in use, without secrets.", "", ""},
	{"POST", "/api/v1/config/reload", "Read the configuration file again. Most changes need a restart of the engine.", "", ""},
	{"POST", "/api/v1/shutdown", "Stop the engine.", "", ""},
	{"GET", "/api/v1/logs", "The newest lines of the engine log.", "limit:integer", ""},
	{"GET", "/api/v1/live", "The picture that a hosted dashboard shows, if it is switched on.", "", ""},
	{"GET", "/api/v1/ui-access", "What this key may do in the dashboard.", "", ""},
	{"GET", "/api/v1/metrics", "Counters as JSON.", "", ""},
	{"GET", prometheusPath, "Counters as text for Prometheus.", "", ""},

	{"GET", "/api/v1/alerts", "List alerts, the newest first. With any filter except limit and min_severity, the answer also says how much was searched.", searchQuery, ""},
	{"GET", "/api/v1/alerts/{id}", "One alert.", "", ""},
	{"PATCH", "/api/v1/alerts/{id}", "Change the status of an alert: OPEN, ACKNOWLEDGED, RESOLVED or FALSE_POSITIVE.", "", "status* note"},
	{"DELETE", "/api/v1/alerts/{id}", "Delete an alert.", "", ""},
	{"POST", "/api/v1/alerts/{id}/explain", "Ask the connected AI model what an alert means. It changes nothing.", "", "show_prompt:boolean"},
	{"POST", "/api/v1/alerts/clear", "Delete all alerts.", "", ""},
	{"GET", "/api/v1/alerts/reviews", "Who changed the status of an alert, and why.", "limit:integer", ""},
	{"GET", exceptionsPath, "Exceptions that keep alerts quiet. With like, a proposal for one alert.", "like", ""},
	{"POST", exceptionsPath, "Keep alerts like this one quiet for a while.", "", "alert_id* reason* author match:strings range for include_critical:boolean accept_risk:boolean"},
	{"DELETE", exceptionsPath + "/{id}", "End an exception.", "", ""},
	{"POST", askPath, "Let the connected AI model turn a question into a search filter. It does not search.", "", "question* show_prompt:boolean"},
	{"GET", incidentsPath, "Incidents: attack chains with all that belongs to them.", "state limit:integer", ""},
	{"GET", incidentsPath + "/{id}", "One incident.", "", ""},
	{"POST", incidentsPath + "/{id}/close", "Close an incident.", "", "note"},
	{"POST", incidentsPath + "/{id}/reopen", "Open an incident again.", "", "note"},
	{"POST", incidentsPath + "/{id}/explain", "Ask the connected AI model what an incident means. It changes nothing.", "", "show_prompt:boolean"},
	{"POST", incidentsPath + "/{id}/assign", "Give an incident to a person. An empty owner means nobody.", "", "owner* note"},
	{"GET", "/api/v1/people", "Risk score of each person, the highest first.", "limit:integer", ""},
	{"GET", "/api/v1/computers", "Risk score of each computer, the highest first.", "limit:integer", ""},
	{"GET", "/api/v1/threats", "State of the threat lists and the newest matches.", "", ""},
	{"GET", "/api/v1/correlator", "State of the attack chains.", "", ""},
	{"GET", "/api/v1/apis", "Routes of your own application, as seen in the traffic.", "", ""},

	{"GET", "/api/v1/events", "Search the stored events, the newest first. Values that look like credentials are hidden.", searchQuery, ""},
	{"POST", "/api/v1/events", "Send one event. See /api/v1/event-schemas for the types and their details.", "", "type* module severity summary source_ip dest_ip details:object id timestamp"},
	{"POST", linesPath, "Send log lines as plain text or JSON, at most 1 MiB.", "format", "-"},
	{"GET", "/api/v1/event-schemas", "Event types with their details.", "category", ""},
	{"POST", chatCheckPath, "Check a prompt or an answer of a chat model. Send text or messages.", "", "direction* text messages:objects request_id session_id user_id tenant_id source_ip target model app team key_name if_unchecked"},
	{"POST", liteLLMPath, "The same check in the form that LiteLLM sends.", "", "texts:strings images:array input_type litellm_call_id litellm_trace_id model structured_messages:objects tool_calls:objects request_data:object"},
	{"POST", "/api/v1/passwords/check", "Look up the SHA-1 hash of a password in your list of leaked ones.", "", "hash*"},
	{"GET", "/api/v1/agents", "AI agents that were seen, with their sessions.", "agent session", ""},
	{"POST", agentCallPath, "Ask if an AI agent may make this tool call.", "", "agent* via* tool* session subagent assistant arguments:object shortened:strings folder enforced:boolean can_ask:boolean refused missed:integer"},
	{"POST", "/api/v1/agents/pause", "Refuse the calls of an agent or of one session for some minutes.", "", "agent* session minutes:integer reason"},
	{"POST", "/api/v1/agents/resume", "End a pause.", "", "agent* session"},
	{"GET", "/api/v1/devices", "Devices on your network, as the events showed them.", "device limit:integer", ""},
	{"POST", "/api/v1/devices/accept", "A new partner of a device is normal from now on.", "", "device* partner"},
	{"POST", "/api/v1/devices/forget", "A learned partner of a device is new again.", "", "device* partner"},
	{"GET", "/api/v1/access/holds", "Workloads that the gateway policy holds back.", "", ""},
	{"POST", "/api/v1/access/holds", "Pause or release a workload. operation is pause or release.", "", "name* revision* operation*"},
	{"POST", "/api/v1/access/check", "Ask if a person may manage a device now.", "", "source_ip* operator* target* action* identity_verified:boolean"},

	{"GET", "/api/v1/enforce/status", "State of the automatic response.", "", ""},
	{"GET", "/api/v1/enforce/config", "Settings of the automatic response.", "", ""},
	{"POST", "/api/v1/enforce/config", "Change the trial mode and the approvals until the next start.", "", "dry_run:boolean auto_approve_above require_approval:strings"},
	{"POST", "/api/v1/enforce/dry-run/{mode}", "Switch the trial mode on or off. mode is on or off. Off means real blocks.", "", ""},
	{"GET", "/api/v1/enforce/policies", "Policies of the automatic response.", "", ""},
	{"POST", "/api/v1/enforce/policies/{module}/{action}", "Switch a policy on or off. action is enable or disable.", "", ""},
	{"POST", "/api/v1/enforce/test/{module}", "Run the policy of a module on a made-up alert, always as a trial.", "severity", ""},
	{"GET", "/api/v1/enforce/history", "What the automatic response did.", "limit:integer module", ""},
	{"POST", "/api/v1/enforce/rollback/{id}", "Take an action back. id is the record, or a blocked address or range.", "", ""},
	{"POST", blockPath, "Block an address, or an IPv4 range, at widest a /16. duration is a time such as 24h.", "", "target* duration"},
	{"GET", blockListPath, "Blocked addresses, one on each line, for a firewall. A firewall can send its key as a password.", "", ""},
	{"GET", "/api/v1/enforce/approvals/pending", "Actions that wait for a yes.", "", ""},
	{"GET", "/api/v1/enforce/approvals/history", "Actions that were approved or rejected.", "limit:integer", ""},
	{"GET", "/api/v1/enforce/approvals/stats", "Counts of approvals.", "", ""},
	{"POST", "/api/v1/enforce/approve/{id}", "Approve a waiting action.", "", ""},
	{"POST", "/api/v1/enforce/reject/{id}", "Reject a waiting action.", "", ""},
	{"GET", "/api/v1/enforce/batching/stats", "Counts of alerts that were answered together.", "", ""},
	{"GET", "/api/v1/enforce/escalations/stats", "Alerts that nobody answered in time.", "", ""},
	{"GET", "/api/v1/escalation/status", "The same as /api/v1/enforce/escalations/stats.", "", ""},
	{"GET", "/api/v1/enforce/chains", "Chains of actions.", "", ""},
	{"GET", "/api/v1/enforce/chains/records", "Chains of actions that ran.", "limit:integer", ""},
	{"GET", "/api/v1/enforce/webhooks/stats", "Counts of sent webhooks.", "", ""},
	{"GET", "/api/v1/enforce/webhooks/dead-letters", "Webhooks that could not be delivered.", "limit:integer", ""},
	{"POST", "/api/v1/enforce/webhooks/retry/{id}", "Send a webhook again.", "", ""},

	{"GET", "/api/v1/sensors", "Programs that may send events. With coverage=signals and sensor, one of them in detail.", "coverage sensor", ""},
	{"POST", "/api/v1/sensors", "Add a sensor. The answer holds its key once.", "", "id* host_id* scopes*:objects expected_signals:objects allow_local_response:boolean expires_at*"},
	{"POST", "/api/v1/sensors/{id}/rotate", "Give a sensor a new key.", "", ""},
	{"POST", "/api/v1/sensors/{id}/revoke", "End the key of a sensor.", "", ""},
	{"GET", "/api/v1/operators/me", "Who this key belongs to, and what it may do.", "", ""},
	{"GET", "/api/v1/operators", "People with a key of their own.", "", ""},
	{"POST", "/api/v1/operators", "Add an operator. The answer holds the key once.", "", "id* role* expires_at*"},
	{"PATCH", "/api/v1/operators/{id}", "Change the role of an operator.", "", "role*"},
	{"POST", "/api/v1/operators/{id}/rotate", "Give an operator a new key.", "", "expires_at"},
	{"POST", "/api/v1/operators/{id}/revoke", "End the key of an operator.", "", ""},
	{"GET", "/api/v1/audit/status", "State of the record of changes.", "", ""},
	{"GET", "/api/v1/archive/status", "State of the event archive.", "", ""},
	{"GET", "/api/v1/rust", "State of the optional Rust program.", "", ""},
	{"GET", "/api/v1/token-vault/status", "State of the connection to the Auth0 Token Vault.", "", ""},
	{"POST", "/api/v1/token-vault/exchange", "Exchange a token for that of a connected service.", "", "subject_token* connection* subject_token_type login_hint"},

	{"GET", exposurePath, "Summary of the software inventory and its known weaknesses.", "", ""},
	{"GET", exposurePath + "/findings", "Known weaknesses in the inventory.", "status severity asset group q review sort exploited:boolean desc:boolean limit:integer offset:integer", ""},
	{"GET", exposurePath + "/components", "Software in the inventory.", "status severity asset group q review sort exploited:boolean desc:boolean limit:integer offset:integer", ""},
	{"POST", exposurePath + "/inventory", "Import the software list of one asset.", "", "asset* format* document*:object observed_at* complete:boolean label os os_version tenant"},
	{"POST", exposurePath + "/advisories", "Import a list of known weaknesses.", "", "feed* snapshot*:object"},
	{"POST", exposurePath + "/decisions", "Acknowledge, snooze or reopen a finding.", "", "id* revision* state* reason expires_at"},
	{"GET", exposurePath + "/explain", "Say if an AI model may explain findings for this operator.", "", ""},
	{"POST", exposurePath + "/explain", "Ask that model about one finding. Send the epoch from GET in the header If-Match.", "", "id* revision*"},
}

// handleOpenAPI handles GET /api/v1/openapi.json.
func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, describeAPI())
}

type object = map[string]any

var pathPart = regexp.MustCompile(`\{(\w+)\}`)

// describeAPI makes an OpenAPI 3.1 document. It names every call with its
// parameters and body. It does not describe the fields of the answers.
func describeAPI() object {
	paths := map[string]object{}
	for _, route := range apiRoutes {
		if paths[route.path] == nil {
			paths[route.path] = object{}
		}
		paths[route.path][strings.ToLower(route.method)] = route.describe()
	}
	return object{
		"openapi": "3.1.0",
		"info": object{"title": "1-SEC engine API", "version": core.Version,
			"description": "The API of one engine. Names of calls, parameters and bodies are complete. The fields of the answers are not described here. Errors have the fields error, code and status."},
		"servers":  []object{{"url": "/"}},
		"security": []object{{"bearer": []string{}}, {"header": []string{}}},
		"paths":    paths,
		"components": object{
			"securitySchemes": object{
				"bearer": object{"type": "http", "scheme": "bearer", "description": "An API key, or the key of a named operator or a sensor."},
				"header": object{"type": "apiKey", "in": "header", "name": "X-API-Key"},
			},
			"schemas": object{"Error": object{"type": "object", "required": []string{"error"},
				"properties": object{"error": object{"type": "string"}, "code": object{"type": "string"}, "status": object{"type": "integer"}}}},
		},
	}
}

func (route apiRoute) describe() object {
	answer := "application/json"
	if route.path == prometheusPath || route.path == blockListPath {
		answer = "text/plain"
	}
	failed := object{"description": "The call failed.", "content": object{"application/json": object{"schema": object{"$ref": "#/components/schemas/Error"}}}}
	out := object{
		"operationId": strings.ToLower(route.method) + strings.NewReplacer("/api/v1/", "_", "/live", "_probe_live", "/health", "_probe_health", "{", "", "}", "", "/", "_", "-", "_", ".", "_").Replace(route.path),
		"summary":     route.about,
		"responses":   object{"2XX": object{"description": "The call worked.", "content": object{answer: object{}}}, "default": failed},
	}
	if route.path == "/api/v1/access/check" { // a no is an answer too
		out["responses"].(object)["403"] = object{"description": "The policy says no and gives a reason, or this key may not ask.", "content": object{"application/json": object{}}}
	}
	example := pathPart.ReplaceAllString(route.path, "x")
	switch permission, known := requiredPermission(example, route.method); {
	case known:
		key := "a read-only key is enough"
		if isMutatingPath(example, route.method) {
			key = "a read-only key is not enough"
		}
		out["description"] = "A named operator needs the permission " + string(permission) + ". Without named operators, " + key + "."
		out["x-1sec-permission"] = permission
	case route.path == "/live" || route.path == "/health":
		out["security"] = []object{}
	}

	var parameters []object
	for _, part := range pathPart.FindAllStringSubmatch(route.path, -1) {
		parameters = append(parameters, object{"name": part[1], "in": "path", "required": true, "schema": object{"type": "string"}})
	}
	names, types, _ := fieldList(route.query)
	for _, name := range names {
		parameters = append(parameters, object{"name": name, "in": "query", "schema": types[name]})
	}
	if parameters != nil {
		out["parameters"] = parameters
	}
	switch names, types, required := fieldList(route.body); {
	case route.body == "-":
		out["requestBody"] = object{"required": true, "content": object{"text/plain": object{}, "application/json": object{}}}
	case len(names) > 0:
		schema := object{"type": "object", "properties": types}
		if len(required) > 0 {
			schema["required"] = required
		}
		out["requestBody"] = object{"required": len(required) > 0, "content": object{"application/json": object{"schema": schema}}}
	}
	return out
}

// fieldList reads "name* other:integer".
func fieldList(text string) (names []string, types map[string]object, required []string) {
	types = map[string]object{}
	for _, field := range strings.Fields(text) {
		name, kind, _ := strings.Cut(field, ":")
		name, must := strings.CutSuffix(name, "*")
		if must {
			required = append(required, name)
		}
		switch kind {
		case "":
			types[name] = object{"type": "string"}
		case "strings", "objects":
			types[name] = object{"type": "array", "items": object{"type": strings.TrimSuffix(kind, "s")}}
		default:
			types[name] = object{"type": kind}
		}
		names = append(names, name)
	}
	slices.Sort(required)
	return names, types, required
}
