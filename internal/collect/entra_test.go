package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// The samples below follow the examples in the Microsoft Graph documentation
// (signIn and directoryAudit, v1.0). No live tenant was used.
func entraSignIn(change ...string) string {
	record := `{"id":"66ea54eb-6301-4ee5-be62-ff5a759b0100","createdDateTime":"2023-12-01T16:03:35Z","userDisplayName":"Test Contoso","userPrincipalName":"testaccount1@contoso.com","userId":"26be570a-ae82-4189-b4e2-a37c6808512d","appId":"de8bc8b5-d9f9-48b1-a8ad-b748da725064","appDisplayName":"Graph explorer","ipAddress":"131.107.159.37","clientAppUsed":"Browser","correlationId":"d79f5bee-5860-4832-928f-3133e22ae912","conditionalAccessStatus":"notApplied","isInteractive":true,"riskDetail":"none","riskLevelAggregated":"none","riskLevelDuringSignIn":"none","riskState":"none","riskEventTypes_v2":[],"resourceDisplayName":"Microsoft Graph","status":{"errorCode":0,"failureReason":null,"additionalDetails":null},"deviceDetail":{"deviceId":"","displayName":null,"operatingSystem":"Windows 10","browser":"Edge 80.0.361","isCompliant":null},"location":{"city":"Redmond","state":"Washington","countryOrRegion":"US","geoCoordinates":{"altitude":null,"latitude":47.68050003051758,"longitude":-122.12094116210938}}}`
	for i := 0; i < len(change); i += 2 {
		if !strings.Contains(record, change[i]) {
			panic(change[i])
		}
		record = strings.Replace(record, change[i], change[i+1], 1)
	}
	return record
}

func entraAudit(activity, targets string) string {
	return fmt.Sprintf(`{"id":"Directory_%[1]s","category":"UserManagement","correlationId":"c1","result":"success","resultReason":"","activityDisplayName":%[1]q,"activityDateTime":"2024-01-09T21:20:02.7215374Z","loggedByService":"Core Directory","initiatedBy":{"user":{"id":"a-1","displayName":"Audry Oliver","userPrincipalName":"audry@contoso.com","ipAddress":"203.0.113.7"},"app":null},"targetResources":%[2]s,"additionalDetails":[]}`, activity, targets)
}

const (
	entraBob      = `[{"id":"u-bob","displayName":null,"Type":"User","modifiedProperties":[],"userPrincipalName":"bob@contoso.com"}]`
	entraBobAdmin = `[{"id":"u-bob","displayName":null,"type":"User","userPrincipalName":"bob@contoso.com","modifiedProperties":[{"displayName":"Role.ObjectID","oldValue":null,"newValue":"\"r\""},{"displayName":"Role.DisplayName","oldValue":null,"newValue":"\"Global Administrator\""}]},{"id":"r","type":"Role"}]`
	entraBobNone  = `[{"id":"u-bob","type":"User","userPrincipalName":"bob@contoso.com","modifiedProperties":[{"displayName":"Role.DisplayName","oldValue":"\"Global Administrator\"","newValue":null}]}]`
	entraApp      = `[{"id":"sp-1","displayName":"Mail Helper","type":"ServicePrincipal","modifiedProperties":[{"displayName":"ConsentAction.Permissions","oldValue":null,"newValue":"\"[] => [[Id: x, ClientId: y, PrincipalId: z, ResourceId: q, ConsentType: Principal, Scope: Mail.Read offline_access, CreatedDateTime: , LastModifiedDateTime ]]; \""},{"displayName":"DelegatedPermissionGrant.Scope","newValue":"\"Mail.Read offline_access\""},{"displayName":"AppRole.Value","newValue":"\"RoleManagement.ReadWrite.Directory\""}]}]`
)

func entraEvents(t *testing.T, records ...string) (events []*core.SecurityEvent) {
	t.Helper()
	m := entraMapper{tag: "entra", tenant: "contoso.com"}
	for _, record := range records {
		var row entraRow
		if err := json.Unmarshal([]byte(record), &row); err != nil {
			t.Fatal(err)
		}
		if event := m.read(&row); event != nil {
			events = append(events, event)
		}
	}
	return events
}

func TestEntraSignIns(t *testing.T) {
	code := func(n string) []string { return []string{`"errorCode":0`, `"errorCode":` + n} }
	for name, tc := range map[string]struct {
		record, kind string
		want         map[string]any
	}{
		"worked": {entraSignIn(), "auth_success", map[string]any{"username": "testaccount1@contoso.com", "user_id": "26be570a-ae82-4189-b4e2-a37c6808512d",
			"country": "US", "latitude": 47.68050003051758, "provider": "entra", "tenant_id": "contoso.com", "client_app": "Browser", "risk_level": nil}},
		"wrong password":   {entraSignIn(code("50126")...), "auth_failure", map[string]any{"result_code": "50126"}},
		"no such account":  {entraSignIn(code("50034")...), "auth_failure", nil},
		"zeros for nobody": {entraSignIn(append(code("50034"), "26be570a-ae82-4189-b4e2-a37c6808512d", entraNobody)...), "auth_failure", map[string]any{"user_id": nil, "username": "testaccount1@contoso.com"}},
		"second factor":    {entraSignIn(append(code("500121"), `"additionalDetails":null`, `"additionalDetails":"MFA denied; user declined the authentication"`)...), "mfa_attempt", map[string]any{"success": "false", "reason": "MFA denied; user declined the authentication"}},
		"asks for a phone": {entraSignIn(code("50074")...), "auth_attempt", nil},
		"stay signed in":   {entraSignIn(code("50140")...), "auth_attempt", nil},
		"company rule":     {entraSignIn(code("53003")...), "auth_attempt", nil},
		"risky":            {entraSignIn(`"riskLevelDuringSignIn":"none"`, `"riskLevelDuringSignIn":"high"`), "auth_success", map[string]any{"risk_level": "high"}},
		"risk not shown":   {entraSignIn(`"riskLevelDuringSignIn":"none"`, `"riskLevelDuringSignIn":"hidden"`), "auth_success", map[string]any{"risk_level": nil}},
		"old mail":         {entraSignIn(`"Browser"`, `"IMAP4"`, `"isInteractive":true`, `"isInteractive":false`), "auth_success", map[string]any{"client_app": "IMAP4"}},
		"no place":         {entraSignIn(`"latitude":47.68050003051758`, `"latitude":null`), "auth_success", map[string]any{"latitude": nil}},
	} {
		events := entraEvents(t, tc.record)
		if len(events) != 1 || events[0].Type != tc.kind || !events[0].ObservationOnly || events[0].Source != "collector:entra" {
			t.Errorf("%s: %+v", name, events)
			continue
		}
		for key, want := range tc.want {
			if events[0].Details[key] != want {
				t.Errorf("%s: %s is %v, not %v", name, key, events[0].Details[key], want)
			}
		}
	}
	if e := entraEvents(t, entraSignIn())[0]; e.SourceIP != "131.107.159.37" || e.UserAgent != "Edge 80.0.361 Windows 10" {
		t.Error(e.SourceIP, e.UserAgent)
	}
	if e := entraEvents(t, entraSignIn(`"isInteractive":true`, `"isInteractive":false`)); len(e) != 0 {
		t.Error("a renewal by a program is not a sign-in of the person", e[0])
	}
	for _, counts := range [][]string{{`"errorCode":0`, `"errorCode":50126`}, {`"clientAppUsed"`, `"authenticationProtocol":"ropc","clientAppUsed"`}} {
		if e := entraEvents(t, entraSignIn(append(counts, `"isInteractive":true`, `"isInteractive":false`)...)); len(e) != 1 {
			t.Errorf("a program sent a password: %v", counts)
		}
	}
	if e := entraEvents(t, entraSignIn(`"clientAppUsed"`, `"authenticationProtocol":"deviceCode","clientAppUsed"`)); len(e) != 1 || e[0].Details["authentication_protocol"] != "deviceCode" {
		t.Error(e)
	}
	if e := entraEvents(t, entraSignIn(`"riskEventTypes_v2":[]`, `"riskEventTypes_v2":["leakedCredentials"]`)); len(e) != 1 || e[0].Type != "auth_success" || e[0].Details["warning"] != "leaked_password" {
		t.Error(e)
	}
	if e := entraEvents(t, entraSignIn(`"riskEventTypes_v2":[]`, `"riskEventTypes_v2":["unfamiliarFeatures","anomalousToken","attackerinTheMiddle"]`)); len(e) != 1 || e[0].Details["warning"] != "attacker_in_the_middle" {
		t.Error("the worst finding counts", e)
	}
	if e := entraEvents(t, entraSignIn(`"riskEventTypes_v2":[]`, `"riskEventTypes_v2":["anomalousToken"]`, `"errorCode":0`, `"errorCode":53003`)); len(e) != 1 || e[0].Details["warning"] != nil {
		t.Error("nobody got in", e)
	}
}

func TestEntraChanges(t *testing.T) {
	for activity, tc := range map[string]struct{ targets, kind, key, value string }{
		"User deleted security info":                   {entraBob, "user_updated", "mutation_type", "mfa_factor_removed"},
		"Admin deleted security info":                  {entraBob, "user_updated", "mutation_type", "mfa_factor_removed"},
		"User registered security info":                {entraBob, "user_updated", "mutation_type", "mfa_factor_added"},
		"Disable Strong Authentication":                {entraBob, "user_updated", "mutation_type", "mfa_factors_reset"},
		"Add user":                                     {entraBob, "user_created", "username", "bob@contoso.com"},
		"Delete user":                                  {entraBob, "user_updated", "mutation_type", "account_deleted"},
		"Disable account":                              {entraBob, "user_updated", "mutation_type", "account_disabled"},
		"Enable account":                               {entraBob, "user_updated", "mutation_type", "account_enabled"},
		"Reset password (by admin)":                    {entraBob, "password_reset", "actor_id", "a-1"},
		"Change password (self-service)":               {entraBob, "password_changed", "user_id", "u-bob"},
		"Update StsRefreshTokenValidFrom Timestamp":    {entraBob, "logout", "session_scope", "all"},
		"Suspicious activity reported":                 {entraBob, "provider_warning", "warning", "reported_by_person"},
		"Add member to role":                           {entraBobAdmin, "role_change", "new_role", "Global Administrator"},
		"Add eligible member to role":                  {entraBobAdmin, "role_change", "new_role", "Global Administrator"},
		"Remove member from role":                      {entraBobNone, "role_change", "old_role", "Global Administrator"},
		"Consent to application":                       {entraApp, "oauth_consent", "scopes", "Mail.Read offline_access"},
		"Add delegated permission grant":               {entraApp, "oauth_consent", "app_name", "Mail Helper"},
		"Add app role assignment to service principal": {entraApp, "role_change", "new_role", "RoleManagement.ReadWrite.Directory"},
		"Update application \u2013 Certificates and secrets management": {entraApp, "provider_warning", "warning", "api_token_created"},
		"Set domain authentication":                                     {`[{"id":"contoso.com","displayName":"contoso.com","type":"Other"}]`, "provider_warning", "warning", "identity_provider_added"},
		"Delete Conditional Access policy":                              {`[{"id":"p-1","displayName":"MFA for all","type":"Policy"}]`, "config_change", "resource", "p-1"},
	} {
		events := entraEvents(t, entraAudit(activity, tc.targets))
		if len(events) != 1 || events[0].Type != tc.kind || events[0].Details[tc.key] != tc.value || events[0].Severity != core.SeverityLow {
			t.Errorf("%s: %+v", activity, events)
		}
		failed := strings.Replace(entraAudit(activity, tc.targets), `"result":"success"`, `"result":"failure"`, 1)
		if events := entraEvents(t, failed); len(events) != 0 {
			t.Errorf("%s failed, so nothing changed: %+v", activity, events[0])
		}
	}
	for _, daily := range []string{"Update user", "Add member to group", "User started security info registration", "User reviewed security info", "GroupLifecyclePolicies_Get",
		"Add member to role completed (PIM activation)", "Add member to role requested (PIM activation)", "Change user license", "Update device", "Set user manager"} {
		if events := entraEvents(t, entraAudit(daily, entraBobAdmin)); len(events) != 0 {
			t.Errorf("%s: %+v", daily, events[0])
		}
	}
	// One change, two records.
	if e := entraEvents(t, entraAudit("Consent to application", entraApp), entraAudit("Add delegated permission grant", entraApp)); len(e) != 1 {
		t.Error("one consent must be one event", len(e))
	}
	domain := `[{"id":"contoso.com","displayName":"contoso.com"}]`
	if e := entraEvents(t, entraAudit("Set federation settings on domain", domain), entraAudit("Set domain authentication", domain)); len(e) != 1 {
		t.Error("one change of the domain must be one event", len(e))
	}
	pim := strings.Replace(entraAudit("Add member to role", entraBobAdmin), `"user":{"id":"a-1","displayName":"Audry Oliver","userPrincipalName":"audry@contoso.com","ipAddress":"203.0.113.7"},"app":null`, `"user":null,"app":{"displayName":"MS-PIM","servicePrincipalId":"s"}`, 1)
	if e := entraEvents(t, pim); len(e) != 0 {
		t.Error("switching on a role for some hours is daily work", e[0])
	}
}

func TestEntraExports(t *testing.T) {
	audit := entraAudit("User deleted security info", entraBob)
	azure := func(category, record string) string {
		return `{"time":"2024-01-09T21:20:02Z","resourceId":"/tenants/T1/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"` + category + `","tenantId":"T1","properties":` + record + `}`
	}
	kinds := func(events []*core.SecurityEvent) string {
		var list []string
		for _, e := range events {
			if e.Source != "collector:fixture" {
				t.Error(e.Source)
			}
			list = append(list, e.Type)
		}
		return strings.Join(list, " ")
	}
	wrong := entraSignIn(`"errorCode":0`, `"errorCode":50126`)
	for name, tc := range map[string]struct{ line, want string }{
		"one record":             {entraSignIn(), "auth_success"},
		"a list":                 {"[" + entraSignIn() + "," + audit + "]", "auth_success user_updated"},
		"a page of Graph":        {`{"@odata.context":"x","value":[` + entraSignIn() + `,` + audit + `]}`, "auth_success user_updated"},
		"Azure":                  {azure("SignInLogs", entraSignIn()), "auth_success"},
		"Azure, many":            {`{"records":[` + azure("SignInLogs", entraSignIn()) + "," + azure("AuditLogs", audit) + `]}`, "auth_success user_updated"},
		"Azure, a renewal":       {azure("NonInteractiveUserSignInLogs", entraSignIn(`"isInteractive":true,`, ``)), "audit_log"},
		"Azure, a guess":         {azure("NonInteractiveUserSignInLogs", strings.Replace(wrong, `"isInteractive":true`, `"isInteractive":false`, 1)), "auth_failure"},
		"Azure, an application":  {azure("ServicePrincipalSignInLogs", entraSignIn()), "audit_log"},
		"device code":            {azure("SignInLogs", entraSignIn(`"clientAppUsed"`, `"authenticationProtocol":"deviceCode","clientAppUsed"`)), "auth_success"},
		"daily work":             {azure("AuditLogs", entraAudit("Update user", entraBob)), "config_change"},
		"refused":                {azure("AuditLogs", strings.Replace(audit, `"result":"success"`, `"result":"failure"`, 1)), "audit_log"},
		"one consent, two lines": {"[" + entraAudit("Consent to application", entraApp) + "," + entraAudit("Add delegated permission grant", entraApp) + "]", "oauth_consent config_change"},
		"another log":            {`{"message":"x","userPrincipalName":"x"}`, "syslog_event"},
	} {
		if got := kinds(readLines(t, tc.line)); got != tc.want {
			t.Errorf("%s: %s", name, got)
		}
	}
	e := readLines(t, azure("AuditLogs", audit))[0]
	for key, want := range map[string]any{"tenant_id": "t1", "audit_record": true, "provider": "entra", "change_type": "User deleted security info", "resource": "bob@contoso.com",
		"user": "audry@contoso.com", "user_id": "u-bob", "mutation_type": "mfa_factor_removed"} {
		if e.Details[key] != want {
			t.Errorf("%s is %v, not %v", key, e.Details[key], want)
		}
	}
	if !e.ObservationOnly || e.SourceIP != "203.0.113.7" {
		t.Errorf("%+v", e)
	}
	// A role that PIM switches on for some hours stays in the record, without an alert.
	pim := strings.Replace(entraAudit("Add member to role", entraBobAdmin), `"app":null`, `"app":{"displayName":"MS-PIM","servicePrincipalId":"s"}`, 1)
	pim = strings.Replace(pim, `"user":{"id":"a-1","displayName":"Audry Oliver","userPrincipalName":"audry@contoso.com","ipAddress":"203.0.113.7"}`, `"user":null`, 1)
	if got := loudLines(t, azure("AuditLogs", pim)); len(got) != 0 {
		t.Error(got)
	}
	if e := readLines(t, azure("AuditLogs", pim))[0]; e.Type != "config_change" || e.Details["user"] != "MS-PIM" || !strings.Contains(fmt.Sprint(e.Details["new_value"]), "Global Administrator") {
		t.Errorf("%+v", e)
	}
	if got := loudLines(t, azure("AuditLogs", entraAudit("Add member to role in PIM completed (permanent)", entraBobAdmin))); strings.Join(got, ",") != "HIGH privilege_escalation" {
		t.Error("a role given for good through PIM", got)
	}
}

type fakeGraph struct {
	*httptest.Server
	mu      sync.Mutex
	pages   map[string][]string // by log: the answers, one after the other
	status  map[string]int
	queries []string
	signIns int
	most    time.Duration // the sign-in log of a longer time has pages without end
}

func newFakeGraph(t *testing.T) (*fakeGraph, func(dir string) *EntraCollector) {
	f := &fakeGraph{pages: map[string][]string{}, status: map[string]int{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path == "/contoso.com/oauth2/v2.0/token" {
			f.signIns++
			if r.FormValue("client_id") != "app" || r.FormValue("client_secret") != "s3cret" || r.FormValue("scope") != f.URL+"/.default" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3599}`))
			return
		}
		log := strings.TrimPrefix(r.URL.Path, "/v1.0/auditLogs/")
		f.queries = append(f.queries, log+" "+r.URL.Query().Get("$filter"))
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if code := f.status[log]; code != 0 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(code)
			return
		}
		if words := strings.Fields(r.URL.Query().Get("$filter")); f.most != 0 && log == "signIns" { // field ge time and field le time
			from, err1 := time.Parse(time.RFC3339, words[2])
			to, err2 := time.Parse(time.RFC3339, words[6])
			if err1 != nil || err2 != nil {
				t.Error(words)
			}
			if to.Sub(from) > f.most {
				_, _ = fmt.Fprintf(w, `{"@odata.nextLink":%q,"value":[]}`, f.URL+r.URL.String())
				return
			}
		}
		if len(f.pages[log]) == 0 {
			_, _ = w.Write([]byte(`{"value":[]}`))
			return
		}
		_, _ = w.Write([]byte(f.pages[log][0]))
		f.pages[log] = f.pages[log][1:]
	}))
	t.Cleanup(f.Close)
	t.Setenv("ENTRA_CLIENT_ID", "app")
	t.Setenv("ENTRA_CLIENT_SECRET", "s3cret")
	return f, func(dir string) *EntraCollector {
		c := NewEntraCollector("Contoso.com", "")
		c.login, c.graph = f.URL, f.URL
		c.useCheckpointDir(dir)
		if err := c.prepare(); err != nil {
			t.Fatal(err)
		}
		return c
	}
}

func readEntra(c *EntraCollector) (events []*core.SecurityEvent, state string) {
	state = c.poll(context.Background(), func(e *core.SecurityEvent) error { events = append(events, e); return nil }, zerolog.Nop())
	return events, state
}

func TestEntraPoller(t *testing.T) {
	f, start := newFakeGraph(t)
	dir := filepath.Join(t.TempDir(), "state")
	c := start(dir)
	second := entraSignIn(`"id":"66ea54eb`, `"id":"77ea54eb`, `16:03:35Z`, `16:03:30Z`)
	f.pages["signIns"] = []string{`{"@odata.nextLink":"` + f.URL + `/v1.0/auditLogs/signIns?$skiptoken=2","value":[` + entraSignIn() + `]}`, `{"value":[` + second + `]}`}
	f.pages["directoryAudits"] = []string{`{"value":[` + entraAudit("Add user", entraBob) + `]}`}
	events, state := readEntra(c)
	if state != "current" || len(events) != 3 || events[0].Details["entra_event_id"] != "77ea54eb-6301-4ee5-be62-ff5a759b0100" || events[2].Type != "user_created" {
		t.Fatal(state, len(events), events)
	}
	if f.signIns != 1 || !strings.Contains(f.queries[0], "createdDateTime ge ") || !strings.Contains(f.queries[2], "activityDateTime ge ") {
		t.Fatal(f.signIns, f.queries)
	}
	// The overlap brings them again, also after a restart.
	c = start(dir)
	f.pages["signIns"] = []string{`{"value":[` + entraSignIn() + `,` + second + `]}`}
	if events, state := readEntra(c); state != "current" || len(events) != 0 {
		t.Fatal(state, events)
	}
	data, err := os.ReadFile(c.stateFile)
	if err != nil || strings.Contains(string(data), "contoso") || strings.Contains(string(data), "s3cret") || strings.Contains(string(data), "tok") {
		t.Fatal("the state holds more than IDs", string(data), err)
	}
	// A time without the engine is read in parts.
	c.state.Cursor = time.Now().Add(-150 * time.Minute)
	for _, want := range []string{"catching_up", "catching_up", "current"} {
		if _, state := readEntra(c); state != want {
			t.Fatal(state, want)
		}
	}
	c.state.Cursor = time.Now().Add(-30 * 24 * time.Hour)
	if _, state := readEntra(c); state != "catching_up" || time.Since(c.state.Cursor) > entraMaxBehind {
		t.Fatal(state, c.state.Cursor)
	}
}

// The findings of Microsoft are an extra. They must not hold up the sign-ins,
// and a fault must not make them skip anything.
func TestEntraFindingsMayFail(t *testing.T) {
	f, start := newFakeGraph(t)
	const risks = "/v1.0/" + entraRisks
	c := start(t.TempDir())
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusNotFound} {
		f.status[risks] = code
		c.seen.Purge()
		c.state.Cursor, c.state.Risks, c.askRisks = time.Now().Add(-30*time.Minute), time.Time{}, time.Time{}
		place := c.state.Cursor
		f.pages["signIns"] = []string{`{"value":[` + entraSignIn() + `]}`}
		if events, state := readEntra(c); state != "current" || len(events) != 1 {
			t.Fatal("the sign-ins must come", code, state, events)
		}
		if !c.state.Cursor.After(place) || !c.state.Risks.Equal(place) || !time.Now().Before(c.askRisks) {
			t.Fatal(code, place, c.state.Cursor, c.state.Risks, c.askRisks)
		}
	}
	asked := len(f.queries)
	if _, state := readEntra(c); state != "current" || len(f.queries) != asked+2 {
		t.Fatal("asked again at once", state, f.queries[asked:])
	}
	delete(f.status, risks)
	c.askRisks = time.Time{}
	if _, state := readEntra(c); state != "current" || !c.state.Risks.Equal(c.state.Cursor) {
		t.Fatal(state, c.state.Risks, c.state.Cursor)
	}
}

func TestEntraManyRecords(t *testing.T) {
	f, start := newFakeGraph(t)
	c := start("")
	f.most = 40 * time.Minute
	f.pages["signIns"] = []string{`{"value":[` + entraSignIn() + `]}`}
	c.state.Cursor = time.Now().Add(-50 * time.Minute)
	place := c.state.Cursor
	if events, state := readEntra(c); state != "catching_up" || len(events) != 0 || !c.state.Cursor.Equal(place) {
		t.Fatal("the place must stay", state, events, c.state.Cursor.Sub(place))
	}
	if events, state := readEntra(c); state != "catching_up" || len(events) != 1 || !c.state.Cursor.After(place) {
		t.Fatal(state, events, c.state.Cursor.Sub(place))
	}
	state := ""
	for range 5 {
		if _, state = readEntra(c); state == "current" {
			break
		}
	}
	if state != "current" || c.span != 0 {
		t.Fatal(state, c.span)
	}
	// Also a minute holds too many: say so and go on.
	f.most = time.Second
	if _, state := readEntra(c); state != "partial_response" {
		t.Fatal(state)
	}
}

// A place without news is not written each minute.
func TestEntraAndOfficeWriteTheirPlaceSeldom(t *testing.T) {
	_, startEntra := newFakeGraph(t)
	f, startOffice := newFakeOffice(t)
	entra, office := startEntra(t.TempDir()), startOffice(t.TempDir())
	for name, c := range map[string]struct {
		file  string
		poll  func() string
		saved *time.Time
	}{
		"Entra ID":      {entra.stateFile, func() string { _, state := readEntra(entra); return state }, &entra.saved},
		"Microsoft 365": {office.stateFile, func() string { _, state := readOffice(office); return state }, &office.saved},
	} {
		written := func(what string, want bool) {
			t.Helper()
			if state := c.poll(); state != "current" {
				t.Fatal(name, what, state)
			}
			if _, err := os.Stat(c.file); (err == nil) != want {
				t.Errorf("%s, %s: %v", name, what, err)
			}
			_ = os.Remove(c.file)
		}
		written("the first time", true)
		written("nothing new", false)
		*c.saved = c.saved.Add(-pollSaveEvery)
		written("ten minutes later", true)
	}
	f.add("one", officeRecord("New-InboxRule", "a@corp.example", nil, "DeleteMessage", "True"))
	if users, _ := readOffice(office); len(users) != 1 {
		t.Fatal(users)
	}
	if _, err := os.Stat(office.stateFile); err != nil {
		t.Error("news must be written at once:", err)
	}
}

func TestEntraPollerFailures(t *testing.T) {
	f, start := newFakeGraph(t)
	c := start("")
	f.status["signIns"] = http.StatusForbidden
	f.pages["directoryAudits"] = []string{`{"value":[` + entraAudit("Add user", entraBob) + `]}`}
	if events, state := readEntra(c); state != "log_off" || len(events) != 1 {
		t.Fatal("without a licence the audit log still counts", state, events)
	}
	f.status["signIns"] = http.StatusTooManyRequests
	before := c.state.Cursor
	if _, state := readEntra(c); state != "rate_limited" || !c.state.Cursor.Equal(before) {
		t.Fatal(state)
	}
	asked := len(f.queries)
	if _, state := readEntra(c); state != "rate_limited" || len(f.queries) != asked {
		t.Fatal("it must wait as long as Microsoft asks", state)
	}
	c.notBefore = time.Time{}
	f.status["signIns"] = http.StatusInternalServerError
	if _, state := readEntra(c); state != "fetch_failed" {
		t.Fatal(state)
	}
	delete(f.status, "signIns")
	f.pages["signIns"] = []string{`{"@odata.nextLink":"https://evil.example/v1.0/auditLogs/signIns?x","value":[]}`}
	if _, state := readEntra(c); state != "fetch_failed" {
		t.Fatal("the token must not follow a link to another host", state)
	}
	f.pages["signIns"] = []string{`{"value":[{"id":5}]}`}
	if _, state := readEntra(c); state != "partial_response" {
		t.Fatal(state)
	}
	f.pages["signIns"] = []string{`{"value":[` + entraSignIn() + `]}`, `{"value":[` + entraSignIn() + `]}`}
	if state := c.poll(context.Background(), func(*core.SecurityEvent) error { return errors.New("bus") }, zerolog.Nop()); state != "publish_failed" {
		t.Fatal(state)
	}
	if events, state := readEntra(c); state != "current" || len(events) != 1 {
		t.Fatal("it must be read again", state, events)
	}
	for _, tenant := range []string{"", "common", "https://login.example/x", "a/b", "contoso.com?x"} {
		if NewEntraCollector(tenant, "").prepare() == nil {
			t.Errorf("%q must be refused", tenant)
		}
	}
	t.Setenv("ENTRA_CLIENT_SECRET", "")
	if NewEntraCollector("contoso.com", "").prepare() == nil {
		t.Error("the secret is missing")
	}
}
