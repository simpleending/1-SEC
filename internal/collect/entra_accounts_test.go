package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	entraAnaID   = "87d349ed-44d7-43e1-9a83-5f2406dee5bd"
	entraBossID  = "ace08ec9-aa11-4ada-9145-addf0398233e"
	entraGuestID = "6f87972e-2e7e-4b49-9980-eb3888bdcfe1"
	entraGroupID = "02bd9fd6-8f93-4758-87c3-1fb73740a315"
)

// graphPages answers by path, in the form of Microsoft's examples.
func graphPages(t *testing.T, pages map[string]string) (*httptest.Server, *[]string, *EntraCollector) {
	changes := new([]string)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/contoso.com/oauth2/v2.0/token" {
			_, _ = io.WriteString(w, `{"access_token":"tok-`+r.FormValue("client_id")+`","expires_in":3599}`)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			body, _ := io.ReadAll(r.Body)
			*changes = append(*changes, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type")+" "+string(body)))
		}
		for _, key := range []string{r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1.0/") + "?" + r.URL.RawQuery, r.Method + " " + strings.TrimPrefix(r.URL.Path, "/v1.0/")} {
			if page, ok := pages[key]; ok {
				_, _ = io.WriteString(w, strings.ReplaceAll(page, "HOST", "http://"+r.Host))
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}`)
	}))
	t.Cleanup(s.Close)
	t.Setenv("ENTRA_CLIENT_ID", "reader")
	t.Setenv("ENTRA_CLIENT_SECRET", "r")
	c := NewEntraCollector("Contoso.com", "")
	c.login, c.graph = s.URL, s.URL
	if err := c.useApp("ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"); err != nil {
		t.Fatal(err)
	}
	return s, changes, c
}

func TestEntraAccounts(t *testing.T) {
	ago := func(days int) string { return time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339) }
	user := func(id, name, kind, created, password, activity string) string {
		return fmt.Sprintf(`{"id":%q,"userPrincipalName":%q,"mail":null,"accountEnabled":true,"userType":%q,"createdDateTime":%q,"lastPasswordChangeDateTime":%q%s}`, id, name, kind, created, password, activity)
	}
	pages := map[string]string{
		"GET users": `{"@odata.nextLink":"HOST/v1.0/users?$skiptoken=2","value":[` +
			user(entraAnaID, "ana@contoso.com", "Member", ago(900), ago(500), `,"signInActivity":{"lastSuccessfulSignInDateTime":"`+ago(1)+`","lastSignInDateTime":"`+ago(1)+`"}`) + `,` +
			user(entraBossID, "boss@contoso.com", "Member", "2019-01-01T00:00:00Z", ago(40), `,"signInActivity":{"lastSuccessfulSignInDateTime":null,"lastSignInDateTime":"`+ago(200)+`"}`) + `]}`,
		"GET users?$skiptoken=2": `{"value":[` +
			user(entraGuestID, "kim_fabrikam.com#EXT#@contoso.com", "Guest", ago(200), ago(200), "") + `,` +
			user("11111111-2222-3333-4444-555555555555", "old@contoso.com", "Member", "2019-01-01T00:00:00Z", ago(40), "") + `]}`,
		"GET reports/authenticationMethods/userRegistrationDetails": `{"value":[{"id":"` + entraAnaID + `","userPrincipalName":"ana@contoso.com","isMfaRegistered":false},
			{"id":"` + entraBossID + `","isMfaRegistered":true},{"id":"` + entraGuestID + `","isMfaRegistered":false}]}`,
		"GET roleManagement/directory/roleDefinitions": `{"value":[{"id":"62e90394-69f5-4237-9190-012177145e10","displayName":"Global Administrator"},{"id":"f2ef992c-3afb-46b9-b7cf-a126ee74c451","displayName":"Global Reader"}]}`,
		"GET roleManagement/directory/roleAssignments": `{"value":[
			{"id":"1","principalId":"` + entraGroupID + `","directoryScopeId":"/","roleDefinitionId":"62e90394-69f5-4237-9190-012177145e10","principal":{"@odata.type":"#microsoft.graph.group","id":"` + entraGroupID + `"}},
			{"id":"2","principalId":"sp-1","directoryScopeId":"/","roleDefinitionId":"62e90394-69f5-4237-9190-012177145e10","principal":{"@odata.type":"#microsoft.graph.servicePrincipal","appId":"app-1"}},
			{"id":"3","principalId":"` + entraAnaID + `","directoryScopeId":"/","roleDefinitionId":"f2ef992c-3afb-46b9-b7cf-a126ee74c451","principal":{"@odata.type":"#microsoft.graph.user"}}]}`,
		"GET groups/" + entraGroupID + "/transitiveMembers": `{"value":[{"@odata.type":"#microsoft.graph.user","id":"` + entraBossID + `"}]}`,
		"GET applications": `{"value":[
			{"id":"o1","appId":"app-1","displayName":"backup","createdDateTime":"2020-01-01T00:00:00Z","passwordCredentials":[{"startDateTime":"` + ago(800) + `","endDateTime":"` + ago(-10) + `"}],"keyCredentials":[]},
			{"id":"o2","appId":"app-2","displayName":"old page","createdDateTime":"2020-01-01T00:00:00Z","passwordCredentials":[{"startDateTime":"` + ago(800) + `","endDateTime":"` + ago(10) + `"}],"keyCredentials":[]},
			{"id":"o3","appId":"app-3","displayName":"only sign-in","createdDateTime":"2020-01-01T00:00:00Z","passwordCredentials":[],"keyCredentials":[]}]}`,
	}
	_, _, c := graphPages(t, pages)
	list, notes, err := c.accounts(context.Background())
	if err != nil || len(list) != 5 {
		t.Fatalf("%+v %v %v", list, notes, err)
	}
	if list[2].SecondFactor != nil || list[2].PasswordChanged != nil || list[3].Used != nil || list[3].Admin == nil || *list[3].Admin {
		t.Fatalf("a guest has its password at home, and Microsoft noted no sign-ins before December 2023: %+v", list)
	}
	told := strings.Join(notes, "\n")
	if !strings.Contains(told, "30 days: backup") || !strings.Contains(told, "run out: old page") || strings.Contains(told, "unknown") {
		t.Fatal(told)
	}
	want := `app backup: administrator key_older_than_a_year
ana@contoso.com: no_second_factor password_older_than_a_year
boss@contoso.com: administrator unused_90_days
kim_fabrikam.com#EXT#@contoso.com: never_used
old@contoso.com: `
	if got := asked(t, list); got != want {
		t.Fatalf("%s\nwant\n%s", got, want)
	}

	// Without a licence and without more rights, only the names stay.
	pages["GET users?$top=500&$select=id,userPrincipalName,mail,accountEnabled,userType,createdDateTime,lastPasswordChangeDateTime"] = pages["GET users?$skiptoken=2"]
	for _, gone := range []string{"GET users", "GET reports/authenticationMethods/userRegistrationDetails", "GET groups/" + entraGroupID + "/transitiveMembers", "GET applications"} {
		delete(pages, gone)
	}
	list, notes, err = c.accounts(context.Background())
	if told = strings.Join(notes, "\n"); err != nil || len(list) != 2 || list[0].Used != nil || list[0].Admin != nil || list[0].SecondFactor != nil ||
		strings.Count(told, "Authorization_RequestDenied") != 3 || !strings.Contains(told, "GroupMember.ReadBasic.All") {
		t.Fatalf("%+v\n%s\n%v", list, told, err)
	}
	pages["GET users"] = `{"@odata.nextLink":"https://evil.example/v1.0/users","value":[]}`
	if _, _, err = c.accounts(context.Background()); err == nil {
		t.Fatal("the token must not follow a link to another host")
	}
	delete(pages, "GET users")
	delete(pages, "GET users?$top=500&$select=id,userPrincipalName,mail,accountEnabled,userType,createdDateTime,lastPasswordChangeDateTime")
	if _, _, err = c.accounts(context.Background()); err == nil || !strings.Contains(err.Error(), "User.Read.All") {
		t.Fatal(err)
	}
}

func TestEntraActions(t *testing.T) {
	person := func(id, kind, enabled, synced string) string {
		return `{"id":"` + id + `","userPrincipalName":"ana@contoso.com","mail":"ana@contoso.example","accountEnabled":` + enabled + `,"userType":"` + kind + `","onPremisesSyncEnabled":` + synced + `}`
	}
	pages := map[string]string{
		"GET users/" + entraAnaID:                            person(entraAnaID, "Member", "true", "true"),
		"GET users/" + entraGuestID:                          person(entraGuestID, "Guest", "false", "null"),
		"GET users/" + entraBossID:                           person(entraAnaID, "Member", "true", "null"), // an answer about somebody else
		"POST users/" + entraAnaID + "/revokeSignInSessions": `{"value":true}`,
		"PATCH users/" + entraAnaID:                          "",
	}
	s, changes, reader := graphPages(t, pages)
	for _, id := range []string{"", "reader"} {
		t.Setenv("ENTRA_WRITE_CLIENT_ID", id)
		t.Setenv("ENTRA_WRITE_CLIENT_SECRET", "s3cret")
		if _, err := newEntraActions("contoso.com"); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Error(id, err)
		}
	}
	t.Setenv("ENTRA_WRITE_CLIENT_ID", "writer")
	p, err := core.IdentityProviderTypes["entra"](" Contoso.com ")
	if err != nil {
		t.Fatal(err)
	}
	p.(*entraActions).login, p.(*entraActions).graph = s.URL, s.URL
	if p.Tenant() != reader.mapper.tenant {
		t.Fatal("an event and an action must name the tenant in the same way", p.Tenant())
	}
	ctx := context.Background()
	if self, err := p.Self(ctx); err != nil || self != "writer" {
		t.Fatal(self, err)
	}
	if names, err := p.User(ctx, entraAnaID); err != nil || !slices.Equal(names, []string{"ana@contoso.com", "ana@contoso.example"}) {
		t.Fatal(names, err)
	}
	if done, err := p.Act(ctx, core.ActionEndSessions, entraAnaID); err != nil || !strings.Contains(done, "minutes") {
		t.Fatal(done, err)
	}
	if done, err := p.Act(ctx, core.ActionSuspendUser, entraAnaID); err != nil || !strings.Contains(done, "own directory") {
		t.Fatal(done, err)
	}
	want := []string{"POST /v1.0/users/" + entraAnaID + "/revokeSignInSessions", "PATCH /v1.0/users/" + entraAnaID + ` application/json {"accountEnabled":false}`}
	if !slices.Equal(*changes, want) {
		t.Fatalf("%q", *changes)
	}
	if done, err := p.Act(ctx, core.ActionSuspendUser, entraGuestID); err != nil || !strings.Contains(done, "already") {
		t.Fatal(done, err)
	}
	for _, try := range []struct {
		action core.ActionType
		id     string
	}{{core.ActionEndSessions, entraGuestID}, {core.ActionRequireNewPassword, entraAnaID}, {core.ActionSuspendUser, entraBossID}, {core.ActionSuspendUser, "ana@contoso.com"}, {core.ActionSuspendUser, "../groups/1"}, {core.ActionSuspendUser, ""}} {
		if done, err := p.Act(ctx, try.action, try.id); err == nil {
			t.Errorf("%v must be refused, not %q", try, done)
		}
	}
	if len(*changes) != 2 {
		t.Fatalf("%q", *changes)
	}
	delete(pages, "PATCH users/"+entraAnaID)
	if _, err := p.Act(ctx, core.ActionSuspendUser, entraAnaID); err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Fatal(err)
	}
}

func TestEntraFindings(t *testing.T) {
	// The example of https://learn.microsoft.com/en-us/graph/api/riskdetection-get
	finding := func(kind, state string) string {
		return `{"id":"6a5874ca-abcd-9d82-5ad39bd71600","requestId":"6a5874ca-abcd-9d82-5ad39bd71600","correlationId":"abcd74ca-9823-4b1c-9d82-5ad39bd71600",
			"riskEventType":"` + kind + `","riskState":"` + state + `","riskLevel":"high","riskDetail":"none","source":"activeDirectory","detectionTimingType":"offline","activity":"signin",
			"tokenIssuerType":"AzureAD","ipAddress":"203.0.113.9","activityDateTime":"2026-12-31T05:13:57Z","detectedDateTime":"2026-12-31T05:20:57Z","lastUpdatedDateTime":"2026-12-31T05:20:57Z",
			"userId":"` + entraAnaID + `","userDisplayName":"Ana","userPrincipalName":"ana@contoso.com","additionalInfo":"[]","location":{"city":"Seattle","countryOrRegion":"US"}}`
	}
	f, start := newFakeGraph(t)
	const log = "/v1.0/" + entraRisks
	c := start("")
	for _, try := range []struct{ kind, state, want string }{
		{"attackerinTheMiddle", "atRisk", "attacker_in_the_middle"}, {"anomalousToken", "atRisk", "stolen_token"}, {"leakedCredentials", "atRisk", "leaked_password"},
		{"unlikelyTravel", "atRisk", ""}, {"anomalousToken", "dismissed", ""}, {"attackerinTheMiddle", "remediated", ""},
	} {
		c.seen.Purge()
		f.pages[log] = []string{`{"value":[` + finding(try.kind, try.state) + `]}`}
		events, state := readEntra(c)
		if state != "current" || (len(events) == 1) != (try.want != "") {
			t.Fatal(try, state, events)
		}
		if len(events) == 1 {
			d := events[0].Details
			if events[0].Type != "provider_warning" || d["warning"] != try.want || d["username"] != "ana@contoso.com" || d["country"] != "US" || d["risk_level"] != "high" || events[0].SourceIP != "203.0.113.9" || d["event_time"] != "2026-12-31T05:20:57Z" {
				t.Fatal(try, events[0])
			}
			if d["provider_mark"] == nil || d["provider_actor_mark"] != nil {
				t.Fatal("an action needs the mark of the reader", d)
			}
		}
	}
	// Without the right, the other logs go on and it asks again only after an hour.
	f.status[log] = http.StatusForbidden
	asked := func() (n int) {
		for _, q := range f.queries {
			if strings.HasPrefix(q, log) {
				n++
			}
		}
		return n
	}
	before := asked()
	for range 3 {
		if _, state := readEntra(c); state != "current" {
			t.Fatal(state)
		}
	}
	if asked() != before+1 {
		t.Fatal(asked(), before)
	}
}

func TestEntraMarksOnlyPeople(t *testing.T) {
	c := NewEntraCollector("contoso.com", "")
	mustUnmarshal := func(t *testing.T, text string, row *entraRow) {
		t.Helper()
		if err := json.Unmarshal([]byte(text), row); err != nil {
			t.Fatal(err)
		}
	}
	app := `"initiatedBy":{"app":{"appId":"` + entraBossID + `","servicePrincipalId":"` + entraGroupID + `","displayName":"tool"}}`
	for name, try := range map[string]struct {
		row         entraRow
		user, actor bool
	}{
		"sign-in": {entraRow{ID: "1", Created: time.Now(), User: entraAnaID, Name: "ana@contoso.com"}, true, false},
		"no ID":   {entraRow{ID: "1", Created: time.Now(), User: "ana", Name: "ana@contoso.com"}, false, false},
	} {
		try.row.Finding, try.row.Detected = "anomalousToken", time.Now()
		event := c.mapper.read(&try.row)
		if event == nil {
			t.Fatal(name)
		}
		markEntra(event, &try.row)
		if (event.Details["provider_mark"] != nil) != try.user || (event.Details["provider_actor_mark"] != nil) != try.actor {
			t.Error(name, event.Details)
		}
	}
	for text, want := range map[string][2]bool{
		`"initiatedBy":{"user":{"id":"` + entraBossID + `","userPrincipalName":"boss@contoso.com"}}`: {true, true},
		app: {true, false},
	} {
		row := entraRow{}
		mustUnmarshal(t, `{"id":"1","activityDisplayName":"Disable account","activityDateTime":"2026-12-31T05:13:57Z","result":"success",`+text+`,"targetResources":[{"id":"`+entraAnaID+`","type":"User","userPrincipalName":"ana@contoso.com"}]}`, &row)
		event := c.mapper.read(&row)
		if event == nil {
			t.Fatal(text)
		}
		markEntra(event, &row)
		if (event.Details["provider_mark"] != nil) != want[0] || (event.Details["provider_actor_mark"] != nil) != want[1] {
			t.Error(text, event.Details)
		}
	}
	// A new secret that an app made for itself is not about a person.
	row := entraRow{}
	mustUnmarshal(t, `{"id":"1","activityDisplayName":"Add service principal credentials","activityDateTime":"2026-12-31T05:13:57Z","result":"success",`+app+`,"targetResources":[{"id":"x","type":"ServicePrincipal","displayName":"tool"}]}`, &row)
	event := c.mapper.read(&row)
	markEntra(event, &row)
	if event.Details["provider_mark"] != nil || event.Details["provider_actor_mark"] != nil {
		t.Error(event.Details)
	}
}
