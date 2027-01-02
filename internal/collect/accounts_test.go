package collect

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
	"github.com/1sec-project/1sec/internal/core"
)

func asked(t *testing.T, list []accounts.Account) string {
	t.Helper()
	accounts.Review(list, nil, time.Now())
	var lines []string
	for _, a := range list {
		lines = append(lines, a.Name+": "+strings.Join(a.Questions, " "))
	}
	return strings.Join(lines, "\n")
}

func TestKeycloakAccounts(t *testing.T) {
	f := newFakeKeycloak(t)
	old := time.Now().AddDate(-2, 0, 0).UnixMilli()
	f.left = fmt.Sprintf(`[{"type":"password","createdDate":%d}]`, old)
	f.groupRoles = `{"clientMappings":{"realm-management":{"mappings":[{"name":"realm-admin"}]}}}`
	list, notes, ok, err := RemoteAccounts(context.Background(), core.CollectorConfig{Type: "keycloak", LogPath: f.URL + "/realms/corp"})
	if err != nil || !ok || len(list) != 2 || list[0].Email != "ana@corp.example" || !*list[0].Enabled || list[0].LastUsed != nil || list[0].Used != nil {
		t.Fatalf("%+v %v %v", list, notes, err)
	}
	// Keycloak hides roles that the client may not see. Then nobody is called an ordinary user.
	if got := asked(t, list); got != "ana: no_second_factor password_older_than_a_year\nboss: no_second_factor password_older_than_a_year" || list[0].Admin != nil {
		t.Errorf("%s", got)
	}

	f.happened(map[string]any{"type": "LOGIN", "userId": "u-ana", "ipAddress": "192.0.2.9", "time": time.Now().AddDate(0, 0, -100).UnixMilli()})
	f.left = `[{"type":"password"},{"type":"webauthn"}]`
	if list, _, _, err = RemoteAccounts(context.Background(), core.CollectorConfig{Type: "keycloak", LogPath: f.URL + "/realms/corp"}); err != nil || asked(t, list) != "ana: unused_90_days\nboss: unused_90_days" {
		t.Errorf("%s %v", asked(t, list), err)
	}

	if !strings.Contains(strings.Join(notes, " "), "view-clients") {
		t.Errorf("hidden roles are not told: %v", notes)
	}
	f.clients, f.userRoles = `[{"id":"c1"}]`, `{"realmMappings":[{"name":"default-roles-corp"}]}`
	if list, notes, _, err = RemoteAccounts(context.Background(), core.CollectorConfig{Type: "keycloak", LogPath: f.URL + "/realms/corp"}); err != nil || list[0].Admin == nil || *list[0].Admin || len(notes) != 1 {
		t.Errorf("an ordinary user: %+v %v %v", list[0], notes, err)
	}
	f.userRoles = `{"realmMappings":[{"name":"default-roles-corp"}],"clientMappings":{"realm-management":{"mappings":[{"name":"realm-admin"}]}}}`
	if list, _, _, err = RemoteAccounts(context.Background(), core.CollectorConfig{Type: "keycloak", LogPath: f.URL + "/realms/corp"}); err != nil || list[0].Admin == nil || !*list[0].Admin || *list[1].Admin {
		t.Errorf("an administrator: %+v %v", list, err)
	}

	f.refuse["/admin/realms/corp/users/u-ana/credentials"] = 403
	if _, notes, _, err = RemoteAccounts(context.Background(), core.CollectorConfig{Type: "keycloak", LogPath: f.URL + "/realms/corp"}); err != nil || len(notes) != 2 {
		t.Errorf("a refused question is not told: %v %v", notes, err)
	}
	f.refuse["/admin/realms/corp/users"] = 403
	if _, _, _, err = RemoteAccounts(context.Background(), core.CollectorConfig{Type: "keycloak", LogPath: f.URL + "/realms/corp"}); err == nil {
		t.Error("a refused list is not an error")
	}
	if _, _, ok, _ := RemoteAccounts(context.Background(), core.CollectorConfig{Type: "nginx", LogPath: "x"}); ok {
		t.Error("nginx has no accounts")
	}
}

func TestOktaAccounts(t *testing.T) {
	user := func(id, status, login string) string {
		return fmt.Sprintf(`{"id":%q,"status":%q,"created":"2020-01-01T00:00:00.000Z","lastLogin":%s,"passwordChanged":"2020-01-01T00:00:00.000Z","profile":{"login":%q,"email":%q}}`, id, status, login, id+"@corp.example", id+"@corp.example")
	}
	now := time.Now().UTC().Format(oktaTimeLayout)
	refuse, away := "", false
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "SSWS tok" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if refuse != "" && strings.HasPrefix(r.URL.Path, refuse) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/v1/users":
			if r.URL.Query().Get("after") == "" {
				next := server.URL + "/api/v1/users?after=x&limit=200"
				if away {
					next = "https://evil.example/api/v1/users?after=x"
				}
				w.Header().Set("Link", "<"+next+`>; rel="next"`)
				fmt.Fprint(w, "["+user("ana", "ACTIVE", `"`+now+`"`)+","+user("gone", "DEPROVISIONED", "null")+"]")
				return
			}
			fmt.Fprint(w, "["+user("idle", "ACTIVE", "null")+"]")
		case "/api/v1/users/ana/factors":
			fmt.Fprint(w, `[{"factorType":"push","status":"ACTIVE"}]`)
		case "/api/v1/users/idle/factors":
			fmt.Fprint(w, `[{"factorType":"push","status":"PENDING_ACTIVATION"}]`)
		case "/api/v1/iam/assignees/users":
			fmt.Fprint(w, `{"value":[{"id":"ana","orn":"x"}],"_links":{}}`)
		default:
			t.Errorf("unexpected question %s", r.URL)
		}
	}))
	t.Cleanup(server.Close)
	c := NewOktaCollector("corp.okta.com", "")
	c.baseURL, c.token = server.URL, "tok"

	list, notes, err := c.accounts(context.Background())
	want := "idle@corp.example: never_used no_second_factor password_older_than_a_year\nana@corp.example: administrator password_older_than_a_year\ngone@corp.example: "
	if err != nil || len(notes) != 0 || asked(t, list) != want {
		t.Errorf("%s %v %v", asked(t, list), notes, err)
	}
	refuse = "/api/v1/iam"
	if list, notes, err = c.accounts(context.Background()); err != nil || len(notes) != 1 || list[0].Admin != nil {
		t.Errorf("administrators must be unknown: %v %v", notes, err)
	}
	refuse = "/api/v1/users/ana"
	if list, notes, err = c.accounts(context.Background()); err != nil || len(notes) != 1 || list[0].SecondFactor != nil {
		t.Errorf("second factor must be unknown: %v %v", notes, err)
	}
	refuse, away = "", true
	if _, _, err = c.accounts(context.Background()); err == nil {
		t.Error("the token would go to another address")
	}
}

// The header and the first two lines follow the example in the IAM user guide.
const awsExample = `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated
<root_account>,arn:aws:iam::123456789012:root,2019-01-01T00:00:00+00:00,not_supported,NOW,not_supported,not_supported,false,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A
ana,arn:aws:iam::123456789012:user/ana,2019-01-01T00:00:00+00:00,true,no_information,2020-01-01T00:00:00+00:00,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A
deploy,arn:aws:iam::123456789012:user/deploy,2019-01-01T00:00:00+00:00,false,N/A,N/A,N/A,false,true,2019-01-01T00:00:00+00:00,NOW,us-east-1,s3,true,NOW,N/A,N/A,N/A,false,N/A,false,N/A
locked,arn:aws:iam::123456789012:user/locked,2019-01-01T00:00:00+00:00,false,N/A,N/A,N/A,false,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A
`

func TestAWSAccounts(t *testing.T) {
	report := strings.ReplaceAll(awsExample, "NOW", time.Now().UTC().Format(time.RFC3339))
	asks := 0
	c, _ := awsFixture(t, "eu-west-1", map[string]awsOverride{
		"iam:GenerateCredentialReport": func(w http.ResponseWriter, _ *http.Request, _ url.Values) {
			state := "STARTED"
			if asks++; asks > 1 {
				state = "COMPLETE"
			}
			fmt.Fprintf(w, `<GenerateCredentialReportResponse><GenerateCredentialReportResult><State>%s</State></GenerateCredentialReportResult></GenerateCredentialReportResponse>`, state)
		},
		"iam:GetCredentialReport": respond(200, `<GetCredentialReportResponse><GetCredentialReportResult><Content>`+base64.StdEncoding.EncodeToString([]byte(report))+`</Content><ReportFormat>text/csv</ReportFormat></GetCredentialReportResult></GetCredentialReportResponse>`),
	})
	list, err := c.accounts(context.Background())
	want := "<root_account>: administrator no_second_factor\nana: never_used password_older_than_a_year\ndeploy: key_older_than_a_year\nlocked: "
	if err != nil || asks != 2 || asked(t, list) != want {
		t.Errorf("%d %s %v", asks, asked(t, list), err)
	}
	for _, bad := range []string{"", "user,arn\n", "user,arn\nx,y\n", "<html>"} {
		if _, err := awsAccountList("aws", []byte(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// A third key is only named, so this user may be in use.
	rows := strings.Split(strings.TrimSpace(report), "\n")
	for i := range rows {
		rows[i] += []string{",additional_credentials_info", ",N/A", ",N/A", ",N/A", ",1 more"}[i]
	}
	list, err = awsAccountList("aws", []byte(strings.Join(rows, "\n")))
	if err != nil || list[2].Enabled == nil || list[3].Enabled != nil || list[3].Used != nil {
		t.Errorf("a key that the report does not show: %+v %v", list, err)
	}
	denied, _ := awsFixture(t, "eu-west-1", map[string]awsOverride{"iam:GenerateCredentialReport": respond(403, `<E><Code>AccessDenied</Code></E>`)})
	if _, err := denied.accounts(context.Background()); err == nil || !strings.Contains(err.Error(), "iam:GenerateCredentialReport") {
		t.Errorf("the missing right is not named: %v", err)
	}
}
