package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// fakeKeycloak answers as Keycloak 26.8 does; tests/real checks the same reader
// with the real program.
type fakeKeycloak struct {
	*httptest.Server
	mu            sync.Mutex
	events, admin []map[string]any // newest first
	users         []map[string]any
	left          string // credentials that remain
	groupRoles    string
	userRoles     string
	clients       string // what the client may see of realm-management
	config        string
	refuse        map[string]int
	asked         []string
}

func newFakeKeycloak(t *testing.T) *fakeKeycloak {
	f := &fakeKeycloak{refuse: map[string]int{}, left: `[{"type":"password"}]`, groupRoles: `{}`, userRoles: `{}`, clients: `[]`,
		config: `{"eventsEnabled":true,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}`,
		users:  []map[string]any{{"id": "u-ana", "username": "ana", "email": "ana@corp.example", "enabled": true}, {"id": "u-root", "username": "boss", "enabled": true}}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked = append(f.asked, r.Method+" "+r.URL.Path)
		if code := f.refuse[r.URL.Path]; code != 0 {
			w.WriteHeader(code)
			return
		}
		if r.URL.Path == "/realms/corp/protocol/openid-connect/token" {
			if r.FormValue("client_id") != "onesec" || r.FormValue("client_secret") != "s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":60}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		page := func(rows []map[string]any) {
			first, _ := strconv.Atoi(r.URL.Query().Get("first"))
			size, _ := strconv.Atoi(r.URL.Query().Get("max"))
			rows = rows[min(first, len(rows)):]
			_ = json.NewEncoder(w).Encode(append([]map[string]any{}, rows[:min(size, len(rows))]...))
		}
		switch path := strings.TrimPrefix(r.URL.Path, "/admin/realms/corp"); {
		case path == "/events/config":
			_, _ = w.Write([]byte(f.config))
		case path == "/events":
			page(f.events)
		case path == "/admin-events":
			page(f.admin)
		case path == "/users":
			page(f.users)
		case strings.HasSuffix(path, "/credentials"):
			_, _ = w.Write([]byte(f.left))
		case path == "/clients":
			_, _ = w.Write([]byte(f.clients))
		case strings.HasSuffix(path, "/u-ana/role-mappings"):
			_, _ = w.Write([]byte(f.userRoles))
		case strings.HasSuffix(path, "/role-mappings") && strings.HasPrefix(path, "/users/"):
			_, _ = w.Write([]byte(`{}`))
		case strings.HasPrefix(path, "/users/") && strings.HasSuffix(path, "/groups"):
			_, _ = w.Write([]byte(`[]`))
		case strings.HasPrefix(path, "/groups/"):
			_, _ = w.Write([]byte(f.groupRoles))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(f.Close)
	t.Setenv("KEYCLOAK_CLIENT_ID", "onesec")
	t.Setenv("KEYCLOAK_CLIENT_SECRET", "s3cret")
	return f
}

var keycloakNumber int

func (f *fakeKeycloak) happened(row map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	keycloakNumber++
	if row["id"] == nil {
		row["id"] = "ev-" + strconv.Itoa(keycloakNumber)
	}
	if row["time"] == nil {
		row["time"] = time.Now().UnixMilli()
	}
	if row["operationType"] != nil {
		f.admin = append([]map[string]any{row}, f.admin...)
	} else {
		f.events = append([]map[string]any{row}, f.events...)
	}
}

func (f *fakeKeycloak) reader(t *testing.T, dir string) *KeycloakCollector {
	t.Helper()
	c := NewKeycloakCollector(f.URL+"/realms/corp", "")
	c.useCheckpointDir(dir)
	if err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	return c
}

func readKeycloak(t *testing.T, c *KeycloakCollector) (events []*core.SecurityEvent, state string) {
	t.Helper()
	state = c.poll(context.Background(), func(e *core.SecurityEvent) error { events = append(events, e); return nil }, zerolog.Nop())
	return events, state
}

func TestKeycloakEventsBecomeEvents(t *testing.T) {
	admin := func(op, kind, path, rep string) map[string]any {
		return map[string]any{"operationType": op, "resourceType": kind, "resourcePath": path, "representation": rep,
			"authDetails": map[string]any{"userId": "u-root", "ipAddress": "10.0.0.5"}}
	}
	login := func(kind string, more map[string]any) map[string]any {
		row := map[string]any{"type": kind, "userId": "u-ana", "sessionId": "s1", "ipAddress": "192.0.2.9", "clientId": "portal", "details": map[string]any{}}
		for k, v := range more {
			row[k] = v
		}
		return row
	}
	for name, tc := range map[string]struct {
		row  map[string]any
		kind string
		want map[string]any
	}{
		"sign-in":                {login("LOGIN", map[string]any{"details": map[string]any{"username": "ana", "response_type": "code", "auth_method": "openid-connect"}}), "auth_success", map[string]any{"username": "ana", "user_id": "u-ana", "session_id": "s1", "interactive": "true"}},
		"wrong password":         {login("LOGIN_ERROR", map[string]any{"error": "invalid_user_credentials"}), "auth_failure", map[string]any{"username": "ana", "reason": "invalid_user_credentials"}},
		"page was open too long": {login("LOGIN_ERROR", map[string]any{"error": "expired_code"}), "auth_attempt", nil},
		"token renewed":          {login("REFRESH_TOKEN", nil), "session_activity", map[string]any{"session_id": "s1"}},
		"signed out":             {login("LOGOUT", nil), "logout", map[string]any{"session_id": "s1"}},
		"program signs in":       {login("CLIENT_LOGIN", map[string]any{"userId": "u-svc", "details": map[string]any{"username": "service-account-backup"}}), "service_account_activity", map[string]any{"account_id": "u-svc", "account_type": "service_account", "resource": "portal"}},
		"own new code app":       {login("UPDATE_TOTP", nil), "user_updated", map[string]any{"mutation_type": "mfa_factor_added", "actor_id": "u-ana"}},
		"own code app removed":   {login("REMOVE_CREDENTIAL", map[string]any{"details": map[string]any{"credential_type": "otp"}}), "user_updated", map[string]any{"mutation_type": "mfa_factor_removed"}},
		"own password changed":   {login("UPDATE_CREDENTIAL", map[string]any{"details": map[string]any{"credential_type": "password"}}), "password_changed", map[string]any{"initiated_by": "u-ana"}},
		"own address changed":    {login("UPDATE_PROFILE", map[string]any{"details": map[string]any{"updated_email": "a@new.example", "previous_email": "ana@corp.example"}}), "email_changed", map[string]any{"old_email": "ana@corp.example", "new_email": "a@new.example"}},
		"somebody acts as ana":   {login("IMPERSONATE", map[string]any{"details": map[string]any{"impersonator": "boss"}}), "provider_warning", map[string]any{"warning": "impersonation", "username": "boss", "target_name": "ana"}},
		"not used":               {login("VERIFY_EMAIL", nil), "", nil},

		"new account":             {admin("CREATE", "USER", "users/u-new", `{"username":"eve","email":"eve@x.example","enabled":true}`), "user_created", map[string]any{"user_id": "u-new", "username": "eve", "created_by": "u-root"}},
		"account from an import":  {admin("CREATE", "REALM", "users/u-new", `{"username":"eve"}`), "user_created", map[string]any{"user_id": "u-new"}},
		"account closed":          {admin("UPDATE", "USER", "users/u-ana", `{"username":"ana","email":"ana@corp.example","enabled":false}`), "user_updated", map[string]any{"mutation_type": "account_disabled", "username": "ana"}},
		"nothing that counts":     {admin("UPDATE", "USER", "users/u-ana", `{"username":"ana","email":"ana@corp.example","enabled":true,"firstName":"An"}`), "", nil},
		"address changed":         {admin("UPDATE", "USER", "users/u-ana", `{"email":"ana@evil.example","enabled":true}`), "email_changed", map[string]any{"old_email": "ana@corp.example", "new_email": "ana@evil.example", "initiated_by": "u-root"}},
		"account deleted":         {admin("DELETE", "USER", "users/u-ana", ""), "user_updated", map[string]any{"mutation_type": "account_deleted", "username": "ana"}},
		"administrator role":      {admin("CREATE", "CLIENT_ROLE_MAPPING", "users/u-ana/role-mappings/clients/c1", `[{"name":"view-users"},{"name":"realm-admin"}]`), "role_change", map[string]any{"new_role": "realm-admin, view-users", "granted_by": "u-root"}},
		"role taken away":         {admin("DELETE", "REALM_ROLE_MAPPING", "users/u-ana/role-mappings/realm", `[{"name":"admin"}]`), "role_change", map[string]any{"old_role": "admin", "new_role": "none"}},
		"role for a group":        {admin("CREATE", "REALM_ROLE_MAPPING", "groups/g1/role-mappings/realm", `[{"name":"admin"}]`), "role_change", map[string]any{"user_id": "g1", "new_role": "admin"}},
		"password set":            {admin("ACTION", "USER", "users/u-ana/reset-password", ""), "password_reset", map[string]any{"initiated_by": "u-root", "username": "ana"}},
		"second factor removed":   {admin("ACTION", "USER", "users/u-ana/credentials/c9", ""), "user_updated", map[string]any{"mutation_type": "mfa_factor_removed", "actor_id": "u-root", "actor": "boss"}},
		"all codes switched off":  {admin("ACTION", "USER", "users/u-ana/disable-credential-types", `["otp"]`), "user_updated", map[string]any{"mutation_type": "mfa_factors_reset"}},
		"all sessions ended":      {admin("ACTION", "USER", "users/u-ana/logout", ""), "logout", map[string]any{"session_scope": "all", "user_id": "u-ana"}},
		"another sign-in service": {admin("CREATE", "IDENTITY_PROVIDER", "identity-provider/instances/evil", `{}`), "provider_warning", map[string]any{"warning": "identity_provider_added", "target_name": "evil", "username": "boss"}},
		"program with own rights": {admin("CREATE", "CLIENT", "clients/c7", `{"clientId":"bot","serviceAccountsEnabled":true}`), "provider_warning", map[string]any{"warning": "api_token_created", "target_name": "bot"}},
		"ordinary web page":       {admin("CREATE", "CLIENT", "clients/c7", `{"clientId":"shop"}`), "", nil},
		"log turned off":          {admin("UPDATE", "REALM", "events/config", `{"eventsEnabled":false}`), "provider_warning", map[string]any{"warning": "log_turned_off", "username": "boss"}},
		"log settings read":       {admin("UPDATE", "REALM", "events/config", `{"eventsEnabled":true}`), "", nil},
		"group without rights":    {admin("CREATE", "GROUP_MEMBERSHIP", "users/u-ana/groups/g1", `{"name":"staff"}`), "", nil},
		"damaged text":            {admin("UPDATE", "USER", "users/u-ana", `{"enabled":`), "", nil},
		"change that failed": {func() map[string]any {
			r := admin("DELETE", "USER", "users/u-ana", "")
			r["error"] = "denied"
			return r
		}(), "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeKeycloak(t)
			c := f.reader(t, "")
			if events, state := readKeycloak(t, c); len(events) != 0 || state != "current" {
				t.Fatalf("quiet start: %v %s", events, state)
			}
			f.happened(tc.row)
			events, state := readKeycloak(t, c)
			if state != "current" {
				t.Fatal(state)
			}
			if tc.kind == "" {
				if len(events) != 0 {
					t.Fatalf("got %s %v", events[0].Type, events[0].Details)
				}
				return
			}
			if len(events) != 1 || events[0].Type != tc.kind || !events[0].ObservationOnly {
				t.Fatalf("got %d events %v", len(events), events)
			}
			for key, want := range tc.want {
				if got := events[0].Details[key]; got != want {
					t.Errorf("%s = %v, want %v", key, got, want)
				}
			}
			if again, _ := readKeycloak(t, c); len(again) != 0 {
				t.Error("read twice")
			}
		})
	}
}

func TestKeycloakGroupWithAdministratorRights(t *testing.T) {
	f := newFakeKeycloak(t)
	f.groupRoles = `{"clientMappings":{"realm-management":{"mappings":[{"name":"realm-admin"}]}}}`
	c := f.reader(t, "")
	readKeycloak(t, c)
	f.happened(map[string]any{"operationType": "CREATE", "resourceType": "GROUP_MEMBERSHIP", "resourcePath": "users/u-ana/groups/g1", "authDetails": map[string]any{"userId": "u-root"}})
	events, _ := readKeycloak(t, c)
	if len(events) != 1 || events[0].Details["new_role"] != "realm-admin" || events[0].Details["username"] != "ana" {
		t.Fatalf("got %v", events)
	}
}

// The log holds what somebody typed. The person is the one with the ID.
func TestKeycloakTypedName(t *testing.T) {
	f := newFakeKeycloak(t)
	c := f.reader(t, t.TempDir())
	readKeycloak(t, c)
	for _, kind := range []string{"LOGIN", "LOGIN_ERROR"} {
		for _, typed := range []string{"Ana", "ANA@corp.example"} {
			f.happened(map[string]any{"type": kind, "userId": "u-ana", "ipAddress": "203.0.113.9", "error": "invalid_user_credentials", "details": map[string]any{"username": typed}})
			events, _ := readKeycloak(t, c)
			if len(events) != 1 || events[0].Details["username"] != "ana" || events[0].Details["user_id"] != "u-ana" {
				t.Errorf("%s as %s: %v", kind, typed, events)
			}
		}
	}
	f.happened(map[string]any{"type": "LOGIN_ERROR", "ipAddress": "203.0.113.9", "error": "user_not_found", "details": map[string]any{"username": "Nobody"}})
	if events, _ := readKeycloak(t, c); len(events) != 1 || events[0].Details["username"] != "Nobody" {
		t.Errorf("nobody has this name: %v", events)
	}
}

// Only an administrator of this realm can be the target of an action.
func TestKeycloakMarksItsOwnAdministrators(t *testing.T) {
	f := newFakeKeycloak(t)
	c := f.reader(t, t.TempDir())
	readKeycloak(t, c)
	for actor, want := range map[string]bool{"u-root": true, "u-of-master": false} {
		f.happened(map[string]any{"operationType": "ACTION", "resourceType": "USER", "resourcePath": "users/u-ana/credentials/c9", "authDetails": map[string]any{"userId": actor}})
		events, _ := readKeycloak(t, c)
		if len(events) != 1 {
			t.Fatal(events)
		}
		if _, marked := events[0].Details["provider_actor_mark"]; marked != want || core.AboutActor(events[0]).Details["user_id"] != actor {
			t.Errorf("%s: %v", actor, events[0].Details)
		}
	}
}

func TestKeycloakTwoRecordsOfOneChange(t *testing.T) {
	f := newFakeKeycloak(t)
	c := f.reader(t, "")
	readKeycloak(t, c)
	now := time.Now().UnixMilli()
	f.happened(map[string]any{"type": "REMOVE_TOTP", "userId": "u-ana", "time": now})
	f.happened(map[string]any{"type": "REMOVE_CREDENTIAL", "userId": "u-ana", "time": now + 5, "details": map[string]any{"credential_type": "otp"}})
	if events, _ := readKeycloak(t, c); len(events) != 1 {
		t.Fatalf("%d events", len(events))
	}
}

func TestKeycloakPagesRestartAndErrors(t *testing.T) {
	f := newFakeKeycloak(t)
	dir := filepath.Join(t.TempDir(), "state")
	c := f.reader(t, dir)
	readKeycloak(t, c)
	for range 1200 {
		f.happened(map[string]any{"type": "LOGIN", "userId": "u-ana"})
	}
	events, state := readKeycloak(t, c)
	if len(events) != 1200 || state != "current" {
		t.Fatalf("%d events, %s", len(events), state)
	}
	for i := range events[1:] {
		a, _ := strconv.Atoi(strings.TrimPrefix(events[i].Details["keycloak_event_id"].(string), "ev-"))
		b, _ := strconv.Atoi(strings.TrimPrefix(events[i+1].Details["keycloak_event_id"].(string), "ev-"))
		if a+1 != b {
			t.Fatalf("event %d came before %d", a, b)
		}
	}

	// A stop in the middle: the entry that was not delivered comes again.
	f.happened(map[string]any{"id": "x1", "type": "LOGIN", "userId": "u-ana"})
	f.happened(map[string]any{"id": "x2", "type": "LOGOUT", "userId": "u-ana"})
	sent := 0
	state = c.poll(context.Background(), func(*core.SecurityEvent) error {
		if sent++; sent == 2 {
			return errors.New("bus is down")
		}
		return nil
	}, zerolog.Nop())
	if state != "publish_failed" {
		t.Fatal(state)
	}
	c = f.reader(t, dir)
	if events, _ := readKeycloak(t, c); len(events) != 1 || events[0].Details["keycloak_event_id"] != "x2" {
		t.Fatalf("after a restart: %v", events)
	}
	if user, ok := c.users.Get("u-ana"); !ok || user.Email != "ana@corp.example" {
		t.Error("users are not known after a restart")
	}

	for path, answers := range map[string]map[int]string{
		"/admin/realms/corp/events":                  {401: "token_refused", 403: "role_missing", 500: "fetch_failed"},
		"/realms/corp/protocol/openid-connect/token": {400: "client_refused", 401: "client_refused", 503: "fetch_failed"},
	} {
		for code, want := range answers {
			f.mu.Lock()
			f.refuse = map[string]int{path: code}
			f.mu.Unlock()
			c.client.until = time.Time{}
			if _, state := readKeycloak(t, c); state != want {
				t.Errorf("%s answers %d: state %s, want %s", path, code, state, want)
			}
		}
	}
	f.mu.Lock()
	f.refuse = map[string]int{}
	f.config = `{"eventsEnabled":false,"adminEventsEnabled":true,"adminEventsDetailsEnabled":true}`
	f.mu.Unlock()
	c.checked = time.Time{}
	events, state = readKeycloak(t, c)
	if state != "log_off" || len(events) != 1 || events[0].Details["warning"] != "log_turned_off" {
		t.Errorf("%s %v", state, events)
	}
	if events, state := readKeycloak(t, c); state != "log_off" || len(events) != 0 {
		t.Errorf("told again: %s %v", state, events)
	}
}

// Since 26.8.2 Keycloak answers 401 when the client lacks the scope kc-admin-api.
// The list of users must still come once an administrator has added it.
func TestKeycloakFirstPollRefused(t *testing.T) {
	f := newFakeKeycloak(t)
	c := f.reader(t, t.TempDir())
	f.refuse["/admin/realms/corp/users"], f.refuse["/admin/realms/corp/events"] = http.StatusUnauthorized, http.StatusUnauthorized
	var log strings.Builder
	state := c.poll(context.Background(), func(*core.SecurityEvent) error { return nil }, zerolog.New(&log))
	if state != "token_refused" || !strings.Contains(log.String(), "kc-admin-api") || strings.Contains(log.String(), "view-users") {
		t.Errorf("%s %s", state, log.String())
	}
	f.mu.Lock()
	clear(f.refuse)
	f.mu.Unlock()
	if _, state := readKeycloak(t, c); state != "current" || c.users.Len() != 2 {
		t.Errorf("after the repair: %s, %d users", state, c.users.Len())
	}
}

func TestKeycloakTooManyNewEntriesIsSaid(t *testing.T) {
	f := newFakeKeycloak(t)
	c := f.reader(t, "")
	readKeycloak(t, c)
	now := time.Now().UnixMilli()
	for i := range keycloakPage*keycloakMaxPages + 1 {
		f.events = append(f.events, map[string]any{"id": "m" + strconv.Itoa(i), "type": "VERIFY_EMAIL", "time": now})
	}
	if _, state := readKeycloak(t, c); state != "partial_response" {
		t.Error(state)
	}
}

func TestKeycloakSettings(t *testing.T) {
	for target, ok := range map[string]bool{
		"https://sso.example.com/realms/corp":       true,
		"https://sso.example.com/auth/realms/corp/": true,
		"http://127.0.0.1:8080/realms/corp":         true,
		"http://sso.example.com/realms/corp":        false,
		"https://sso.example.com":                   false,
		"https://a:b@sso.example.com/realms/corp":   false,
		"https://sso.example.com/realms/corp?x=1":   false,
		"https://sso.example.com/realms/../x":       false,
		"sso.example.com/realms/corp":               false,
		"":                                          false,
	} {
		if _, err := newKeycloakClient(target, "id", "secret"); (err == nil) != ok {
			t.Errorf("%q: %v", target, err)
		}
	}
	if _, err := newKeycloakClient("https://sso.example.com/realms/corp", "", ""); err == nil {
		t.Error("no secret")
	}
}

func TestKeycloakStartsAndStops(t *testing.T) {
	f := newFakeKeycloak(t)
	c := NewKeycloakCollector(f.URL+"/realms/corp", "sso")
	if err := c.Start(t.Context(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); c.pollState(time.Now()) != "current" && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if state := c.pollState(time.Now()); state != "current" {
		t.Error(state)
	}
	if err := c.Stop(); err != nil || c.pollState(time.Now()) != "stopped" {
		t.Error(err, c.pollState(time.Now()))
	}
}
