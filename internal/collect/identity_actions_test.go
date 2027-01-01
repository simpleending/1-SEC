package collect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// writeServer keeps one account and notes every call that changes something.
func writeServer(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (address string, changes *[]string) {
	changes = new([]string)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && !strings.HasSuffix(r.URL.Path, "/token") {
			body, _ := io.ReadAll(r.Body)
			*changes = append(*changes, r.Method+" "+r.URL.Path+" "+string(body))
		}
		answer(w, r)
	}))
	t.Cleanup(s.Close)
	return s.URL, changes
}

func TestKeycloakActions(t *testing.T) {
	user := `{"id":"u-ana","username":"ana","email":"ana@corp.example","enabled":true,"attributes":{"team":["a"]},"requiredActions":["VERIFY_EMAIL"],"access":{"manage":true}}`
	token := "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u-service"}`)) + ".y"
	address, changes := writeServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			if r.FormValue("client_id") != "writer" || r.FormValue("client_secret") != "w" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 60})
		case r.Header.Get("Authorization") != "Bearer "+token:
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/corp/users/u-ana":
			_, _ = io.WriteString(w, user)
		case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/corp/users/u-other":
			_, _ = io.WriteString(w, user) // an answer about somebody else
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	t.Setenv("KEYCLOAK_CLIENT_ID", "reader")
	t.Setenv("KEYCLOAK_WRITE_CLIENT_ID", "writer")
	t.Setenv("KEYCLOAK_WRITE_CLIENT_SECRET", "w")
	p, err := core.IdentityProviderTypes["keycloak"](address + "/realms/corp/")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := newKeycloakClient(address+"/realms/corp", "reader", "r")
	if err != nil || p.Tenant() != reader.tenant {
		t.Fatal("an event and an action must name the realm in the same way", p.Tenant(), reader.tenant, err)
	}
	ctx := context.Background()
	if self, err := p.Self(ctx); err != nil || self != "u-service" {
		t.Fatal(self, err)
	}
	if names, err := p.User(ctx, "u-ana"); err != nil || !slices.Contains(names, "ana") || !slices.Contains(names, "ana@corp.example") {
		t.Fatal(names, err)
	}
	for _, a := range []core.ActionType{core.ActionEndSessions, core.ActionSuspendUser, core.ActionRequireNewPassword} {
		if _, err := p.Act(ctx, a, "u-ana"); err != nil {
			t.Fatal(a, err)
		}
	}
	got := *changes
	if len(got) != 3 || !strings.HasPrefix(got[0], "POST /admin/realms/corp/users/u-ana/logout") ||
		!strings.Contains(got[1], `"enabled":false`) || !strings.Contains(got[1], `"team":["a"]`) || strings.Contains(got[1], "access") ||
		!strings.Contains(got[2], `"requiredActions":["VERIFY_EMAIL","UPDATE_PASSWORD"]`) || !strings.Contains(got[2], `"enabled":true`) {
		t.Fatalf("%q", got)
	}
	// Somebody did it already.
	user = strings.Replace(strings.Replace(user, `"enabled":true`, `"enabled":false`, 1), "VERIFY_EMAIL", "UPDATE_PASSWORD", 1)
	for _, a := range []core.ActionType{core.ActionSuspendUser, core.ActionRequireNewPassword} {
		if done, err := p.Act(ctx, a, "u-ana"); err != nil || !strings.Contains(done, "already") {
			t.Fatal(a, done, err)
		}
	}
	for _, id := range []string{"u-other", "u-gone", "", "..", "."} {
		if _, err := p.Act(ctx, core.ActionEndSessions, id); err == nil {
			t.Errorf("%q must be refused", id)
		}
	}
	if len(*changes) != 3 {
		t.Fatalf("%q", *changes)
	}
}

// The answers are the examples in the public description of the Okta Users API.
func TestOktaActions(t *testing.T) {
	const id = "00ub0oNGTSWTBKOLGLNR"
	status := "ACTIVE"
	address, changes := writeServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "SSWS write":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/v1/users/me":
			_, _ = io.WriteString(w, `{"id":"00uSelf000000000000a","status":"ACTIVE","profile":{"login":"bot@example.com"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users/"+id:
			_, _ = io.WriteString(w, `{"id":"`+id+`","status":"`+status+`","profile":{"firstName":"Isaac","login":"isaac.brock@example.com","email":"isaac.brock@example.com"}}`)
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	})
	t.Setenv("OKTA_API_TOKEN", "read")
	t.Setenv("OKTA_WRITE_API_TOKEN", "write")
	p, err := newOktaActions("Example.okta.com")
	if err != nil {
		t.Fatal(err)
	}
	p.(*oktaActions).base = address
	ctx := context.Background()
	if self, err := p.Self(ctx); err != nil || self != "00uSelf000000000000a" || p.Tenant() != "example.okta.com" {
		t.Fatal(self, err, p.Tenant())
	}
	for _, a := range []core.ActionType{core.ActionEndSessions, core.ActionSuspendUser, core.ActionRequireNewPassword} {
		if _, err := p.Act(ctx, a, id); err != nil {
			t.Fatal(a, err)
		}
	}
	want := []string{"DELETE /api/v1/users/" + id + "/sessions ", "POST /api/v1/users/" + id + "/lifecycle/suspend ", "POST /api/v1/users/" + id + "/lifecycle/expire_password "}
	if !slices.Equal(*changes, want) {
		t.Fatalf("%q", *changes)
	}
	status = "SUSPENDED"
	if done, err := p.Act(ctx, core.ActionSuspendUser, id); err != nil || !strings.Contains(done, "already") {
		t.Fatal(done, err)
	}
	for _, bad := range []string{"me", "../groups/1", "isaac.brock@example.com", "00uGone0000000000000"} {
		if _, err := p.Act(ctx, core.ActionEndSessions, bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	if len(*changes) != 3 {
		t.Fatalf("%q", *changes)
	}
}

func TestIdentityActionsNeedTheirOwnAccess(t *testing.T) {
	for name, set := range map[string][4]string{
		"nothing":     {},
		"no secret":   {"reader", "writer", "", ""},
		"same client": {"reader", "reader", "s", ""},
	} {
		t.Setenv("KEYCLOAK_CLIENT_ID", set[0])
		t.Setenv("KEYCLOAK_WRITE_CLIENT_ID", set[1])
		t.Setenv("KEYCLOAK_WRITE_CLIENT_SECRET", set[2])
		if _, err := newKeycloakActions("https://sso.example.com/realms/corp"); err == nil || strings.Contains(err.Error(), "s3") {
			t.Error(name, err)
		}
	}
	t.Setenv("KEYCLOAK_WRITE_CLIENT_ID", "writer")
	if _, err := newKeycloakActions("http://sso.example.com/realms/corp"); err == nil {
		t.Error("the secret must not travel in clear text")
	}
	t.Setenv("OKTA_API_TOKEN", "same")
	for _, token := range []string{"", "same", "with space"} {
		t.Setenv("OKTA_WRITE_API_TOKEN", token)
		if _, err := newOktaActions("example.okta.com"); err == nil {
			t.Errorf("%q must be refused", token)
		}
	}
	t.Setenv("OKTA_WRITE_API_TOKEN", "other")
	if _, err := newOktaActions("https://example.okta.com/api"); err == nil {
		t.Error("only the host name is allowed")
	}
}
