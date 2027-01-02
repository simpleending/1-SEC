package collect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The write access is kept apart from the access that reads the log: another
// client or token, in other variables, so that reading alone can change nothing.
func init() {
	core.IdentityProviderTypes["keycloak"] = newKeycloakActions
	core.IdentityProviderTypes["okta"] = newOktaActions
	core.IdentityProviderTypes["entra"] = newEntraActions
}

type keycloakActions struct{ target, id, secret, tenant string }

func newKeycloakActions(address string) (core.IdentityProvider, error) {
	id, secret := os.Getenv("KEYCLOAK_WRITE_CLIENT_ID"), os.Getenv("KEYCLOAK_WRITE_CLIENT_SECRET")
	if id == "" || secret == "" {
		return nil, errors.New("KEYCLOAK_WRITE_CLIENT_ID and KEYCLOAK_WRITE_CLIENT_SECRET are needed for actions in Keycloak")
	}
	if id == os.Getenv("KEYCLOAK_CLIENT_ID") {
		return nil, errors.New("actions in Keycloak need another client than the one that reads the events")
	}
	k, err := newKeycloakClient(strings.TrimSpace(address), id, secret)
	if err != nil {
		return nil, err
	}
	return &keycloakActions{strings.TrimSpace(address), id, secret, k.tenant}, nil
}

func (a *keycloakActions) Tenant() string { return a.tenant }

// client signs in for each step, so two actions never share a token.
func (a *keycloakActions) client() (*keycloakClient, error) {
	k, err := newKeycloakClient(a.target, a.id, a.secret)
	return &k, err
}

func (a *keycloakActions) Self(ctx context.Context) (string, error) {
	k, err := a.client()
	if err != nil {
		return "", err
	}
	if err := k.signIn(ctx); err != nil {
		return "", err
	}
	parts := strings.Split(k.token, ".")
	var claims struct {
		Subject string `json:"sub"`
	}
	if len(parts) == 3 {
		if data, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(data, &claims)
		}
	}
	if claims.Subject == "" {
		return "", errors.New("the Keycloak token does not name its account; keep the client scope \"basic\" on the client")
	}
	return claims.Subject, nil
}

func keycloakUserPath(id string) (string, error) {
	if id == "" || id == "." || id == ".." || len(id) > 256 {
		return "", errors.New("this is not the ID of a user")
	}
	return "/users/" + url.PathEscape(id), nil
}

func (a *keycloakActions) read(ctx context.Context, id string) (*keycloakClient, string, map[string]any, error) {
	path, err := keycloakUserPath(id)
	if err != nil {
		return nil, "", nil, err
	}
	k, err := a.client()
	if err != nil {
		return nil, "", nil, err
	}
	var user map[string]any
	if err := k.get(ctx, path, nil, &user); err != nil {
		return nil, "", nil, err
	}
	if user["id"] != id {
		return nil, "", nil, errors.New("Keycloak answered with another account")
	}
	return k, path, user, nil
}

func (a *keycloakActions) User(ctx context.Context, id string) ([]string, error) {
	_, _, user, err := a.read(ctx, id)
	name, _ := user["username"].(string)
	mail, _ := user["email"].(string)
	return []string{name, mail}, err
}

func (a *keycloakActions) Act(ctx context.Context, action core.ActionType, id string) (string, error) {
	k, path, user, err := a.read(ctx, id)
	if err != nil {
		return "", err
	}
	// The whole record goes back with one change, as the console of Keycloak does.
	// A part of it can be refused or clear what it leaves out.
	done := ""
	switch action {
	case core.ActionEndSessions:
		return "all sessions ended; an access token that an application holds works until it expires",
			k.admin(ctx, http.MethodPost, path+"/logout", nil, nil, nil)
	case core.ActionSuspendUser:
		if user["enabled"] == false {
			return "the account was already turned off", nil
		}
		user["enabled"], done = false, "account turned off"
	case core.ActionRequireNewPassword:
		required, _ := user["requiredActions"].([]any)
		if slices.Contains(required, any("UPDATE_PASSWORD")) {
			return "a new password was already required", nil
		}
		user["requiredActions"], done = append(required, "UPDATE_PASSWORD"), "a new password is required at the next sign-in"
	default:
		return "", fmt.Errorf("Keycloak cannot do %q", action)
	}
	delete(user, "access")
	return done, k.admin(ctx, http.MethodPut, path, nil, user, nil)
}

// oktaActions follows the public description of the Okta Users API. It has not
// run against a real Okta organization.
type oktaActions struct {
	http              *http.Client
	host, base, token string
}

var oktaUserID = regexp.MustCompile(`^[A-Za-z0-9]{8,64}$`)

func newOktaActions(address string) (core.IdentityProvider, error) {
	host := strings.ToLower(strings.TrimSpace(address))
	if len(host) > 128 || !oktaHostRX.MatchString(host) {
		return nil, errors.New("okta needs only the host name of the organization, such as example.okta.com")
	}
	token := os.Getenv("OKTA_WRITE_API_TOKEN")
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("OKTA_WRITE_API_TOKEN is needed for actions in Okta")
	}
	if token == os.Getenv("OKTA_API_TOKEN") {
		return nil, errors.New("actions in Okta need another token than the one that reads the log")
	}
	return &oktaActions{core.NewAuthenticatedHTTPClient(30 * time.Second), host, "https://" + host, token}, nil
}

func (a *oktaActions) Tenant() string { return a.host }

func (a *oktaActions) call(ctx context.Context, method, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, method, a.base+"/api/v1/users/"+path, nil)
	if err != nil {
		return errors.New("invalid Okta request address")
	}
	req.Header.Set("Authorization", "SSWS "+a.token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("Okta answered %d", resp.StatusCode)
	}
	if into == nil {
		return nil
	}
	body, err := core.ReadBoundedResponse(resp.Body, 1<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, into)
}

type oktaUser struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Profile struct {
		Login string `json:"login"`
		Email string `json:"email"`
	} `json:"profile"`
}

func (a *oktaActions) Self(ctx context.Context) (string, error) {
	var user oktaUser
	err := a.call(ctx, http.MethodGet, "me", &user)
	if err == nil && user.ID == "" {
		err = errors.New("Okta did not name the account of the token")
	}
	return user.ID, err
}

func (a *oktaActions) read(ctx context.Context, id string) (user oktaUser, err error) {
	if !oktaUserID.MatchString(id) {
		return user, errors.New("this is not the ID of an Okta user")
	}
	if err = a.call(ctx, http.MethodGet, id, &user); err == nil && user.ID != id {
		err = errors.New("Okta answered with another account")
	}
	return user, err
}

func (a *oktaActions) User(ctx context.Context, id string) ([]string, error) {
	user, err := a.read(ctx, id)
	return []string{user.Profile.Login, user.Profile.Email}, err
}

func (a *oktaActions) Act(ctx context.Context, action core.ActionType, id string) (string, error) {
	user, err := a.read(ctx, id)
	if err != nil {
		return "", err
	}
	switch action {
	case core.ActionEndSessions:
		return "all Okta sessions ended; sessions of single applications can go on", a.call(ctx, http.MethodDelete, id+"/sessions", nil)
	case core.ActionSuspendUser:
		if user.Status == "SUSPENDED" {
			return "the account was already suspended", nil
		}
		return "account suspended", a.call(ctx, http.MethodPost, id+"/lifecycle/suspend", nil)
	case core.ActionRequireNewPassword:
		return "a new password is required at the next sign-in", a.call(ctx, http.MethodPost, id+"/lifecycle/expire_password", nil)
	}
	return "", fmt.Errorf("Okta cannot do %q", action)
}
