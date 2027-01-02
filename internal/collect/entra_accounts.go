package collect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
	"github.com/1sec-project/1sec/internal/core"
)

// The account review of Microsoft Entra ID. Fields and permissions follow the
// public description of Microsoft Graph; no live tenant was used.

const (
	entraMaxGroups  = 100 // groups with a role that are asked for their members
	entraSecretSoon = 30 * 24 * time.Hour
)

// entraSuccessSince is when Microsoft began to note the last successful sign-in.
var entraSuccessSince = time.Date(2023, 12, 1, 0, 0, 0, 0, time.UTC)

// list reads every page of a list. more returns false to stop early.
func (c *EntraCollector) list(ctx context.Context, path string, more func(json.RawMessage) bool) error {
	base := c.graph + "/v1.0/" + path
	waits := 0
	for next := base; next != ""; {
		var page struct {
			Value []json.RawMessage `json:"value"`
			Next  string            `json:"@odata.nextLink"`
		}
		err := c.get(ctx, http.MethodGet, next, &page)
		var refused entraStatus
		if errors.As(err, &refused) && refused.wait > 0 && refused.wait <= time.Minute && waits < 5 {
			waits++
			select {
			case <-time.After(refused.wait):
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err != nil {
			return err
		}
		for _, entry := range page.Value {
			if !more(entry) {
				return nil
			}
		}
		if next = page.Next; next != "" && !sameGraphLog(next, base) {
			return errors.New("the link to the next page leads somewhere else")
		}
	}
	return nil
}

type entraUser struct {
	ID       string    `json:"id"`
	Name     string    `json:"userPrincipalName"`
	Mail     string    `json:"mail"`
	Enabled  *bool     `json:"accountEnabled"`
	Kind     string    `json:"userType"`
	Synced   bool      `json:"onPremisesSyncEnabled"`
	Created  time.Time `json:"createdDateTime"`
	Password time.Time `json:"lastPasswordChangeDateTime"`
	SignIns  *struct {
		Good  time.Time `json:"lastSuccessfulSignInDateTime"`
		Tried time.Time `json:"lastSignInDateTime"` // also refused ones
		Alone time.Time `json:"lastNonInteractiveSignInDateTime"`
	} `json:"signInActivity"`
}

func (c *EntraCollector) accounts(ctx context.Context) (list []accounts.Account, notes []string, err error) {
	source := "entra:" + c.tenant
	note := func(text string, err error) { notes = append(notes, fmt.Sprintf("%s (%v)", text, err)) }

	const fields = "users?$top=500&$select=id,userPrincipalName,mail,accountEnabled,userType,createdDateTime,lastPasswordChangeDateTime"
	var users []entraUser
	unreadable := 0
	read := func(path string) error {
		users, unreadable = nil, 0
		return c.list(ctx, path, func(raw json.RawMessage) bool {
			var u entraUser
			if json.Unmarshal(raw, &u) != nil || u.ID == "" {
				unreadable++
				return true
			}
			users = append(users, u)
			return len(users) < maxReviewed
		})
	}
	err = read(fields + ",signInActivity")
	known := err == nil
	var refused entraStatus
	if errors.As(err, &refused) && (refused.code == http.StatusForbidden || refused.code == http.StatusBadRequest) {
		note("the last sign-ins are unknown; they need a P1 or P2 licence and the permission AuditLog.Read.All", err)
		err = read(fields)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("the users need the permission User.Read.All: %w", err)
	}
	if len(users) >= maxReviewed {
		notes = append(notes, fmt.Sprintf("only the first %d users were read", len(users)))
	}
	if unreadable > 0 {
		notes = append(notes, fmt.Sprintf("%d users could not be read", unreadable))
	}

	second := map[string]bool{}
	err = c.list(ctx, "reports/authenticationMethods/userRegistrationDetails", func(raw json.RawMessage) bool {
		var u struct {
			ID  string `json:"id"`
			MFA *bool  `json:"isMfaRegistered"`
		}
		if json.Unmarshal(raw, &u) == nil && u.MFA != nil {
			second[u.ID] = *u.MFA
		}
		return len(second) < 2*maxReviewed
	})
	if err != nil {
		note("the second factors are unknown; they need a P1 or P2 licence and the permission AuditLog.Read.All", err)
	}
	admins, complete, adminErr := c.admins(ctx)
	switch {
	case adminErr != nil:
		note("the administrators are unknown; they need the permission RoleManagement.Read.Directory", adminErr)
	case !complete:
		notes = append(notes, "not every group with an administrator role could be read, so it is unknown who is no administrator; add the permission GroupMember.ReadBasic.All")
	}
	if adminErr == nil {
		notes = append(notes, "a role that a person may switch on for some hours does not count until it is on")
	}

	for _, u := range users {
		guest := strings.EqualFold(u.Kind, "Guest")
		a := accounts.Account{Source: source, Name: cmp.Or(u.Name, u.ID), Email: u.Mail, Enabled: u.Enabled, Created: accounts.At(u.Created)}
		if !guest { // a guest has both at home
			a.PasswordChanged = accounts.At(u.Password)
		}
		if yes, told := second[u.ID]; told && (yes || !guest) {
			a.SecondFactor = accounts.Is(yes)
		}
		if admins[u.ID] {
			a.Admin = accounts.Yes()
		} else if adminErr == nil && complete {
			a.Admin = accounts.No()
		}
		if u.SignIns != nil && !u.SignIns.Good.IsZero() {
			a.LastUsed, a.Used = accounts.At(u.SignIns.Good), accounts.Yes()
		} else if known && !u.Created.IsZero() && u.Created.After(entraSuccessSince) {
			a.Used = accounts.No()
		} else if u.SignIns != nil {
			// Maybe these only tried. Nobody got in later than that.
			tried := u.SignIns.Tried
			if u.SignIns.Alone.After(tried) {
				tried = u.SignIns.Alone
			}
			a.LastUsed = accounts.At(tried)
		}
		list = append(list, a)
	}

	apps, more, err := c.apps(ctx, source, admins)
	if err != nil {
		note("the secrets of apps are unknown; they need the permission Application.Read.All", err)
	}
	return append(list, apps...), append(notes, more...), nil
}

// admins lists who has an administrator role: users by ID, apps by their
// application ID. complete is false when a part could not be read.
func (c *EntraCollector) admins(ctx context.Context) (admins map[string]bool, complete bool, err error) {
	roles := map[string]bool{}
	err = c.list(ctx, "roleManagement/directory/roleDefinitions?$select=id,displayName", func(raw json.RawMessage) bool {
		var role struct {
			ID   string `json:"id"`
			Name string `json:"displayName"`
		}
		if json.Unmarshal(raw, &role) == nil && core.AdminRole(role.Name) > core.NoAdmin {
			roles[role.ID] = true
		}
		return len(roles) < maxReviewed
	})
	if err != nil {
		return nil, false, err
	}
	admins, complete = map[string]bool{}, true
	var groups []string
	err = c.list(ctx, "roleManagement/directory/roleAssignments?$expand=principal", func(raw json.RawMessage) bool {
		var given struct {
			Who       string `json:"principalId"`
			Role      string `json:"roleDefinitionId"`
			Principal struct {
				Kind  string `json:"@odata.type"`
				AppID string `json:"appId"`
			} `json:"principal"`
		}
		if json.Unmarshal(raw, &given) != nil {
			complete = false
			return true
		}
		if !roles[given.Role] {
			return true
		}
		switch strings.ToLower(given.Principal.Kind) {
		case "#microsoft.graph.user":
			admins[given.Who] = true
		case "#microsoft.graph.group":
			if !slices.Contains(groups, given.Who) {
				groups = append(groups, given.Who)
			}
		case "#microsoft.graph.serviceprincipal":
			if given.Principal.AppID != "" {
				admins[given.Principal.AppID] = true
			}
		default:
			admins[given.Who], complete = true, false
		}
		return len(admins) < maxReviewed
	})
	if err != nil {
		return nil, false, err
	}
	if len(groups) > entraMaxGroups {
		groups, complete = groups[:entraMaxGroups], false
	}
	for _, id := range groups {
		if !entraID.MatchString(id) {
			complete = false
			continue
		}
		err := c.list(ctx, "groups/"+id+"/transitiveMembers?$select=id&$top=999", func(raw json.RawMessage) bool {
			var member struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(raw, &member) == nil && member.ID != "" {
				admins[member.ID] = true
			}
			return len(admins) < maxReviewed
		})
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		complete = complete && err == nil
	}
	return admins, complete, nil
}

// apps lists the own app registrations that have a secret or a certificate.
func (c *EntraCollector) apps(ctx context.Context, source string, admins map[string]bool) (list []accounts.Account, notes []string, err error) {
	type key struct {
		From *time.Time `json:"startDateTime"`
		To   *time.Time `json:"endDateTime"`
	}
	var over, soon []string
	now := time.Now()
	err = c.list(ctx, "applications?$top=999&$select=id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials", func(raw json.RawMessage) bool {
		var app struct {
			AppID   string    `json:"appId"`
			Name    string    `json:"displayName"`
			Created time.Time `json:"createdDateTime"`
			Secrets []key     `json:"passwordCredentials"`
			Keys    []key     `json:"keyCredentials"`
		}
		if json.Unmarshal(raw, &app) != nil {
			return true
		}
		var oldest, last time.Time
		active, had := false, false
		for _, k := range append(app.Secrets, app.Keys...) {
			had = true
			if k.To != nil && k.To.Before(now) {
				continue
			}
			if k.From != nil && (oldest.IsZero() || k.From.Before(oldest)) {
				oldest = *k.From
			}
			if k.To == nil {
				last = now.Add(2 * entraSecretSoon) // it never runs out
			} else if k.To.After(last) {
				last = *k.To
			}
			active = true
		}
		name := oktaLabel(cmp.Or(app.Name, app.AppID))
		switch {
		case !had:
			return true
		case !active:
			over = append(over, name)
			return true
		case last.Before(now.Add(entraSecretSoon)):
			soon = append(soon, name)
		}
		a := accounts.Account{Source: source, Name: "app " + name, Enabled: accounts.Yes(), Created: accounts.At(app.Created), KeyChanged: accounts.At(oldest)}
		if admins[app.AppID] {
			a.Admin = accounts.Yes()
		}
		list = append(list, a)
		return len(list) < maxReviewed
	})
	if err != nil {
		return nil, nil, err
	}
	tell := func(names []string, one, many string) {
		if len(names) > 0 {
			slices.Sort(names)
			text := strings.Join(names[:min(len(names), 10)], ", ")
			if len(names) > 10 {
				text += fmt.Sprintf(" and %d more", len(names)-10)
			}
			notes = append(notes, map[bool]string{true: one, false: many}[len(names) == 1]+text)
		}
	}
	tell(soon, "the last secret of this app runs out within 30 days: ", "the last secret of these apps runs out within 30 days: ")
	tell(over, "every secret of this app has run out: ", "every secret of these apps has run out: ")
	return list, notes, nil
}

// entraActions ends sessions and turns accounts off with its own app
// registration. It follows the public description of Microsoft Graph and has
// not run against a real tenant.
type entraActions struct{ tenant, login, graph string }

func newEntraActions(address string) (core.IdentityProvider, error) {
	c := NewEntraCollector(address, "")
	if err := c.useApp("ENTRA_WRITE_CLIENT_ID", "ENTRA_WRITE_CLIENT_SECRET"); err != nil {
		return nil, err
	}
	if strings.EqualFold(c.id, os.Getenv("ENTRA_CLIENT_ID")) {
		return nil, errors.New("actions in Entra ID need another app registration than the one that reads the log")
	}
	return &entraActions{c.tenant, c.login, c.graph}, nil
}

func (a *entraActions) Tenant() string { return oktaLabel(a.tenant) }

// client signs in for each step, so two actions never share a token.
func (a *entraActions) client() (*EntraCollector, error) {
	c := NewEntraCollector(a.tenant, "")
	c.login, c.graph = a.login, a.graph
	return c, c.useApp("ENTRA_WRITE_CLIENT_ID", "ENTRA_WRITE_CLIENT_SECRET")
}

// Self is the app. No person can have this ID.
func (a *entraActions) Self(context.Context) (string, error) {
	c, err := a.client()
	return c.id, err
}

func (a *entraActions) read(ctx context.Context, id string) (*EntraCollector, string, entraUser, error) {
	var user entraUser
	if !entraID.MatchString(id) {
		return nil, "", user, errors.New("this is not the ID of a user")
	}
	c, err := a.client()
	if err != nil {
		return nil, "", user, err
	}
	path := c.graph + "/v1.0/users/" + id
	if err = c.get(ctx, http.MethodGet, path+"?"+url.Values{"$select": {"id,userPrincipalName,mail,accountEnabled,userType,onPremisesSyncEnabled"}}.Encode(), &user); err == nil && !strings.EqualFold(user.ID, id) {
		err = errors.New("Entra ID answered with another account")
	}
	return c, path, user, err
}

func (a *entraActions) User(ctx context.Context, id string) ([]string, error) {
	_, _, user, err := a.read(ctx, id)
	return []string{user.Name, user.Mail}, err
}

func (a *entraActions) Act(ctx context.Context, action core.ActionType, id string) (string, error) {
	c, path, user, err := a.read(ctx, id)
	if err != nil {
		return "", err
	}
	send := func(method, path string, body any) error {
		err := c.send(ctx, method, path, body)
		var refused entraStatus
		if errors.As(err, &refused) && refused.code == http.StatusForbidden {
			return fmt.Errorf("%w: the app has no right to do this, or the account is an administrator", err)
		}
		return err
	}
	switch action {
	case core.ActionEndSessions:
		if strings.EqualFold(user.Kind, "Guest") {
			return "", errors.New("this is a guest, whose sessions only the home organization can end; suspend_user keeps the guest out of yours")
		}
		return "all sessions end within some minutes; an access token that an application holds works until it expires",
			send(http.MethodPost, path+"/revokeSignInSessions", nil)
	case core.ActionSuspendUser:
		if user.Enabled != nil && !*user.Enabled {
			return "the account was already turned off", nil
		}
		done := "account turned off"
		if user.Synced {
			done += "; it comes from your own directory, so turn it off there too, or the next synchronization can turn it on again"
		}
		return done, send(http.MethodPatch, path, map[string]any{"accountEnabled": false})
	}
	return "", fmt.Errorf("Entra ID cannot do %q", action)
}
