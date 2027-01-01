package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

// KeycloakCollector reads the sign-in and administrator events that a Keycloak
// realm keeps. Every event is observation-only, as with Okta.
//
// Config:
//
//	type: keycloak
//	log_path: "https://sso.example.com/realms/corp"
//
// Environment:
//
//	KEYCLOAK_CLIENT_ID, KEYCLOAK_CLIENT_SECRET: a client of that realm with a
//	service account that has the roles view-events and view-users, and the
//	client scope kc-admin-api where Keycloak has one
//
// Keycloak gives the newest entries first. Each poll reads back to the last one
// it knows, and then sends the new ones in the order of their time.
type KeycloakCollector struct {
	pollLoop
	target     string
	tag        string
	client     keycloakClient
	stateFile  string
	state      keycloakState
	seen       *lru.Cache[string, struct{}]
	users      *lru.Cache[string, keycloakUser]
	checked    time.Time // when the settings of the event log were read
	saved      bool      // the realm keeps both logs
	lookups    int       // questions about one user or group in this poll
	lastChange map[string]int64
	warned     map[string]bool
	askedRoles bool
}

const (
	keycloakPage       = 500
	keycloakMaxPages   = 40
	keycloakMaxBytes   = 16 << 20
	keycloakMaxUsers   = 20000
	keycloakMaxLookups = 200
	keycloakOverlap    = 2 * time.Minute // another server of the cluster may write late
	keycloakSettings   = time.Hour
	keycloakStateVers  = 1
)

type keycloakState struct {
	Version   int                     `json:"version"`
	Cursor    int64                   `json:"cursor"` // milliseconds
	Seen      []string                `json:"seen"`   // oldest first
	Users     map[string]keycloakUser `json:"users"`  // needed to tell what a change changed
	UsersRead bool                    `json:"users_read"`
	LogOn     bool                    `json:"log_on"`
}

type keycloakUser struct {
	Name    string `json:"username,omitempty"`
	Email   string `json:"email,omitempty"`
	Enabled *bool  `json:"enabled,omitempty"`
}

func NewKeycloakCollector(target, tag string) *KeycloakCollector {
	seen, _ := lru.New[string, struct{}](oktaMaxSeen)
	users, _ := lru.New[string, keycloakUser](keycloakMaxUsers)
	return &KeycloakCollector{
		pollLoop: pollLoop{interval: time.Minute, pause: oktaCatchUpPause},
		target:   strings.TrimSpace(target), tag: cmp.Or(tag, "keycloak"),
		seen: seen, users: users, lastChange: map[string]int64{}, warned: map[string]bool{},
	}
}

func (c *KeycloakCollector) Name() string { return "keycloak:" + c.target }

func (c *KeycloakCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.target + "\x00" + c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("keycloak-%x.json", hash[:16]))
	}
}

func (c *KeycloakCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.prepare(); err != nil {
		return err
	}
	c.pollLoop.start(ctx, func(ctx context.Context) string { return c.poll(ctx, bus.PublishEvent, logger) })
	return nil
}

func (c *KeycloakCollector) prepare() error {
	var err error
	if c.client, err = newKeycloakClient(c.target, os.Getenv("KEYCLOAK_CLIENT_ID"), os.Getenv("KEYCLOAK_CLIENT_SECRET")); err != nil {
		return err
	}
	if err := loadPollState(c.stateFile, &c.state); err != nil {
		return fmt.Errorf("keycloak: %w", err)
	}
	if c.state.Version != 0 && c.state.Version != keycloakStateVers {
		return errors.New("the Keycloak checkpoint comes from another version of 1-SEC; move it away to start again")
	}
	for _, id := range c.state.Seen {
		c.seen.Add(id, struct{}{})
	}
	for id, user := range c.state.Users {
		c.users.Add(id, user)
	}
	c.state.Seen, c.state.Users = nil, nil
	return nil
}

func (c *KeycloakCollector) save() error {
	state := c.state
	state.Version, state.Seen, state.Users = keycloakStateVers, c.seen.Keys(), map[string]keycloakUser{}
	for _, id := range c.users.Keys() {
		state.Users[id], _ = c.users.Peek(id)
	}
	return savePollState(c.stateFile, state)
}

// keycloakRow is one entry of either log.
type keycloakRow struct {
	ID      string            `json:"id"`
	Time    int64             `json:"time"`
	Type    string            `json:"type"`
	Client  string            `json:"clientId"`
	User    string            `json:"userId"`
	Session string            `json:"sessionId"`
	IP      string            `json:"ipAddress"`
	Error   string            `json:"error"`
	Details map[string]string `json:"details"`

	Operation      string `json:"operationType"`
	Resource       string `json:"resourceType"`
	Path           string `json:"resourcePath"`
	Representation string `json:"representation"`
	Auth           struct {
		User string `json:"userId"`
		IP   string `json:"ipAddress"`
	} `json:"authDetails"`

	admin bool
}

func (c *KeycloakCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) (state string) {
	changed := false
	defer func() {
		if changed {
			if err := c.save(); err != nil {
				logger.Error().Err(err).Str("source", c.Name()).Msg("the place in the Keycloak log cannot be saved; events may repeat after a restart")
				if state == "current" {
					state = "checkpoint_failed"
				}
			}
		}
		if ctx.Err() != nil {
			state = "stopped"
		}
	}()
	failed := func(err error) string {
		if ctx.Err() == nil {
			logger.Error().Err(err).Str("source", c.Name()).Msg("reading Keycloak failed")
		}
		return keycloakProblem(err)
	}
	c.lookups = 0
	now := time.Now()
	if c.state.Cursor == 0 {
		c.state.Cursor, changed = now.Add(-oktaFirstLookback).UnixMilli(), true
	}
	if time.UnixMilli(c.state.Cursor).After(now.Add(5 * time.Minute)) {
		logger.Error().Msg("the clock is behind the last Keycloak entry read; waiting for the right time")
		return "clock_behind"
	}
	if !c.state.UsersRead {
		if err := c.readUsers(ctx); keycloakProblem(err) == "role_missing" {
			c.once(logger, "users", "Keycloak does not give the list of users, so some changes of accounts cannot be told; add the role view-users")
		} else if err != nil {
			return failed(err) // asked again at the next poll
		}
		c.state.UsersRead, changed = true, true
	}
	if !c.askedRoles {
		if shown, err := c.client.showsRoles(ctx); err == nil {
			if c.askedRoles = true; !shown {
				logger.Warn().Msg(keycloakRolesHidden)
			}
		}
	}

	rows, whole, err := c.newRows(ctx)
	if err != nil {
		return failed(err)
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return "stopped"
		}
		for _, event := range c.events(ctx, row) {
			c.finish(event, row)
			if err := publish(event); err != nil {
				logger.Error().Err(err).Str("source", c.Name()).Msg("a Keycloak event could not be published; it is read again")
				return "publish_failed"
			}
		}
		c.seen.Add(row.ID, struct{}{})
		changed = true
		if row.Time > c.state.Cursor && row.Time <= time.Now().UnixMilli() {
			c.state.Cursor = row.Time
		}
	}
	if now.Sub(c.checked) >= keycloakSettings {
		if err := c.checkLog(ctx, publish, logger); err != nil {
			return failed(err)
		}
		c.checked, changed = now, true
	}
	switch {
	case !whole:
		logger.Error().Str("source", c.Name()).Int("read", len(rows)).Msg("Keycloak had more new entries than one poll may read; the oldest ones were not read")
		return "partial_response"
	case !c.saved:
		return "log_off"
	}
	return "current"
}

func (c *KeycloakCollector) once(logger zerolog.Logger, key, text string) {
	if !c.warned[key] {
		c.warned[key] = true
		logger.Warn().Str("source", c.Name()).Msg(text)
	}
}

// checkLog looks whether the realm keeps its logs. Without them there is nothing
// to read, and a thief with administrator rights turns them off first.
func (c *KeycloakCollector) checkLog(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) error {
	var on struct {
		Events  bool `json:"eventsEnabled"`
		Admin   bool `json:"adminEventsEnabled"`
		Details bool `json:"adminEventsDetailsEnabled"`
	}
	if err := c.client.get(ctx, "/events/config", nil, &on); err != nil {
		return err
	}
	c.saved = on.Events && on.Admin && on.Details
	if !c.saved {
		logger.Warn().Str("source", c.Name()).Bool("user_events", on.Events).Bool("admin_events", on.Admin).Bool("representation", on.Details).
			Msg("this Keycloak realm does not keep all events; turn on saving user events, admin events and their representation under Realm settings, Events")
		if c.state.LogOn {
			event := c.event("provider_warning", core.SeverityLow, map[string]string{"warning": "log_turned_off"})
			event.Summary = "Keycloak event log turned off"
			if err := publish(event); err != nil {
				return err
			}
		}
	}
	c.state.LogOn = c.saved
	return nil
}

func (c *KeycloakCollector) readUsers(ctx context.Context) error {
	for first := 0; first < keycloakMaxUsers; first += keycloakPage {
		var page []struct {
			ID string `json:"id"`
			keycloakUser
		}
		query := url.Values{"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(keycloakPage)}, "briefRepresentation": {"true"}}
		if err := c.client.get(ctx, "/users", query, &page); err != nil {
			return err
		}
		for _, user := range page {
			c.users.Add(user.ID, user.keycloakUser)
		}
		if len(page) < keycloakPage {
			break
		}
	}
	return nil
}

// newRows returns the unknown entries of both logs, oldest first. whole is false
// when there were more than one poll may read.
func (c *KeycloakCollector) newRows(ctx context.Context) (rows []keycloakRow, whole bool, err error) {
	whole = true
	back := c.state.Cursor - keycloakOverlap.Milliseconds()
	for _, log := range []string{"/events", "/admin-events"} {
		reached := false
		for page := 0; page < keycloakMaxPages && !reached; page++ {
			var raw []json.RawMessage
			query := url.Values{"first": {strconv.Itoa(page * keycloakPage)}, "max": {strconv.Itoa(keycloakPage)}}
			if err := c.client.get(ctx, log, query, &raw); err != nil {
				return nil, false, err
			}
			reached = len(raw) < keycloakPage
			for _, data := range raw {
				var row keycloakRow
				if json.Unmarshal(data, &row) != nil || row.Time == 0 {
					whole = false
					continue
				}
				if row.Time < back {
					reached = true
					continue
				}
				if row.ID = oktaLabel(row.ID); row.ID == "" { // before Keycloak 25
					sum := sha256.Sum256(data)
					row.ID = fmt.Sprintf("%x", sum[:16])
				}
				row.admin = row.Operation != ""
				if !c.seen.Contains(row.ID) {
					rows = append(rows, row)
				}
			}
		}
		whole = whole && reached
	}
	slices.Reverse(rows) // entries of the same millisecond keep their order too
	slices.SortStableFunc(rows, func(a, b keycloakRow) int { return cmp.Compare(a.Time, b.Time) })
	// New entries move the pages while they are read, so one can come twice.
	ids := map[string]bool{}
	rows = slices.DeleteFunc(rows, func(r keycloakRow) bool { twice := ids[r.ID]; ids[r.ID] = true; return twice })
	return rows, whole, nil
}

func (c *KeycloakCollector) event(kind string, severity core.Severity, details map[string]string) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, kind, severity, "Keycloak "+kind)
	event.Source, event.ObservationOnly = "collector:"+c.tag, true
	for key, value := range details {
		if value = oktaLabel(value); value != "" {
			event.Details[key] = value
		}
	}
	event.Details["provider"], event.Details["tenant_id"] = "keycloak", c.client.tenant
	return event
}

func (c *KeycloakCollector) finish(event *core.SecurityEvent, row keycloakRow) {
	event.Details["keycloak_event_id"] = row.ID
	event.Details["event_time"] = time.UnixMilli(row.Time).UTC().Format(time.RFC3339Nano)
	event.Summary = strings.TrimSpace("Keycloak " + oktaLabel(cmp.Or(row.Type, row.Operation+" "+row.Resource)))
	if ip, err := netip.ParseAddr(cmp.Or(row.IP, row.Auth.IP)); err == nil && ip.Zone() == "" {
		event.SourceIP = ip.Unmap().String()
	}
	core.MarkProviderAccount(event, "keycloak")
	if actor, _ := event.Details["actor_id"].(string); c.users.Contains(actor) { // and not of another realm
		core.MarkProviderActor(event, "keycloak")
	}
}

func (c *KeycloakCollector) events(ctx context.Context, row keycloakRow) []*core.SecurityEvent {
	if row.admin {
		return c.adminEvents(ctx, row)
	}
	return c.userEvents(row)
}

// again is true for the second record of one change. Keycloak 26 writes the old
// and the new name of some events.
func (c *KeycloakCollector) again(user, change string, at int64) bool {
	key := user + " " + change
	last, known := c.lastChange[key]
	if len(c.lastChange) > 1000 {
		clear(c.lastChange)
	}
	c.lastChange[key] = at
	return known && at-last < 2000
}

// keycloakNoGuess are errors of a page or a program, not of a password.
var keycloakNoGuess = []string{"expired_code", "cookie_not_found", "session_expired", "invalid_redirect_uri", "invalid_code",
	"rejected_by_user", "already_logged_in", "identity_provider_error", "client_not_found", "different_user_authenticated"}

func secondFactor(credential string) bool { return credential != "" && credential != "password" }

func (c *KeycloakCollector) userEvents(row keycloakRow) []*core.SecurityEvent {
	d := row.Details
	user, _ := c.users.Get(row.User)
	name := cmp.Or(user.Name, d["username"]) // the log holds what somebody typed
	service := strings.HasPrefix(name, "service-account-")
	info := func(kind string, details map[string]string) *core.SecurityEvent {
		event := c.event(kind, core.SeverityInfo, details)
		for key, value := range map[string]string{"user_id": row.User, "username": name, "session_id": row.Session} {
			if value = oktaLabel(value); value != "" && event.Details[key] == nil {
				event.Details[key] = value
			}
		}
		if service {
			event.Details["account_type"] = "service_account"
		}
		return event
	}
	one := func(kind string, details map[string]string) []*core.SecurityEvent {
		return []*core.SecurityEvent{info(kind, details)}
	}
	own := func(change string, details map[string]string) map[string]string {
		if details == nil {
			details = map[string]string{}
		}
		details["initiated_by"], details["actor_id"], details["action"] = row.User, row.User, change
		return details
	}
	use := func(action string) *core.SecurityEvent {
		return info("service_account_activity", map[string]string{"account_id": row.User, "action": action, "resource": row.Client})
	}
	factor := func(mutation string) []*core.SecurityEvent {
		if c.again(row.User, mutation, row.Time) {
			return nil
		}
		return one("user_updated", own(row.Type, map[string]string{"mutation_type": mutation}))
	}

	switch row.Type {
	case "LOGIN":
		details := map[string]string{"auth_method": cmp.Or(d["grant_type"], d["auth_method"]), "client_id": row.Client, "identity_provider": d["identity_provider"]}
		if d["response_type"] == "code" {
			details["interactive"] = "true" // a person at the sign-in page
		}
		events := one("auth_success", details)
		if service {
			events = append(events, use("LOGIN "+cmp.Or(d["grant_type"], "by hand")))
		}
		return events
	case "LOGIN_ERROR":
		kind := "auth_failure"
		if slices.Contains(keycloakNoGuess, row.Error) || name == "" && row.IP == "" {
			kind = "auth_attempt"
		}
		event := info(kind, map[string]string{"reason": row.Error, "auth_method": d["grant_type"], "client_id": row.Client})
		if kind == "auth_failure" {
			event.Severity = core.SeverityLow
		}
		return []*core.SecurityEvent{event}
	case "CLIENT_LOGIN":
		service = true
		return []*core.SecurityEvent{use(row.Type)}
	case "REFRESH_TOKEN":
		return one("session_activity", map[string]string{"action": row.Type})
	case "LOGOUT":
		return one("logout", nil)
	case "REGISTER":
		c.users.Add(row.User, keycloakUser{Name: name, Email: d["email"]})
		return one("user_created", map[string]string{"email": d["email"], "created_by": row.User, "source": "keycloak"})
	case "UPDATE_PASSWORD", "RESET_PASSWORD":
		if c.again(row.User, "password", row.Time) {
			return nil
		}
		return one("password_changed", own(row.Type, nil))
	case "UPDATE_TOTP":
		return factor("mfa_factor_added")
	case "REMOVE_TOTP":
		return factor("mfa_factor_removed")
	case "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL":
		switch credential := d["credential_type"]; {
		case secondFactor(credential) && row.Type == "UPDATE_CREDENTIAL":
			return factor("mfa_factor_added")
		case secondFactor(credential):
			return factor("mfa_factor_removed")
		case credential == "password" && !c.again(row.User, "password", row.Time):
			return one("password_changed", own(row.Type, nil))
		}
	case "UPDATE_EMAIL", "UPDATE_PROFILE":
		email := d["updated_email"]
		if email == "" || email == d["previous_email"] || c.again(row.User, "email "+email, row.Time) {
			return nil
		}
		user.Email = email
		c.users.Add(row.User, user)
		return one("email_changed", own(row.Type, map[string]string{"old_email": d["previous_email"], "new_email": email, "email": email}))
	case "DELETE_ACCOUNT":
		return one("user_updated", own(row.Type, map[string]string{"mutation_type": "account_deleted"}))
	case "USER_DISABLED_BY_PERMANENT_LOCKOUT":
		return one("user_updated", map[string]string{"mutation_type": "account_disabled", "action": row.Type})
	case "USER_DISABLED_BY_TEMPORARY_LOCKOUT":
		return one("user_updated", map[string]string{"mutation_type": "account_locked", "action": row.Type})
	case "IMPERSONATE":
		if c.again(row.User, "impersonation", row.Time) {
			return nil
		}
		return []*core.SecurityEvent{c.event("provider_warning", core.SeverityLow, map[string]string{"warning": "impersonation",
			"username": d["impersonator"], "target_name": cmp.Or(name, row.User)})}
	case "GRANT_CONSENT":
		return one("oauth_consent", map[string]string{"app_id": row.Client, "app_name": row.Client, "scopes": cmp.Or(d["scope"], d["consent"])})
	}
	return nil
}

func (c *KeycloakCollector) adminEvents(ctx context.Context, row keycloakRow) []*core.SecurityEvent {
	parts := strings.Split(row.Path, "/")
	actor := row.Auth.User
	by, _ := c.users.Get(actor) // empty for an administrator of another realm
	if row.Error != "" {
		return nil // nothing changed
	}
	one := func(kind string, details map[string]string) []*core.SecurityEvent {
		event := c.event(kind, core.SeverityLow, details)
		for key, value := range map[string]string{"actor_id": actor, "initiated_by": actor, "actor": by.Name, "action": row.Operation + " " + row.Resource,
			"method": "admin console or API"} {
			if value = oktaLabel(value); value != "" && event.Details[key] == nil {
				event.Details[key] = value
			}
		}
		return []*core.SecurityEvent{event}
	}
	warning := func(kind, target string) []*core.SecurityEvent {
		return one("provider_warning", map[string]string{"warning": kind, "user_id": actor, "username": by.Name, "target_name": target})
	}

	if len(parts) < 2 || parts[0] != "users" {
		switch {
		case row.Operation == "UPDATE" && row.Path == "events/config":
			var now struct {
				Events *bool `json:"eventsEnabled"`
				Admin  *bool `json:"adminEventsEnabled"`
			}
			c.checked = time.Time{}
			if json.Unmarshal([]byte(row.Representation), &now) == nil && (now.Events != nil && !*now.Events || now.Admin != nil && !*now.Admin) {
				c.state.LogOn = false // told here, with the name of the administrator
				return warning("log_turned_off", c.client.realm)
			}
		case row.Operation == "CREATE" && row.Resource == "IDENTITY_PROVIDER" && len(parts) == 3:
			return warning("identity_provider_added", parts[2])
		case row.Operation == "CREATE" && row.Resource == "CLIENT" && len(parts) == 2:
			var made struct {
				ClientID string `json:"clientId"`
				Service  bool   `json:"serviceAccountsEnabled"`
			}
			if json.Unmarshal([]byte(row.Representation), &made) == nil && made.Service {
				return warning("api_token_created", made.ClientID)
			}
		case parts[0] == "groups" && len(parts) > 2 && strings.HasSuffix(row.Resource, "_ROLE_MAPPING"):
			if roles := roleNames(row.Representation); roles != "" {
				return c.role(one, row.Operation, roles, map[string]string{"user_id": parts[1], "group_id": parts[1], "granted_by": actor})
			}
		}
		return nil
	}

	id := parts[1]
	old, known := c.users.Get(id)
	who := func(more map[string]string) map[string]string {
		more["user_id"], more["username"] = id, old.Name
		return more
	}
	switch {
	// A partial import records each user as a change of the realm.
	case (row.Resource == "USER" || row.Resource == "REALM") && len(parts) == 2:
		var now struct {
			keycloakUser
			First string `json:"firstName"`
			Last  string `json:"lastName"`
		}
		if row.Operation == "DELETE" {
			c.users.Remove(id)
			return one("user_updated", who(map[string]string{"mutation_type": "account_deleted"}))
		}
		if json.Unmarshal([]byte(row.Representation), &now) != nil {
			return nil
		}
		next := now.keycloakUser
		next.Name, next.Email = cmp.Or(next.Name, old.Name), cmp.Or(next.Email, old.Email)
		if next.Enabled == nil {
			next.Enabled = old.Enabled
		}
		c.users.Add(id, next)
		before := old
		old = next
		if row.Operation == "CREATE" {
			return one("user_created", who(map[string]string{"email": next.Email, "name": strings.TrimSpace(now.First + " " + now.Last),
				"created_by": actor, "source": "keycloak"}))
		}
		var events []*core.SecurityEvent
		if next.Enabled != nil && (before.Enabled == nil || *before.Enabled != *next.Enabled) {
			mutation := "account_disabled"
			if *next.Enabled {
				mutation = "account_enabled"
			}
			events = one("user_updated", who(map[string]string{"mutation_type": mutation}))
		}
		if known && before.Email != "" && next.Email != before.Email {
			events = append(events, one("email_changed", who(map[string]string{"old_email": before.Email, "new_email": next.Email, "email": next.Email}))...)
		}
		return events
	case strings.HasSuffix(row.Resource, "_ROLE_MAPPING"):
		if roles := roleNames(row.Representation); roles != "" {
			return c.role(one, row.Operation, roles, who(map[string]string{"granted_by": actor}))
		}
	case row.Resource == "GROUP_MEMBERSHIP" && row.Operation == "CREATE" && len(parts) == 4:
		if roles := c.groupRoles(ctx, parts[3]); core.AdminRole(roles) > core.NoAdmin {
			return c.role(one, row.Operation, roles, who(map[string]string{"granted_by": actor, "group_id": parts[3]}))
		}
	case row.Operation != "ACTION":
	case len(parts) == 3 && parts[2] == "reset-password":
		return one("password_reset", who(map[string]string{}))
	case len(parts) == 3 && parts[2] == "logout":
		return one("logout", who(map[string]string{"session_scope": "all"}))
	case len(parts) == 3 && parts[2] == "impersonation" && !c.again(id, "impersonation", row.Time):
		return warning("impersonation", cmp.Or(old.Name, id))
	case len(parts) == 3 && parts[2] == "disable-credential-types":
		var types []string
		if json.Unmarshal([]byte(row.Representation), &types) == nil && slices.ContainsFunc(types, secondFactor) {
			return one("user_updated", who(map[string]string{"mutation_type": "mfa_factors_reset"}))
		}
	case len(parts) == 4 && parts[2] == "credentials":
		return one("user_updated", who(map[string]string{"mutation_type": c.removedCredential(ctx, id)}))
	}
	return nil
}

// role reports roles that were given or taken.
func (c *KeycloakCollector) role(one func(string, map[string]string) []*core.SecurityEvent, operation, roles string, details map[string]string) []*core.SecurityEvent {
	switch operation {
	case "CREATE":
		details["new_role"] = roles
	case "DELETE":
		details["old_role"], details["new_role"] = roles, "none"
	default:
		return nil
	}
	return one("role_change", details)
}

// roleNames lists the roles of a mapping. The ones that lead to power come
// first, because a long list is cut.
func roleNames(representation string) string {
	var roles []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal([]byte(representation), &roles) != nil {
		return ""
	}
	names := []string{}
	for _, role := range roles {
		if name := oktaLabel(role.Name); name != "" {
			names = append(names, strings.ReplaceAll(name, ",", " "))
		}
	}
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(core.AdminRole(b), core.AdminRole(a)) })
	list := ""
	for _, name := range names {
		if len(list)+len(name) > oktaMaxLabel-2 {
			break
		}
		if list != "" {
			list += ", "
		}
		list += name
	}
	return list
}

func (c *KeycloakCollector) lookup() bool { c.lookups++; return c.lookups <= keycloakMaxLookups }

func (c *KeycloakCollector) groupRoles(ctx context.Context, group string) string {
	if !c.lookup() {
		return ""
	}
	names, _ := c.client.roles(ctx, "/groups/"+url.PathEscape(group)+"/role-mappings")
	return names
}

// roles lists the roles of a user or a group, the strongest first.
func (k *keycloakClient) roles(ctx context.Context, path string) (string, error) {
	type mapping struct {
		Name string `json:"name"`
	}
	var roles struct {
		Realm   []mapping `json:"realmMappings"`
		Clients map[string]struct {
			Roles []mapping `json:"mappings"`
		} `json:"clientMappings"`
	}
	if err := k.get(ctx, path, nil, &roles); err != nil {
		return "", err
	}
	k.realmRoles = k.realmRoles || len(roles.Realm) > 0
	all := roles.Realm
	for _, client := range roles.Clients {
		all = append(all, client.Roles...)
	}
	data, _ := json.Marshal(all)
	return roleNames(string(data)), nil
}

const keycloakRolesHidden = "Keycloak does not show every role to this client, so a new member of an administrator group can go unnoticed, and the account check cannot tell who is an administrator; add the roles view-clients and view-realm of realm-management"

// showsRoles tells whether Keycloak lets this client see the administrator
// roles. Without that right it leaves them out of its answers and says nothing.
func (k *keycloakClient) showsRoles(ctx context.Context) (bool, error) {
	name := "realm-management"
	if k.realm == "master" {
		name = "master-realm"
	}
	var found []struct {
		ID string `json:"id"`
	}
	err := k.get(ctx, "/clients", url.Values{"clientId": {name}}, &found)
	if keycloakProblem(err) == "role_missing" {
		err = nil
	}
	return len(found) > 0, err
}

// removedCredential works out what an administrator removed. Keycloak names only
// its ID, so it looks at what is left: with a password still there, it was
// another method.
func (c *KeycloakCollector) removedCredential(ctx context.Context, user string) string {
	var left []struct {
		Type string `json:"type"`
	}
	if !c.lookup() || c.client.get(ctx, "/users/"+url.PathEscape(user)+"/credentials", nil, &left) != nil {
		return "credential_removed"
	}
	for _, credential := range left {
		if credential.Type == "password" {
			return "mfa_factor_removed"
		}
	}
	return "credential_removed"
}

// keycloakClient calls the administrator interface of one realm.
type keycloakClient struct {
	http       *http.Client
	root       string // https://sso.example.com/auth
	realm      string
	tenant     string
	id, secret string
	token      string
	until      time.Time
	realmRoles bool // a role of the realm was in an answer
}

func newKeycloakClient(target, id, secret string) (keycloakClient, error) {
	u, err := url.Parse(strings.TrimRight(target, "/"))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" || len(target) > 512 {
		return keycloakClient{}, errors.New("keycloak needs the address of the realm in log_path, such as https://sso.example.com/realms/corp")
	}
	root, realm, ok := strings.Cut(u.Path, "/realms/")
	if !ok || realm == "" || strings.Contains(realm, "/") || realm == "." || realm == ".." {
		return keycloakClient{}, errors.New("keycloak needs the address of the realm in log_path, such as https://sso.example.com/realms/corp")
	}
	local := strings.EqualFold(u.Hostname(), "localhost")
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		local = ip.IsLoopback()
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return keycloakClient{}, errors.New("keycloak needs https, because a secret is sent; http works only for this computer")
	}
	if id == "" || secret == "" || strings.ContainsFunc(id+secret, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return keycloakClient{}, errors.New("KEYCLOAK_CLIENT_ID and KEYCLOAK_CLIENT_SECRET are needed for Keycloak")
	}
	return keycloakClient{
		http: core.NewAuthenticatedHTTPClient(30 * time.Second),
		root: u.Scheme + "://" + u.Host + root, realm: realm, tenant: strings.ToLower(u.Host) + "/" + realm, id: id, secret: secret,
	}, nil
}

func (k *keycloakClient) signIn(ctx context.Context) error {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {k.id}, "client_secret": {k.secret}}
	address := k.root + "/realms/" + url.PathEscape(k.realm) + "/protocol/openid-connect/token"
	var answer struct {
		Token   string `json:"access_token"`
		Seconds int    `json:"expires_in"`
	}
	if err := k.call(ctx, http.MethodPost, address, strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", &answer); err != nil {
		if s, ok := err.(keycloakStatus); ok && (s == http.StatusBadRequest || s == http.StatusUnauthorized) {
			return errKeycloakClient
		}
		return fmt.Errorf("signing in to Keycloak: %w", err)
	}
	if answer.Token == "" {
		return errors.New("signing in to Keycloak: the answer holds no token")
	}
	k.token, k.until = answer.Token, time.Now().Add(time.Duration(min(max(answer.Seconds, 20), 3600)-10)*time.Second)
	return nil
}

func (k *keycloakClient) get(ctx context.Context, path string, query url.Values, into any) error {
	return k.admin(ctx, http.MethodGet, path, query, nil, into)
}

func (k *keycloakClient) admin(ctx context.Context, method, path string, query url.Values, body, into any) error {
	if time.Now().After(k.until) {
		k.token = ""
		if err := k.signIn(ctx); err != nil {
			return err
		}
	}
	address := k.root + "/admin/realms/" + url.PathEscape(k.realm) + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	var data *bytes.Reader
	kind := ""
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		data, kind = bytes.NewReader(encoded), "application/json"
	} else {
		data = bytes.NewReader(nil)
	}
	err := k.call(ctx, method, address, data, kind, into)
	if err != nil {
		k.until = time.Time{} // the next call signs in again
	}
	return err
}

type keycloakStatus int

var errKeycloakClient = errors.New("Keycloak refused the client; check its ID and its secret, and that Service accounts roles is on")

// keycloakProblem names the reason in the status, as far as Keycloak tells it.
func keycloakProblem(err error) string {
	var status keycloakStatus
	switch errors.As(err, &status); {
	case errors.Is(err, errKeycloakClient):
		return "client_refused"
	case status == http.StatusUnauthorized:
		return "token_refused"
	case status == http.StatusForbidden:
		return "role_missing"
	}
	return "fetch_failed"
}

func (s keycloakStatus) Error() string {
	text := fmt.Sprintf("Keycloak answered %d", int(s))
	switch s {
	case http.StatusUnauthorized: // the sign-in itself worked
		text += "; newer versions, such as 26.8.2, want the client scope kc-admin-api on the client, as a default scope"
	case http.StatusForbidden:
		text += "; the service account of the client lacks a role"
	}
	return text
}

func (k *keycloakClient) call(ctx context.Context, method, address string, body io.Reader, kind string, into any) error {
	req, err := http.NewRequestWithContext(ctx, method, address, body) // #nosec G704 -- the operator sets this address
	if err != nil {
		return errors.New("invalid Keycloak request address")
	}
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	if kind != "application/x-www-form-urlencoded" {
		req.Header.Set("Authorization", "Bearer "+k.token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.http.Do(req) // #nosec G704 -- the operator sets this address
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return keycloakStatus(resp.StatusCode)
	}
	if into == nil {
		return nil
	}
	data, err := core.ReadBoundedResponse(resp.Body, keycloakMaxBytes)
	if err != nil {
		return fmt.Errorf("reading the answer of Keycloak: %w", err)
	}
	if json.Unmarshal(data, into) != nil {
		return errors.New("the answer of Keycloak is not the expected JSON")
	}
	return nil
}
