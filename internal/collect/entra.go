package collect

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// This file turns the sign-in and audit records of Microsoft Entra ID into
// events. The poller and the JSON log reader share it. The records follow the
// public description of Microsoft Graph; no live tenant was used.

// entraRow is a signIn or a directoryAudit.
type entraRow struct {
	ID          string    `json:"id"`
	Created     time.Time `json:"createdDateTime"`
	User        string    `json:"userId"`
	Name        string    `json:"userPrincipalName"`
	App         string    `json:"appDisplayName"`
	AppID       string    `json:"appId"`
	IP          string    `json:"ipAddress"`
	Client      string    `json:"clientAppUsed"`
	Protocol    string    `json:"authenticationProtocol"` // not in every export
	Interactive *bool     `json:"isInteractive"`
	Agent       string    `json:"userAgent"` // only in exports
	Risk        string    `json:"riskLevelDuringSignIn"`
	RiskTypes   []string  `json:"riskEventTypes_v2"`
	Status      *struct {
		Code    json.Number `json:"errorCode"`
		Reason  string      `json:"failureReason"`
		Details string      `json:"additionalDetails"`
	} `json:"status"`
	Device struct {
		System  string `json:"operatingSystem"`
		Browser string `json:"browser"`
	} `json:"deviceDetail"`
	Place struct {
		Country string `json:"countryOrRegion"`
		Point   struct {
			Lat *float64 `json:"latitude"`
			Lon *float64 `json:"longitude"`
		} `json:"geoCoordinates"`
	} `json:"location"`
	Methods []struct {
		Method string `json:"authenticationMethod"`
	} `json:"authenticationDetails"`

	Activity  string        `json:"activityDisplayName"`
	At        time.Time     `json:"activityDateTime"`
	Result    string        `json:"result"`
	Together  string        `json:"correlationId"`
	Initiator entraActor    `json:"initiatedBy"`
	Targets   []entraTarget `json:"targetResources"`

	// A riskDetection. Microsoft finds many of these only after the sign-in.
	Finding   string    `json:"riskEventType"`
	Detected  time.Time `json:"detectedDateTime"`
	RiskLevel string    `json:"riskLevel"`
	RiskState string    `json:"riskState"`
}

type entraActor struct {
	User *struct {
		ID   string `json:"id"`
		Name string `json:"userPrincipalName"`
		IP   string `json:"ipAddress"`
	} `json:"user"`
	App *struct {
		ID      string `json:"appId"`
		Service string `json:"servicePrincipalId"`
		Name    string `json:"displayName"`
	} `json:"app"`
}

type entraTarget struct {
	ID      string `json:"id"`
	Display string `json:"displayName"`
	Type    string `json:"type"`
	Name    string `json:"userPrincipalName"`
	Changes []struct {
		Name string `json:"displayName"`
		New  string `json:"newValue"`
		Old  string `json:"oldValue"`
	} `json:"modifiedProperties"`
}

func (r *entraRow) time() time.Time {
	if r.Finding != "" {
		return r.Detected
	}
	if r.Activity != "" {
		return r.At
	}
	return r.Created
}

func (t *entraTarget) changed(name string) (now, before string) {
	plain := func(s string) string { // values are JSON inside of JSON
		var text string
		if json.Unmarshal([]byte(s), &text) == nil {
			return text
		}
		return s
	}
	for _, c := range t.Changes {
		if strings.EqualFold(c.Name, name) {
			return plain(c.New), plain(c.Old)
		}
	}
	return "", ""
}

// entraMapper remembers a little, because one change can write several records.
type entraMapper struct {
	tag, tenant string
	recent      map[string]time.Time
}

func (m *entraMapper) again(key string, at time.Time) bool {
	if m.recent == nil || len(m.recent) > 5000 {
		m.recent = map[string]time.Time{}
	}
	last, known := m.recent[key]
	m.recent[key] = at
	return known && at.Sub(last).Abs() < 2*time.Minute
}

// entraRefused are the results where somebody was not let in. Every other code is a question for
// the next step, a rule of the company or an application error, not a guess.
var entraRefused = []string{"50126", "50034", "50053", "50056", "50057"}

const entraSecondFactorFailed = "500121"

// entraNobody stands for a user that does not exist. Kept as an ID, it would make
// one person out of every wrong name.
const entraNobody = "00000000-0000-0000-0000-000000000000"

func (m *entraMapper) event(kind string, severity core.Severity, details map[string]string, row *entraRow) *core.SecurityEvent {
	event := core.NewSecurityEvent(m.tag, kind, severity, "Entra ID "+cmp.Or(oktaLabel(row.Activity), kind))
	event.Source, event.ObservationOnly = "collector:"+m.tag, true
	for key, value := range details {
		if value = oktaLabel(value); value != "" && value != entraNobody {
			event.Details[key] = value
		}
	}
	event.Details["provider"] = "entra"
	if tenant := oktaLabel(m.tenant); tenant != "" {
		event.Details["tenant_id"] = tenant
	}
	event.Details["entra_event_id"] = oktaLabel(row.ID)
	if at := row.time(); !at.IsZero() {
		event.Details["event_time"] = at.UTC().Format(time.RFC3339Nano)
	}
	ip := row.IP
	if row.Initiator.User != nil {
		ip = cmp.Or(ip, row.Initiator.User.IP)
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && addr.Zone() == "" {
		event.SourceIP = addr.Unmap().String()
	}
	return event
}

// read gives the one event of a record, or nil for daily work.
func (m *entraMapper) read(row *entraRow) *core.SecurityEvent {
	if row.Finding != "" {
		return m.finding(row)
	}
	if row.Activity != "" {
		return m.change(row)
	}
	if row.Status == nil || row.User == "" && row.Name == "" {
		return nil
	}
	return m.signIn(row)
}

// entraFindings are the findings of Microsoft with their own alert. The others
// only raise the risk level of a sign-in. The names are those of
// https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-risks
var entraFindings = []struct{ name, warning string }{
	{"attackerinTheMiddle", "attacker_in_the_middle"},
	{"anomalousToken", "stolen_token"},
	{"leakedCredentials", "leaked_password"},
}

func entraWarning(found ...string) string {
	for _, known := range entraFindings {
		if slices.ContainsFunc(found, func(name string) bool { return strings.EqualFold(name, known.name) }) {
			return known.warning
		}
	}
	return ""
}

func entraRisk(level string) string {
	if level = strings.ToLower(level); level == "low" || level == "medium" || level == "high" {
		return level
	}
	return "" // "hidden" without the licence for it
}

func (m *entraMapper) finding(row *entraRow) *core.SecurityEvent {
	warning := entraWarning(row.Finding)
	switch strings.ToLower(row.RiskState) {
	case "confirmedsafe", "remediated", "dismissed":
		return nil // somebody dealt with it
	}
	if warning == "" || row.User == "" {
		return nil
	}
	return m.event("provider_warning", core.SeverityInfo, map[string]string{"warning": warning, "user_id": row.User, "username": row.Name,
		"risk_level": entraRisk(row.RiskLevel), "country": cmp.Or(core.CountryCode(row.Place.Country), row.Place.Country)}, row)
}

func (m *entraMapper) signIn(row *entraRow) *core.SecurityEvent {
	code := row.Status.Code.String()
	worked := code == "0"
	// A program renews its access all day without the person. Old protocols,
	// passwords sent by a program and wrong passwords are written there too,
	// and they do count.
	if row.Interactive != nil && !*row.Interactive && !core.LegacySignInClient(row.Client) && !strings.EqualFold(row.Protocol, "ropc") && !slices.Contains(entraRefused, code) {
		return nil
	}
	details := map[string]string{"user_id": row.User, "username": row.Name, "app_name": row.App, "app_id": row.AppID, "client_app": row.Client,
		"authentication_protocol": row.Protocol, "risk_level": entraRisk(row.Risk), "country": cmp.Or(core.CountryCode(row.Place.Country), row.Place.Country), "result_code": code}
	kind, severity := "auth_attempt", core.SeverityInfo
	switch {
	case worked:
		kind = "auth_success"
	case code == entraSecondFactorFailed:
		kind = "mfa_attempt"
		details["success"], details["method"] = "false", "unreported"
		for _, used := range row.Methods {
			if strings.Contains(strings.ToLower(used.Method), "app notification") {
				details["method"] = "push"
			}
		}
	case slices.Contains(entraRefused, code):
		kind, severity = "auth_failure", core.SeverityLow
	}
	if !worked {
		details["reason"] = cmp.Or(oktaLabel(row.Status.Details), oktaLabel(row.Status.Reason))
	}
	if warning := entraWarning(row.RiskTypes...); worked || warning == "leaked_password" {
		details["warning"] = warning
	}
	event := m.event(kind, severity, details, row)
	if at := row.Place.Point; at.Lat != nil && at.Lon != nil && (*at.Lat != 0 || *at.Lon != 0) {
		event.Details["latitude"], event.Details["longitude"] = *at.Lat, *at.Lon
	}
	event.UserAgent = cmp.Or(oktaLabel(row.Device.Browser+" "+row.Device.System), oktaLabel(row.Agent))
	return event
}

var (
	entraScope = regexp.MustCompile(`Scope: ([^\],]*)`)
	entraDash  = strings.NewReplacer("\u2013", "-", "\u2014", "-")
)

// entraRoleGiven and entraRoleTaken are final results. A request, an approval
// or a role that somebody switches on for some hours is daily work.
var (
	entraRoleGiven = []string{"add member to role", "add eligible member to role", "add scoped member to role", "add role assignment to role definition",
		"add member to role in pim completed (permanent)", "add member to role in pim completed (timebound)", "add member to role outside of pim (permanent)",
		"add eligible member to role in pim completed (permanent)", "add eligible member to role in pim completed (timebound)"}
	entraRoleTaken = []string{"remove member from role", "remove eligible member from role", "remove scoped member from role"}
)

// entraFactors are the changes of sign-in methods.
var entraFactors = map[string]string{
	"user registered security info":  "mfa_factor_added",
	"admin registered security info": "mfa_factor_added",
	"user deleted security info":     "mfa_factor_removed",
	"admin deleted security info":    "mfa_factor_removed",
	"disable strong authentication":  "mfa_factors_reset",
}

func (m *entraMapper) change(row *entraRow) *core.SecurityEvent {
	if !strings.EqualFold(row.Result, "success") {
		return nil // nothing changed
	}
	activity := strings.ToLower(strings.TrimSpace(entraDash.Replace(row.Activity)))
	actorID, actor := "", ""
	byPIM := false
	switch by := row.Initiator; {
	case by.User != nil && (by.User.ID != "" || by.User.Name != ""):
		actorID, actor = by.User.ID, by.User.Name
	case by.App != nil:
		actorID, actor = cmp.Or(by.App.Service, by.App.ID), by.App.Name
		byPIM = by.App.Name == "MS-PIM"
	}
	var user, thing entraTarget // the person, and the group, application or policy
	for _, t := range row.Targets {
		if strings.EqualFold(t.Type, "User") || t.Name != "" {
			if user.ID == "" {
				user = t
				user.ID = cmp.Or(t.ID, t.Name)
			}
		} else if thing.ID == "" && thing.Display == "" {
			thing = t
		}
	}
	by := map[string]string{"actor_id": actorID, "initiated_by": cmp.Or(actorID, actor), "actor": actor, "action": row.Activity}
	about := func(kind string, more map[string]string) *core.SecurityEvent {
		if user.ID == "" {
			return nil
		}
		details := map[string]string{"user_id": user.ID, "username": user.Name}
		for _, list := range []map[string]string{by, more} {
			for key, value := range list {
				details[key] = value
			}
		}
		return m.event(kind, core.SeverityLow, details, row)
	}
	changed := func(mutation string) *core.SecurityEvent {
		return about("user_updated", map[string]string{"mutation_type": mutation})
	}
	warning := func(kind, target string) *core.SecurityEvent {
		if m.again(kind+" "+target, row.time()) {
			return nil
		}
		return m.event("provider_warning", core.SeverityLow, map[string]string{"warning": kind, "user_id": actorID, "username": actor, "target_name": target}, row)
	}
	allowed := func(scopes string) *core.SecurityEvent {
		if scopes = strings.Join(strings.Fields(scopes), " "); scopes == "" || m.again("consent "+thing.ID+" "+scopes, row.time()) {
			return nil
		}
		if len(scopes) > 2048 {
			scopes = scopes[:2048]
		}
		event := m.event("oauth_consent", core.SeverityLow, map[string]string{"user_id": actorID, "username": actor, "app_id": thing.ID, "app_name": thing.Display}, row)
		event.Details["scopes"] = strings.ToValidUTF8(scopes, "")
		return event
	}

	if mutation := entraFactors[activity]; mutation != "" {
		return changed(mutation)
	}
	switch {
	case slices.Contains(entraRoleGiven, activity), slices.Contains(entraRoleTaken, activity):
		if byPIM {
			return nil // PIM writes its own record when it gives a role for longer
		}
		now, before := user.changed("Role.DisplayName")
		role := cmp.Or(now, before)
		for _, t := range row.Targets { // PIM names the role as a target
			if role == "" && strings.EqualFold(t.Type, "Role") {
				role = t.Display
			}
		}
		if role == "" || m.again("role "+activity[:3]+user.ID+role, row.time()) {
			return nil
		}
		if slices.Contains(entraRoleTaken, activity) {
			return about("role_change", map[string]string{"old_role": role, "new_role": "none", "granted_by": actorID})
		}
		return about("role_change", map[string]string{"new_role": role, "granted_by": actorID})
	case activity == "add user":
		return about("user_created", map[string]string{"created_by": cmp.Or(actorID, actor), "email": user.Name, "name": user.Display, "source": "entra"})
	case activity == "delete user":
		return changed("account_deleted")
	case activity == "disable account":
		return changed("account_disabled")
	case activity == "enable account":
		return changed("account_enabled")
	case strings.HasPrefix(activity, "reset password (by admin"), activity == "reset user password":
		return about("password_reset", nil)
	case strings.HasPrefix(activity, "reset password (self"), strings.HasPrefix(activity, "change password (self"), activity == "change user password":
		return about("password_changed", nil)
	case activity == "update stsrefreshtokenvalidfrom timestamp":
		return about("logout", map[string]string{"session_scope": "all"})
	case activity == "suspicious activity reported", strings.HasPrefix(activity, "fraud reported"):
		who := cmp.Or(user.ID, actorID)
		return m.event("provider_warning", core.SeverityLow, map[string]string{"warning": "reported_by_person", "user_id": who, "username": cmp.Or(user.Name, actor)}, row)
	case activity == "consent to application":
		given, _ := thing.changed("ConsentAction.Permissions")
		scopes := ""
		for _, found := range entraScope.FindAllStringSubmatch(given, 50) {
			scopes += " " + found[1]
		}
		return allowed(scopes)
	case activity == "add delegated permission grant":
		scopes, _ := thing.changed("DelegatedPermissionGrant.Scope")
		return allowed(scopes)
	case activity == "add app role assignment to service principal":
		role, _ := thing.changed("AppRole.Value")
		if core.AdminRole(role) == core.NoAdmin {
			return allowed(role)
		}
		// With these rights the app can make itself or others administrator.
		user = entraTarget{ID: thing.ID, Name: thing.Display}
		return about("role_change", map[string]string{"new_role": role, "granted_by": actorID, "account_type": "service_account"})
	case activity == "add service principal credentials", activity == "update application - certificates and secrets management":
		return warning("api_token_created", thing.Display)
	case activity == "set federation settings on domain", activity == "set domain authentication":
		return warning("identity_provider_added", cmp.Or(thing.Display, thing.ID))
	case strings.HasSuffix(activity, "conditional access policy") || strings.HasPrefix(activity, "authentication methods policy"):
		return m.event("config_change", core.SeverityLow, map[string]string{"resource": cmp.Or(thing.ID, thing.Display, "authentication methods policy"),
			"resource_name": thing.Display, "resource_type": "entra_policy", "change_type": row.Activity, "user": cmp.Or(actor, actorID)}, row)
	}
	return nil
}

// isEntra knows a record as Microsoft Graph gives it, without the envelope that
// Azure puts around each one.
func isEntra(raw record) bool {
	targets, _ := raw["targetResources"].([]any)
	return raw.text("activityDisplayName") != "" && len(targets) > 0 ||
		raw.text("userPrincipalName", "userId") != "" && raw.text("createdDateTime") != "" && raw.at("status")["errorCode"] != nil
}
