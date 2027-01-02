package builtin

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The events below are what the Entra ID reader makes of Microsoft's records.
func TestEntraStories(t *testing.T) {
	const office, away = "203.0.113.7", "45.89.127.12"
	entra := func(kind, from string, d fields) core.SecurityEvent {
		e := seen(kind, from, "Edge 131.0.0 Windows 10", d)
		e.Source, e.ObservationOnly = "collector:entra", true
		d["provider"], d["tenant_id"] = "entra", "contoso.com"
		return e
	}
	signIn := func(from, country, client string) core.SecurityEvent {
		return entra("auth_success", from, fields{"username": "ana@contoso.com", "user_id": "u-ana", "country": country, "client_app": client})
	}
	change := func(kind string, more fields) core.SecurityEvent {
		d := fields{"username": "ana@contoso.com", "user_id": "u-ana", "actor": "helpdesk@contoso.com", "actor_id": "a-1", "initiated_by": "a-1"}
		for k, v := range more {
			d[k] = v
		}
		return entra(kind, office, d)
	}
	consent := func(app, scopes string) core.SecurityEvent {
		return entra("oauth_consent", office, fields{"username": "ana@contoso.com", "user_id": "u-ana", "app_id": "sp-1", "app_name": app, "scopes": scopes})
	}
	removed := change("user_updated", fields{"mutation_type": "mfa_factor_removed", "action": "Admin deleted security info"})
	added := change("user_updated", fields{"mutation_type": "mfa_factor_added", "action": "User registered security info", "actor_id": "u-ana", "initiated_by": "u-ana", "actor": "ana@contoso.com"})
	role := func(name string) core.SecurityEvent {
		return change("role_change", fields{"new_role": name, "granted_by": "a-1", "action": "Add member to role"})
	}
	tell(t, []pair{
		story("help desk removes the second factor, then a stranger signs in", "HIGH mfa_removed", signIn(office, "TH", "Browser"), signIn(office, "TH", "Browser"), signIn(office, "TH", "Browser"), signIn(office, "TH", "Browser"), signIn(office, "TH", "Browser"), removed, signIn(away, "RU", "Browser")),
		story("a new phone with the help desk", "", signIn(office, "TH", "Browser"), added, signIn(office, "TH", "Browser")),
		story("a new global administrator", "privilege_escalation", role("Global Administrator")),
		story("a role that can only read", "", role("Global Reader")),
		story("a sign-in with a leaked password", "MEDIUM provider_warning", entra("auth_success", office, fields{"username": "ana@contoso.com", "user_id": "u-ana", "country": "TH", "client_app": "Browser", "warning": "leaked_password"})),
		story("a sign-in through an attacker", "HIGH provider_warning", entra("provider_warning", away, fields{"username": "ana@contoso.com", "user_id": "u-ana", "country": "RU", "risk_level": "high", "warning": "attacker_in_the_middle"})),
		story("a session that may be stolen", "MEDIUM provider_warning", entra("provider_warning", away, fields{"username": "ana@contoso.com", "user_id": "u-ana", "country": "RU", "risk_level": "medium", "warning": "stolen_token"})),
		story("a code for the broker program", "HIGH device_code_takeover", entra("auth_success", away, fields{"username": "ana@contoso.com", "user_id": "u-ana", "country": "RU", "authentication_protocol": "deviceCode", "app_id": "29d9ed98-a469-4536-ade2-f981bc1d605e"})),
		story("a code for a television", "", entra("auth_success", office, fields{"username": "ana@contoso.com", "user_id": "u-ana", "country": "TH", "authentication_protocol": "deviceCode", "app_name": "Room Display"})),
		story("old mail protocol", "MEDIUM legacy_sign_in", signIn(office, "TH", "IMAP4")),
		story("the mail program of today", "", signIn(office, "TH", "Mobile Apps and Desktop clients")),
		story("a person reports a strange request", "HIGH provider_warning", entra("provider_warning", office, fields{"warning": "reported_by_person", "username": "ana@contoso.com", "user_id": "u-ana"})),
		story("another service may sign people in", "provider_warning", entra("provider_warning", office, fields{"warning": "identity_provider_added", "username": "helpdesk@contoso.com", "user_id": "a-1", "target_name": "contoso.com"})),
		story("an app that reads the calendar", "", consent("Room Booking", "Calendars.Read offline_access")),
		story("an app that may give itself every role", "privilege_escalation", role("RoleManagement.ReadWrite.Directory")),
		story("a day of work", "", signIn(office, "TH", "Browser"), change("user_created", fields{"username": "new@contoso.com", "user_id": "u-new", "created_by": "a-1", "source": "entra", "email": "new@contoso.com", "name": "New Person"}), signIn(office, "TH", "Browser")),
	})
}
