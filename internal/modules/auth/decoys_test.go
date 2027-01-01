package auth

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDecoyAccounts(t *testing.T) {
	on := map[string]map[string]any{ModuleName: {"decoy_accounts": []any{"svc-legacy", "payroll@corp.example", `CORP\scanner7`, "MSSQLSvc/sql9.corp.example"}}}
	try := func(kind, from string, more ...any) step {
		d := map[string]any{}
		for i := 0; i+1 < len(more); i += 2 {
			d[more[i].(string)] = more[i+1]
		}
		return step{time.Minute, kind, from, d}
	}
	again := func(n int, s step) []step { return times(n, s) }
	const tried, used = "HIGH decoy_account_tried", "CRITICAL decoy_account_used"
	for name, c := range map[string]struct {
		steps []step
		want  []string
	}{
		"ssh, wrong password":            {[]step{try("auth_failure", "10.0.0.66", "username", "svc-legacy", core.LogKind, "auth")}, []string{tried}},
		"ssh, signed in":                 {[]step{try("auth_success", "10.0.0.66", "username", "svc-legacy", core.LogKind, "auth")}, []string{used}},
		"ssh, tried and then signed in":  {[]step{try("auth_failure", "10.0.0.66", "username", "svc-legacy"), try("auth_success", "10.0.0.66", "username", "svc-legacy")}, []string{used, tried}},
		"Windows, other spelling":        {[]step{try("auth_failure", "10.0.0.66", "username", "SVC-Legacy", "domain", "CORP")}, []string{tried}},
		"Windows, domain in the name":    {[]step{try("auth_failure", "10.0.0.66", "username", `corp\Scanner7`)}, []string{tried}},
		"Windows, domain in its field":   {[]step{try("auth_failure", "", "username", "scanner7", "domain", "CORP", "workstation", "PC9")}, []string{tried}},
		"Okta, by the mail address":      {[]step{try("auth_failure", "203.0.113.9", "username", "Payroll@corp.example", "user_id", "00u1", "provider", "okta")}, []string{tried}},
		"Entra, refused by a policy":     {[]step{try("auth_attempt", "203.0.113.9", "username", "payroll@corp.example", "user_id", "7f", "provider", "entra")}, []string{tried}},
		"a second factor is asked":       {[]step{try("mfa_attempt", "203.0.113.9", "username", "payroll@corp.example", "success", "false", "method", "push")}, []string{tried}},
		"a database":                     {[]step{try("auth_success", "10.0.0.66", "username", "svc-legacy", core.LogKind, core.ServerLog, "service", "postgresql")}, []string{used}},
		"a ticket without a password":    {[]step{try("kerberos_event", "10.0.0.66", "username", "svc-legacy", "ticket_type", "TGT", "pre_auth_type", "0")}, []string{tried}},
		"a ticket seen on the network":   {[]step{try("kerberos_event", "10.0.0.66", "username", "svc-legacy", "ticket_type", "AS", "auth_protocol", "kerberos")}, []string{used}},
		"a ticket for its service":       {[]step{try("kerberos_event", "10.0.0.66", "username", "anna@CORP.EXAMPLE", "ticket_type", "TGS", "service_name", "svc-legacy")}, []string{tried}},
		"the same by the service name":   {[]step{try("kerberos_event", "10.0.0.66", "username", "anna", "ticket_type", "TGS", "service_name", "MSSQLSvc/sql9.corp.example")}, []string{tried}},
		"a file share":                   {[]step{try("smb_connection", "10.0.0.66", "username", "svc-legacy", "auth_protocol", "ntlm")}, []string{used}},
		"remote desktop, name only":      {[]step{try("rdp_connection", "10.0.0.66", "username", "svc-legacy")}, []string{tried}},
		"a session goes on":              {[]step{try("session_activity", "10.0.0.66", "username", "svc-legacy")}, []string{used}},
		"many tries from one address":    {again(50, try("auth_attempt", "10.0.0.66", "username", "svc-legacy")), []string{tried}},
		"the next day again":             {[]step{try("auth_attempt", "10.0.0.66", "username", "svc-legacy"), {25 * time.Hour, "auth_attempt", "10.0.0.66", map[string]any{"username": "svc-legacy"}}}, []string{tried, tried}},
		"two decoys":                     {[]step{try("auth_attempt", "10.0.0.66", "username", "svc-legacy"), try("auth_attempt", "10.0.0.66", "username", "payroll@corp.example")}, []string{tried, tried}},
		"renamed, the service gives IDs": {[]step{try("auth_success", "10.0.0.66", "username", "svc-legacy", "user_id", "k1"), try("auth_success", "10.0.0.67", "username", "newname", "user_id", "k1")}, []string{used, used}},
	} {
		got := slices.DeleteFunc(replay(t, on, c.steps), func(s string) bool { return !strings.Contains(s, "decoy_") })
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}

	quiet := []step{
		try("auth_success", "10.0.0.5", "username", "anna", "user_id", "u1"),
		try("auth_failure", "10.0.0.5", "username", "svc-legacy2"),
		try("auth_failure", "10.0.0.5", "username", "my.svc-legacy"),
		try("auth_success", "10.0.0.5", "username", "payroll"),
		try("auth_success", "10.0.0.5", "username", "payroll@other.example"),
		try("auth_success", "10.0.0.5", "username", "scanner7", "domain", "LAB"),
		try("auth_failure", "10.0.0.5", "username", "SVC-LEGACY", core.LogKind, "auth"), // another person on Linux
		try("auth_attempt", "10.0.0.5", "username", "svc-legacy", "syslog_app", "useradd"),
		try("password_reset", "10.0.0.5", "username", "svc-legacy", "user_id", "k1", "initiated_by", "k1"),
		try("logout", "10.0.0.5", "username", "svc-legacy"),
		try("kerberos_event", "10.0.0.5", "username", "anna", "ticket_type", "TGS", "service_name", "svc-sql"),
		try("auth_failure", "10.0.0.5"),
		try("auth_failure", "10.0.0.5", "username", ""),
	}
	for _, s := range quiet {
		if got := replay(t, on, []step{s}); slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "decoy_") }) {
			t.Errorf("%s %v: %q", s.kind, s.details, got)
		}
	}
	if got := replay(t, nil, []step{try("auth_success", "10.0.0.5", "username", "svc-legacy")}); len(got) != 0 {
		t.Errorf("without the setting: %q", got)
	}
}

// One decoy that the whole internet tries must not fill the list.
func TestDecoyFromManyAddresses(t *testing.T) {
	on := map[string]map[string]any{ModuleName: {"decoy_accounts": []any{"svc-legacy"}}}
	var steps []step
	for i := range 300 {
		steps = append(steps, step{time.Second, "auth_attempt", fmt.Sprintf("10.1.%d.%d", i/250, i%250+1), map[string]any{"username": "svc-legacy"}})
	}
	if got := replay(t, on, steps); len(got) != 7 { // the first five, the tenth and the hundredth
		t.Errorf("%d alerts: %q", len(got), got)
	}
}

func TestDecoySettings(t *testing.T) {
	for name, value := range map[string]any{"a text": "svc-legacy", "a number": []any{5}, "an empty name": []any{""}} {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"decoy_accounts": value}}
		if err := New().Start(t.Context(), nil, nil, cfg); err == nil || !strings.Contains(err.Error(), "decoy_accounts") {
			t.Errorf("%s: %v", name, err)
		}
	}

	decoys := core.DecoyAccounts{"Admin": "Admin", "admin": "Admin", "svc-legacy": "svc-legacy", "backup@corp.example": "backup@corp.example", "ana": "ana", "onesec": "onesec"}
	got := decoyWarnings(decoys, map[string]bool{"ana": true}, `PC1\OneSec`)
	for _, want := range []string{`"Admin" is a name that bots try`, `"backup@corp.example" is a name that bots try`, `"ana" is also in identity_monitor admin_accounts`, `"onesec" is the account that runs 1-SEC`} {
		if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("no warning %s in %q", want, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("%d warnings: %q", len(got), got)
	}
}
