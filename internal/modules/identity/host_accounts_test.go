package identity

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// told sends events to a fresh module and lists its alerts.
func told(t *testing.T, events ...*core.SecurityEvent) string {
	t.Helper()
	cp := newCapPipeline()
	m := startedMonitor(t, cp.pipeline)
	defer m.Stop()
	for _, event := range events {
		if err := m.HandleEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var got []string
	for _, alert := range cp.alerts {
		got = append(got, alert.Severity.String()+" "+alert.Type)
	}
	return strings.Join(got, ", ")
}

func change(kind string, details ...string) *core.SecurityEvent {
	event := core.NewSecurityEvent("authlog", kind, core.SeverityInfo, "")
	event.Details["account_kind"] = "linux"
	for i := 0; i < len(details); i += 2 {
		event.Details[details[i]] = details[i+1]
	}
	return event
}

func TestAccountsOfALinuxComputer(t *testing.T) {
	made := func(name, uid, shell string) *core.SecurityEvent {
		return change("user_created", "username", name, "uid", uid, "shell", shell)
	}
	into := func(name, group string) *core.SecurityEvent {
		return change("role_change", "username", name, "new_role", group, "role_kind", "linux_group")
	}
	chsh := func(name, shell string) *core.SecurityEvent {
		return change("user_updated", "username", name, "action", "shell", "shell", shell)
	}
	for name, tc := range map[string]struct {
		events []*core.SecurityEvent
		want   string
	}{
		"new account put into sudo":       {[]*core.SecurityEvent{made("eve", "1001", "/bin/bash"), into("eve", "sudo")}, "LOW host_account_created, HIGH privilege_escalation"},
		"program account put into wheel":  {[]*core.SecurityEvent{made("svc", "998", "/usr/sbin/nologin"), into("svc", "wheel")}, "HIGH privilege_escalation"},
		"old account put into docker":     {[]*core.SecurityEvent{into("dev", "docker")}, "MEDIUM privilege_escalation"},
		"first docker, then sudo":         {[]*core.SecurityEvent{into("dev", "docker"), into("dev", "sudo")}, "MEDIUM privilege_escalation, HIGH privilege_escalation"},
		"account with number 0":           {[]*core.SecurityEvent{made("toor", "0", "/bin/bash")}, "HIGH second_root_account"},
		"number changed to 0":             {[]*core.SecurityEvent{change("user_updated", "username", "eve", "action", "uid", "old_uid", "1001", "uid", "0")}, "HIGH second_root_account"},
		"web server gets a shell":         {[]*core.SecurityEvent{change("user_updated", "username", "www-data", "action", "shell", "old_shell", "/usr/sbin/nologin", "shell", "/bin/bash")}, "MEDIUM account_weakened"},
		"web server gets one by chsh":     {[]*core.SecurityEvent{chsh("www-data", "/bin/bash"), chsh("www-data", "/bin/zsh")}, "LOW account_weakened"},
		"own service gets one by chsh":    {[]*core.SecurityEvent{chsh("svc-backup", "/bin/bash")}, "LOW account_weakened"},
		"chsh after the installer":        {[]*core.SecurityEvent{made("acme", "998", "/usr/sbin/nologin"), chsh("acme", "/bin/bash")}, "MEDIUM account_weakened"},
		"chsh takes it and gives it back": {[]*core.SecurityEvent{chsh("acme", "/bin/false"), chsh("acme", "/bin/bash")}, "MEDIUM account_weakened"},
		"a person likes another shell":    {[]*core.SecurityEvent{chsh("ana", "/usr/bin/zsh"), chsh("gitta", "/bin/bash"), chsh("daemonika", "/bin/bash")}, ""},
		"database keeps its command line": {[]*core.SecurityEvent{made("postgres", "113", "/bin/bash"), chsh("postgres", "/bin/zsh")}, "LOW host_account_created"},
		"chsh for root":                   {[]*core.SecurityEvent{chsh("root", "/bin/zsh")}, ""},
		"chsh closes an account":          {[]*core.SecurityEvent{chsh("www-data", "/usr/sbin/nologin")}, ""},
		"password of an old account":      {[]*core.SecurityEvent{change("password_changed", "username", "ana")}, "LOW account_mutation"},
		"low number, but a shell":         {[]*core.SecurityEvent{made("eve", "150", "/bin/bash")}, "LOW host_account_created"},
		"all groups at once, one alert":   {[]*core.SecurityEvent{into("dev", "sudo"), into("dev", "docker"), into("dev", "lxd"), into("dev", "adm")}, "HIGH privilege_escalation"},
		"installer makes an account":      {[]*core.SecurityEvent{made("postfix", "112", "/usr/sbin/nologin")}, ""},
		"first password of a new account": {[]*core.SecurityEvent{made("ana", "1001", "/bin/bash"), change("password_changed", "username", "ana")}, "LOW host_account_created"},
		"ordinary groups":                 {[]*core.SecurityEvent{into("ana", "audio"), into("ana", "video"), into("ana", "administration"), into("ana", "owner")}, ""},
		"program into its group":          {[]*core.SecurityEvent{into("libvirt-qemu", "kvm")}, ""},
		"root into docker":                {[]*core.SecurityEvent{into("root", "docker")}, ""},
		"out of sudo":                     {[]*core.SecurityEvent{change("role_change", "username", "eve", "old_role", "sudo", "new_role", "none", "role_kind", "linux_group")}, ""},
		"another shell":                   {[]*core.SecurityEvent{change("user_updated", "username", "ana", "action", "shell", "old_shell", "/bin/bash", "shell", "/bin/zsh")}, ""},
		"shell taken away":                {[]*core.SecurityEvent{change("user_updated", "username", "ana", "action", "shell", "old_shell", "/bin/bash", "shell", "/usr/sbin/nologin")}, ""},
		"another number":                  {[]*core.SecurityEvent{change("user_updated", "username", "ana", "action", "uid", "old_uid", "1001", "uid", "2001")}, ""},
		"locked and deleted":              {[]*core.SecurityEvent{change("user_updated", "username", "ana", "action", "lock"), change("user_updated", "username", "ana", "action", "deleted")}, ""},
		"renamed":                         {[]*core.SecurityEvent{change("user_updated", "username", "ana", "old_username", "anna", "action", "rename")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := told(t, tc.events...); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	var many []*core.SecurityEvent
	for i := range 30 {
		many = append(many, made(fmt.Sprint("student", i), fmt.Sprint(2000+i), "/bin/bash"))
	}
	if got := told(t, many...); got != "LOW host_account_created, LOW host_account_created" {
		t.Errorf("30 accounts of a class: %q", got)
	}
}

func TestAdministratorRolesOfProviders(t *testing.T) {
	role := func(details ...string) *core.SecurityEvent {
		event := change("role_change", append([]string{"user_id", "00u1"}, details...)...)
		delete(event.Details, "account_kind")
		return event
	}
	for name, tc := range map[string]struct {
		event *core.SecurityEvent
		want  string
	}{
		"list with the highest role": {role("new_role", "Read-only administrator, Organization administrator"), "HIGH privilege_escalation"},
		"one area":                   {role("new_role", "Application administrator (all apps)"), "MEDIUM privilege_escalation"},
		"windows group in German":    {role("new_role", "Administratoren", "group_sid", "S-1-5-32-544"), "HIGH privilege_escalation"},
		"windows domain admins":      {role("new_role", "Dom\u00e4nen-Admins", "group_sid", "S-1-5-21-1-2-3-512"), "HIGH privilege_escalation"},
		"windows backup operators":   {role("new_role", "Backup Operators", "group_sid", "S-1-5-32-551"), "MEDIUM privilege_escalation"},
		"more than before":           {role("old_role", "Application administrator", "new_role", "Super administrator"), "HIGH privilege_escalation"},
		"may only read":              {role("new_role", "Read-only administrator"), ""},
		"report administrator":       {role("new_role", "Report administrator"), ""},
		"named like one, but is not": {role("new_role", "Administrators", "group_sid", "S-1-5-21-1-2-3-1105"), ""},
		"windows users":              {role("new_role", "Users", "group_sid", "S-1-5-32-545"), ""},
		"less than before":           {role("old_role", "Super administrator", "new_role", "Application administrator"), ""},
		"the same again":             {role("old_role", "admin", "new_role", "Administrator"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := told(t, tc.event); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
