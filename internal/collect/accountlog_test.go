package collect

import (
	"strings"
	"testing"
)

func TestAccountLinesOfLinux(t *testing.T) {
	for name, tc := range map[string]struct {
		program, message, kind string
		want                   map[string]string
	}{
		"debian useradd":      {"useradd", "new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/bash, from=/dev/pts/0", "user_created", map[string]string{"username": "eve", "uid": "1002", "shell": "/bin/bash"}},
		"older useradd":       {"useradd", "new user: name=eve, UID=0, GID=0, home=/root, shell=/bin/sh", "user_created", map[string]string{"uid": "0"}},
		"no shell named":      {"useradd", "new user: name=svc, UID=998, GID=998, home=/nonexistent, shell=, from=none", "user_created", map[string]string{"shell": ""}},
		"into sudo":           {"usermod", "add 'eve' to group 'sudo'", "role_change", map[string]string{"username": "eve", "new_role": "sudo", "role_kind": "linux_group"}},
		"at creation":         {"useradd", "add 'eve' to group 'wheel'", "role_change", map[string]string{"new_role": "wheel"}},
		"gpasswd by root":     {"gpasswd", "user eve added by root to group docker", "role_change", map[string]string{"username": "eve", "new_role": "docker", "granted_by": ""}},
		"gpasswd by a person": {"gpasswd", "user eve added by bob to group video", "role_change", map[string]string{"granted_by": "bob"}},
		"out of a group":      {"gpasswd", "user eve removed by root from group sudo", "role_change", map[string]string{"old_role": "sudo", "new_role": "none"}},
		"number to zero":      {"usermod", "change user 'eve' UID from '1002' to '0'", "user_updated", map[string]string{"uid": "0", "old_uid": "1002", "action": "uid"}},
		"new shell":           {"usermod", "change user 'www-data' shell from '/usr/sbin/nologin' to '/bin/bash'", "user_updated", map[string]string{"old_shell": "/usr/sbin/nologin", "shell": "/bin/bash"}},
		"chsh":                {"chsh", "changed user 'eve' shell to '/bin/zsh'", "user_updated", map[string]string{"shell": "/bin/zsh"}},
		"renamed":             {"usermod", "change user name 'eve' to 'backup'", "user_updated", map[string]string{"old_username": "eve", "username": "backup"}},
		"locked":              {"usermod", "lock user 'eve' password", "user_updated", map[string]string{"action": "lock"}},
		"deleted":             {"userdel", "delete user 'eve'", "user_updated", map[string]string{"action": "deleted"}},
		"passwd":              {"passwd", "pam_unix(passwd:chauthtok): password changed for eve", "password_changed", map[string]string{"username": "eve"}},
		"chpasswd":            {"chpasswd", "pam_unix(chpasswd:chauthtok): password changed for eve", "password_changed", map[string]string{"username": "eve"}},
		"usermod -p":          {"usermod", "change user 'eve' password", "password_changed", map[string]string{"username": "eve"}},

		"the copy for shadow":        {"usermod", "add 'eve' to shadow group 'sudo'", "", nil},
		"new group":                  {"useradd", "new group: name=eve, GID=1002", "", nil},
		"failed":                     {"useradd", "failed adding user 'eve', exit code: 9", "", nil},
		"words of another program":   {"myapp", "add 'eve' to group 'sudo'", "", nil},
		"a program says more":        {"usermod", "add 'eve' to group 'sudo' failed", "", nil},
		"account line from groupadd": {"groupadd", "new group: name=sudo2, GID=1003", "", nil},
		"name that is far too long":  {"usermod", "add '" + strings.Repeat("a", 300) + "' to group 'sudo'", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			event := NewAuthLogCollector("", "").parseLine("2027-01-02T15:04:05.123456+00:00 web1 " + tc.program + "[4242]: " + tc.message)
			if tc.kind == "" {
				if event != nil {
					t.Fatalf("read as %s %v", event.Type, event.Details)
				}
				return
			}
			if event == nil || event.Type != tc.kind || event.Details["account_kind"] != "linux" {
				t.Fatalf("got %+v", event)
			}
			for key, want := range tc.want {
				if got, _ := event.Details[key].(string); got != want {
					t.Errorf("%s = %q, want %q", key, got, want)
				}
			}
			entry := journalEntryOf(1, tc.message, map[string]any{"_COMM": tc.program, "_EXE": "/usr/sbin/" + tc.program, "SYSLOG_IDENTIFIER": tc.program})
			line, _, _ := journalAuthLine(fieldsOf(t, entry))
			same(t, NewJournalCollector("").parser.parseLine(line), event)
		})
	}
}

func TestAccountLinesFromAnotherProgramAreNotTrusted(t *testing.T) {
	for name, changes := range map[string]map[string]any{
		"logger":              {"_COMM": "logger", "_EXE": "/usr/bin/logger", "_UID": "1000"},
		"copy in /tmp":        {"_COMM": "usermod", "_EXE": "/tmp/usermod", "_UID": "1000"},
		"started by a person": {"_COMM": "usermod", "_EXE": "/usr/sbin/usermod", "_UID": "1000"},
	} {
		changes["SYSLOG_IDENTIFIER"] = "usermod"
		if line, _, _ := journalAuthLine(fieldsOf(t, journalEntryOf(1, "add 'eve' to group 'sudo'", changes))); line != "" {
			t.Errorf("%s: %q", name, line)
		}
	}
}
