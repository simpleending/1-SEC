package collect

import (
	"strings"
	"testing"
)

func TestSudoLinesSayWhoAndWhat(t *testing.T) {
	c := NewAuthLogCollector("", "")
	for line, want := range map[string][4]string{
		"Dec 31 13:17:26 web01 sudo:   deploy : PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart app":          {"privilege_change", "deploy", "sudo", "/usr/bin/systemctl restart app"},
		"2026-12-31T13:17:26.123456+00:00 web01 sudo:   ben : TTY=pts/0 ; PWD=/srv ; USER=postgres ; COMMAND=/usr/bin/psql":     {"privilege_change", "ben", "sudo", "/usr/bin/psql"},
		"Dec 31 13:17:26 web01 sudo[812]:  ben : TTY=pts/0 ; PWD=/srv ; USER=root ; TSID=00001 ; COMMAND=/bin/ls":               {"privilege_change", "ben", "sudo", "/bin/ls"},
		"Dec 31 13:17:26 web01 sudo:   guest : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash":         {"privilege_change", "guest", "sudo refused: user NOT in sudoers", "/bin/bash"},
		"Dec 31 13:17:26 web01 sudo:   ben : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash":           {"privilege_change", "ben", "sudo refused: command not allowed", "/bin/bash"},
		"Dec 31 13:17:26 web01 sudo:   ben : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash": {"auth_failure", "ben", "sudo refused: 3 incorrect password attempts", "/bin/bash"},
		"Dec 31 13:17:26 web01 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1001)":           {"auth_success", "root(uid=0)", "", ""},
	} {
		e := c.parseLine(line)
		if e == nil {
			t.Errorf("not read: %s", line)
			continue
		}
		text := func(key string) string { s, _ := e.Details[key].(string); return s }
		if got := [4]string{e.Type, text("username"), text("action"), text("target")}; got != want {
			t.Errorf("%s:\n got %q\nwant %q", line, got, want)
		}
	}
}

func TestSudoTextCannotHideTheCommand(t *testing.T) {
	c := NewAuthLogCollector("", "")
	const head = "Dec 31 13:17:26 web01 sudo:   ben : TTY=pts/0 ; PWD="
	for line, want := range map[string][3]string{
		head + "/srv ; USER=root ; COMMAND=/bin/bash -c cat /etc/shadow COMMAND=/usr/bin/ls":                                   {"privilege_change", "/bin/bash -c cat /etc/shadow COMMAND=/usr/bin/ls", "root"},
		head + "/srv ; USER=root ; COMMAND=/bin/bash -c cat /etc/shadow # session closed":                                      {"privilege_change", "/bin/bash -c cat /etc/shadow # session closed", "root"},
		head + "/srv ; USER=root ; COMMAND=/bin/cat /srv/access denied":                                                        {"privilege_change", "/bin/cat /srv/access denied", "root"},
		head + "/srv/a ; USER=nobody ; USER=root ; COMMAND=/bin/ls":                                                            {"privilege_change", "/bin/ls", "root"},
		head + "/srv/a ; USER=nobody ; COMMAND=/bin/ls ; USER=root ; COMMAND=/bin/bash":                                        {"privilege_change", "/bin/ls ; USER=root ; COMMAND=/bin/bash", ""},
		"Dec 31 13:17:26 web01 app: sudo: ben : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls":                               {"", "", ""},
		"Dec 31 13:17:26 web01 sudo:   eve : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c true session closed": {"privilege_change", "/bin/sh -c true session closed", "root"},
	} {
		e := c.parseLine(line)
		if e == nil {
			if want[0] != "" {
				t.Errorf("not read: %s", line)
			}
			continue
		}
		text := func(key string) string { s, _ := e.Details[key].(string); return s }
		if got := [3]string{e.Type, text("target"), text("target_user")}; got != want {
			t.Errorf("%s:\n got %q\nwant %q", line, got, want)
		}
	}
	e := c.parseLine(head + "/srv ; USER=root ; COMMAND=/usr/bin/mysql -uroot -pS3cretPass! -e select")
	for key, value := range e.Details {
		if s, _ := value.(string); strings.Contains(s, "S3cret") {
			t.Errorf("%s holds the password: %s", key, s)
		}
	}
	if strings.Contains(string(e.RawData)+e.Summary, "S3cret") {
		t.Errorf("the stored line holds the password: %s", e.RawData)
	}
}
