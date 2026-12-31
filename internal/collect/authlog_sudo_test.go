package collect

import "testing"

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
