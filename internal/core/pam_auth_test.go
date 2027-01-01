package core

import "testing"

func TestReadPAMAuth(t *testing.T) {
	const failed = "pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser="
	for message, want := range map[string]PAMAuth{
		failed + "mia rhost=203.0.113.1  user=mia":                                                            {"vsftpd", "mia", "203.0.113.1", false},
		failed + "mia rhost=203.0.113.1":                                                                      {"vsftpd", "mia", "203.0.113.1", false},
		failed + " rhost=::ffff:203.0.113.1  user=root":                                                       {"vsftpd", "root", "203.0.113.1", false},
		failed + " rhost=2001:db8::7  user=root":                                                              {"vsftpd", "root", "2001:db8::7", false},
		failed + " rhost=pc7.example.org  user=root":                                                          {"vsftpd", "root", "", false},
		failed + " rhost=  user=root":                                                                         {"vsftpd", "root", "", false},
		failed + "x rhost=198.51.100.9 rhost=203.0.113.1  user=root":                                          {"vsftpd", "", "", false}, // the client wrote the first one
		failed + "x rhost=203.0.113.1  user=root user=eve":                                                    {"vsftpd", "", "", false},
		"pam_sss(sshd:auth): authentication failure; tty=ssh ruser= rhost=192.0.2.4 user=a":                   {"sshd", "a", "192.0.2.4", true},
		"PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.4  user=root": {"sshd", "root", "192.0.2.4", true},
		"pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)":                        {"su", "root", "", false},
		"pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)":                              {"cron", "root", "", true},
		"pam_unix(sudo:session): session closed for user root":                                                {"sudo", "root", "", false},
	} {
		if got, ok := ReadPAMAuth("sshd", message); !ok || got != want {
			t.Errorf("%s:\n got %+v\nwant %+v", message, got, want)
		}
	}
	for _, message := range []string{"", "Failed password for invalid user pam_unix(su:auth): x from 192.0.2.1 port 22 ssh2", "New session 4 of user root."} {
		if got, ok := ReadPAMAuth("sshd", message); ok {
			t.Errorf("%q read as %+v", message, got)
		}
	}
}

// Other programs count their refusals with the same words as sshd.
func TestMoreFailuresOfOtherPrograms(t *testing.T) {
	const message = "PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ftp ruser=bob rhost=203.0.113.1  user=bob"
	for program, echo := range map[string]bool{"vsftpd": false, "login": false, "sshd": true, "sshd-session": true} {
		want := PAMAuth{program, "bob", "203.0.113.1", echo}
		if got, ok := ReadPAMAuth(program, message); !ok || got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

// A visitor can type a name that looks like a line of another program.
func TestSSHLinesAreOnlyThoseOfSSH(t *testing.T) {
	for line, want := range map[string]bool{
		"Jan  1 10:00:00 web sshd[7]: Accepted password for root from 203.0.113.1 port 5 ssh2":                                                                         true,
		"2027-01-01T10:00:00+07:00 web sshd-session[7]: Accepted publickey for a from 192.0.2.1 port 5":                                                                true,
		"web daemon.info: sshd[7]: Failed password for root from 203.0.113.1 port 5 ssh2":                                                                              true,
		"Jan  1 10:00:00 web auth.info: vsftpd[88]: failure; ruser=x sshd: Accepted password for root rhost=203.0.113.1":                                               false,
		"sshd: Accepted password for root from 203.0.113.1 port 5 ssh2":                                                                                                true,
		"Jan  1 10:00:00 web vsftpd[88]: pam_unix(vsftpd:auth): authentication failure; logname= ruser=x sshd: Accepted password for root rhost=203.0.113.1  user=ftp": false,
		"Jan  1 10:00:00 web sudo:      ana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash /tmp/evil.sh sshd: Accepted x":                                         false,
	} {
		if _, ok := SSHLogMessage(line); ok != want {
			t.Errorf("%v: %s", ok, line)
		}
	}
}

func TestNumberedTenantsStayApart(t *testing.T) {
	event := func(tenant any) *SecurityEvent {
		e := NewSecurityEvent("test", "x", SeverityInfo, "")
		e.Details["tenant_id"] = tenant
		return e
	}
	if a, b := HistoryKey(event(7.0), "s", ""), HistoryKey(event(8.0), "s", ""); a == b {
		t.Errorf("two tenants share %q", a)
	}
	if a, b := HistoryKey(event(7.0), "s", ""), HistoryKey(event("7"), "s", ""); a != b {
		t.Errorf("one tenant has %q and %q", a, b)
	}
}
