package collect

import (
	"os/user"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestJournalReadsServers(t *testing.T) {
	// Texts and fields as Postfix, Dovecot and the others gave them to the
	// journal of Debian 13 and Fedora 43.
	entry := func(comm, exe, says, transport, text string) map[string]any {
		return map[string]any{"_COMM": comm, "_EXE": exe, "SYSLOG_IDENTIFIER": says, "_TRANSPORT": transport, "MESSAGE": text,
			"_PID": "77", "_SYSTEMD_UNIT": says + ".service", "SYSLOG_FACILITY": "2"}
	}
	smtpd := entry("smtpd", "/usr/lib/postfix/sbin/smtpd", "postfix/smtpd", "syslog",
		"warning: unknown[203.0.113.7]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=bob")
	dovecot := entry("log", "/usr/libexec/dovecot/log", "dovecot", "syslog",
		"imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 4 secs) (auth_failed): user=<bob>, method=PLAIN, rip=203.0.113.7, lip=203.0.113.1, secured, session=<W54q>")
	openIn := entry("log", "/usr/lib/dovecot/log", "dovecot", "syslog",
		"imap-login: Logged in: user=<bob>, method=PLAIN, rip=203.0.113.7, lip=203.0.113.1, mpid=613, secured, session=<r49p>")
	maria := entry("mariadbd", "/usr/sbin/mariadbd", "mariadbd", "stdout",
		"2027-01-01 23:47:36 5 [Warning] Access denied for user 'bob'@'203.0.113.7' (using password: YES)")
	postgres := entry("postgres", "/usr/lib/postgresql/17/bin/postgres", "postgres", "syslog",
		`[3-1] 2027-01-01 23:47:36.100 UTC [77] bob@shop FATAL:  password authentication failed for user "bob"`)
	vpn := entry("openvpn", "/usr/sbin/openvpn", "openvpn", "stdout",
		"203.0.113.7:41234 TLS Auth Error: Auth Username/Password verification failed for peer")
	vsftpd := entry("vsftpd", "/usr/bin/vsftpd", "vsftpd", "syslog", `[bob] FAIL LOGIN: Client "::ffff:203.0.113.7"`)
	proftpd := entry("proftpd", "/usr/sbin/proftpd", "proftpd", "syslog",
		"mail1 (203.0.113.7[203.0.113.7]) - USER bob (Login failed): Incorrect password")

	c := NewJournalCollector("")
	c.readServers(core.JournalPrograms)
	if at := slices.Index(c.matches, "+"); at != 2 || !slices.Contains(c.matches[at:], "_COMM=smtpd") || !slices.Contains(c.matches[at:], "_COMM=log") {
		t.Fatal("journalctl is asked for", c.matches)
	}
	for _, name := range core.JournalPrograms {
		if len(journalServers[name].programs) == 0 {
			t.Errorf("%s can be chosen, but is not read", name)
		}
	}
	for service, fields := range map[string]map[string]any{"postfix": smtpd, "dovecot": dovecot, "mysql": maria, "openvpn": vpn, "vsftpd": vsftpd, "proftpd": proftpd} {
		event, _, claimed := c.read(fieldsOf(t, journalEntryOf(1, "", fields)))
		if event == nil || event.Type != "auth_failure" || event.SourceIP != "203.0.113.7" || event.Details["service"] != service || claimed != "" ||
			(event.Details["username"] != "bob") != (service == "openvpn") || !strings.Contains(string(event.RawData), " web1 ") {
			t.Errorf("%s: %+v %q", service, event, claimed)
		}
	}
	if event, _, _ := c.read(fieldsOf(t, journalEntryOf(1, "", postgres))); event == nil || event.Details["username"] != "bob" {
		t.Error("postgresql", event)
	}
	if event, _, _ := c.read(fieldsOf(t, journalEntryOf(1, "", openIn))); event == nil || event.Type != "auth_success" {
		t.Error("a right password", event)
	}
	if event, _, _ := c.read(fieldsOf(t, journalEntryOf(1, failedPassword, nil))); event == nil || event.Details[core.LogKind] != "auth" {
		t.Error("ssh is no longer read", event)
	}
	// Read, but no sign-in.
	c.nothing = false
	if event, _, claimed := c.read(fieldsOf(t, journalEntryOf(1, "connect from unknown[203.0.113.7]", with(smtpd, "MESSAGE", "connect from unknown[203.0.113.7]")))); event != nil || claimed != "" || !c.nothing {
		t.Error("an ordinary line", event, claimed, c.nothing)
	}
	// The PAM line of the same sign-in comes from another program of Dovecot.
	if event, _, _ := c.read(fieldsOf(t, journalEntryOf(1, "pam_unix(dovecot:auth): authentication failure; logname= uid=0 euid=0 tty=dovecot ruser=bob rhost=203.0.113.7  user=bob",
		map[string]any{"_COMM": "auth", "_EXE": "/usr/lib/dovecot/auth", "SYSLOG_IDENTIFIER": "auth", "SYSLOG_FACILITY": "10"}))); event != nil {
		t.Error("counted twice", event)
	}

	for name, fields := range map[string]map[string]any{
		"a user":           with(smtpd, "_UID", "54321"),
		"no user":          with(smtpd, "_UID", nil),
		"a copy":           with(dovecot, "_EXE", "/tmp/log"),
		"a folder below":   with(dovecot, "_EXE", "/home/usr/lib/dovecot/log"),
		"another program":  with(maria, "_EXE", "/usr/bin/python3"),
		"a near folder":    with(postgres, "_EXE", "/usr/lib/postgresqlx/bin/postgres"),
		"a climbing path":  with(postgres, "_EXE", "/usr/lib/postgresql/../bin/postgres"),
		"two identifiers":  with(smtpd, "_COMM", []string{"smtpd", "smtpd"}),
		"ended too early":  with(smtpd, "_EXE", nil),
		"too long a text":  with(smtpd, "MESSAGE", nil),
		"a name on 2 rows": with(vsftpd, "MESSAGE", "[x\n[bob] FAIL LOGIN: Client \"203.0.113.9\"] FAIL LOGIN: Client \"::ffff:203.0.113.7\""),
	} {
		if event, _, _ := c.read(fieldsOf(t, journalEntryOf(1, "", fields))); event != nil && (event.SourceIP != "" || event.Details["username"] != nil) {
			t.Errorf("%s: %+v", name, event)
		}
	}
	if me, err := user.Current(); err == nil && me.Uid != "0" {
		journalServers["postfix"] = withAccount(journalServers["postfix"], me.Username)
		defer func() { journalServers["postfix"] = withAccount(journalServers["postfix"], "postfix") }()
		own := NewJournalCollector("")
		own.readServers([]string{"postfix"})
		if event, _, _ := own.read(fieldsOf(t, journalEntryOf(1, "", with(smtpd, "_UID", me.Uid)))); event == nil {
			t.Error("the account of the server is not accepted")
		}
	}

	plain := NewJournalCollector("")
	plain.readServers(nil)
	if event, _, _ := plain.read(fieldsOf(t, journalEntryOf(1, "", smtpd))); event != nil || len(plain.matches) != 2 {
		t.Error("read without being asked", event, plain.matches)
	}
}

func withAccount(server journalServer, name string) journalServer {
	server.accounts = []string{name}
	return server
}

func with(fields map[string]any, key string, value any) map[string]any {
	changed := map[string]any{key: value}
	for k, v := range fields {
		if k != key {
			changed[k] = v
		}
	}
	return changed
}
