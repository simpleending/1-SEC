package ingest

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestServerSignInsBySyslog(t *testing.T) {
	s := NewSyslogServer(&core.SyslogConfig{}, nil, zerolog.Nop())
	s.messageEvent(`<134>Dec  1 10:00:00 db1 postgres[77]: [2-1] 2026-12-01 10:00:00.123 UTC [77] [unknown]@[unknown] LOG:  connection received: host=192.0.2.7 port=40000`, relay)
	for _, c := range []struct{ line, kind, service, user string }{
		{`<132>Dec  1 10:00:00 db1 postgres[77]: [3-1] 2026-12-01 10:00:00.123 UTC [77] bob@app FATAL:  password authentication failed for user "bob"`, "auth_failure", "postgresql", "bob"},
		{`<28>1 2026-12-01T10:00:00Z db1 mariadbd 9 - - 2026-12-01 10:00:00 12 [Warning] Access denied for user 'bob'@'192.0.2.7' (using password: YES)`, "auth_failure", "mysql", "bob"},
		{`<22>Dec  1 10:00:00 mail dovecot: imap-login: Login: user=<bob>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, mpid=1, TLS, session=<abc>`, "auth_success", "dovecot", "bob"},
		{`<20>Dec  1 10:00:00 mail postfix/smtpd[9]: warning: unknown[192.0.2.7]: SASL LOGIN authentication failed: authentication failure, sasl_username=bob`, "auth_failure", "postfix", "bob"},
		{`<29>Dec  1 10:00:00 vpn ovpn-server[9]: 192.0.2.7:40000 [bob] Peer Connection Initiated with [AF_INET]192.0.2.7:40000`, "auth_success", "openvpn", "bob"},
		{`<29>Dec  1 10:00:00 ftp vsftpd[9]: [bob] FAIL LOGIN: Client "192.0.2.7"`, "auth_failure", "vsftpd", "bob"},
		{`<29>Dec  1 10:00:00 ftp proftpd[9]: ftp.example.com (192.0.2.7[192.0.2.7]) - USER bob (Login failed): Incorrect password`, "auth_failure", "proftpd", "bob"},
	} {
		e := s.messageEvent(c.line, relay)
		if e.Type != c.kind || e.SourceIP != "192.0.2.7" || e.Details["username"] != c.user || e.Details["service"] != c.service {
			t.Errorf("%s src=%q %v from %s", e.Type, e.SourceIP, e.Details, c.line)
		}
		if e.Details["syslog_transport_ip"] != relay || core.EventMayAffectLocalResponse(e) {
			t.Errorf("the sender is lost, or the event may block: %v", e.Details)
		}
	}
	// A line that names nobody for certain must not name the relay either.
	e := s.messageEvent(`<28>Dec  1 10:00:00 db1 mariadbd[9]: 2026-12-01 10:00:00 12 [Warning] Access denied for user 'bob'@'localhost' (using password: YES)`, relay)
	if e.Type != "auth_failure" || e.SourceIP != "" {
		t.Errorf("%s %q", e.Type, e.SourceIP)
	}
}

// Before, words such as "access denied for user=ana from 10.0.0.1" in any text
// made a failed sign-in.
func TestOtherLinesOfServersAreNoSignIns(t *testing.T) {
	for _, line := range []string{
		`<131>Dec  1 10:00:00 db1 postgres[77]: [3-1] 2026-12-01 10:00:00.123 UTC [77] bob@app ERROR:  invalid user=ana from 10.0.0.1 failed password`,
		`<20>Dec  1 10:00:00 mail postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[192.0.2.7]: 554 5.7.1 <ana>: access denied; helo=<user=ana from 10.0.0.1>`,
		`<20>Dec  1 10:00:00 mail dovecot: auth: pam(ana,192.0.2.7,<abc>): authentication failure for user ana from 10.0.0.1`,
	} {
		if e := syslogEvent(line); e.Type != "syslog_event" || e.Details["username"] != nil || e.SourceIP == "10.0.0.1" {
			t.Errorf("%s %q %v", e.Type, e.SourceIP, e.Details)
		}
	}
	// PAM still writes for these programs, and was read before.
	e := syslogEvent(`<86>Dec  1 10:00:00 ftp vsftpd[9]: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=bob rhost=192.0.2.7  user=bob`)
	if e.Type != "auth_failure" || e.Details["username"] != "bob" || e.SourceIP != "192.0.2.7" {
		t.Errorf("%s %q %v", e.Type, e.SourceIP, e.Details)
	}
}

func TestServerSignInsAsLinesOverHTTP(t *testing.T) {
	r := NewLineReader(zerolog.Nop())
	for _, body := range []string{
		"2026-12-01 10:00:00.123 UTC [77] LOG:  connection received: host=192.0.2.7 port=40000\n" +
			`2026-12-01 10:00:00.123 UTC [77] FATAL:  password authentication failed for user "bob"`,
		// Fluent Bit names the container, which is often called like the program.
		`{"container_name":"postgres","log":"2026-12-01 10:00:00.123 UTC [77] LOG:  connection received: host=192.0.2.7 port=40000\n"}` + "\n" +
			`{"container_name":"postgres","log":"2026-12-01 10:00:00.123 UTC [77] FATAL:  password authentication failed for user \"bob\"\n"}`,
	} {
		var last *core.SecurityEvent
		if _, _, err := r.Read(t.Context(), []byte(body), "lines", relay, func(e *core.SecurityEvent) error { last = e; return nil }); err != nil {
			t.Fatal(err)
		}
		if last == nil || last.Type != "auth_failure" || last.SourceIP != "192.0.2.7" || last.Details["username"] != "bob" {
			t.Errorf("%+v from %s", last, strings.ReplaceAll(body, "\n", " | "))
		}
	}
}
