package collect

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestServerLogsByTheAuthSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "postgresql-17-main.log")
	appendTo(t, path, "")
	m, events := eventsOf(t, core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "auth", LogPath: path}}})
	appendTo(t, path, `2026-12-01 10:00:00.123 UTC [77] [unknown]@[unknown] LOG:  connection received: host=192.0.2.7 port=40000
2026-12-01 10:00:00.200 UTC [77] bob@app FATAL:  password authentication failed for user "bob"
2026-12-01 10:00:01.000 UTC [78] ana@app ERROR:  syntax error
2026-12-01 10:00:01.000 UTC [78] ana@app STATEMENT:  select '
	Failed password for user=carl from 10.0.0.1 port 22 ssh2
Dec  1 10:00:00 db1 sshd[1]: Failed password for root from 192.0.2.9 port 22 ssh2
`)
	deadline := time.Now().Add(10 * time.Second)
	for len(events()) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := events()
	if len(got) != 2 || got[0].Type != "auth_failure" || got[0].SourceIP != "192.0.2.7" || got[0].Details["username"] != "bob" ||
		got[0].Details["service"] != "postgresql" || got[1].SourceIP != "192.0.2.9" {
		for _, e := range got {
			t.Errorf("%s %q %v", e.Type, e.SourceIP, e.Details)
		}
		t.Fatalf("%d events", len(got))
	}
	rows := m.SourceCoverage(core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "auth", LogPath: path}}}, time.Now()).Rows
	if len(rows) != 1 || rows[0].Unconfirmed == nil || *rows[0].Unconfirmed != 0 {
		t.Errorf("lines without a sign-in count as not read: %+v", rows)
	}
}

func TestMailLogByTheAuthSource(t *testing.T) {
	c := NewAuthLogCollector("mail.log", "")
	for line, want := range map[string]string{
		`Dec  1 10:00:00 mail dovecot: imap-login: Login: user=<bob>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, mpid=1, TLS, session=<abc>`:           "auth_success",
		`2026-12-01T10:00:00.123456+00:00 mail postfix/smtpd[9]: warning: unknown[192.0.2.7]: SASL LOGIN authentication failed: x, sasl_username=bob`:      "auth_failure",
		`Dec  1 10:00:00 mail postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[192.0.2.7]: 554 5.7.1 access denied for user=ana`:                       "",
		`Dec  1 10:00:00 mail auth: pam_unix(dovecot:auth): authentication failure; logname= uid=0 euid=0 tty=dovecot ruser=bob rhost=192.0.2.7  user=bob`: "auth_failure",
	} {
		e := c.parseLine(line)
		if want == "" {
			if e != nil {
				t.Errorf("%s %v from %s", e.Type, e.Details, line)
			}
			continue
		}
		if e == nil || e.Type != want || e.SourceIP != "192.0.2.7" || e.Details["username"] != "bob" {
			t.Errorf("%+v from %s", e, line)
		}
	}
}
