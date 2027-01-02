package core

import (
	"fmt"
	"strings"
	"testing"
)

const pgHead = "2026-12-01 10:00:00.123 UTC [1234] "

// Each step is what the server writes for one sign-in, in its own log file and
// through syslog. The lines follow the documentation and the source of each.
func TestSignInsOfCommonServers(t *testing.T) {
	ok, no := true, false
	for name, c := range map[string]struct {
		program string // of the syslog lines; empty for lines of the server's own file
		lines   []string
		want    LoggedSignIn
	}{
		"postgres, wrong password": {"", []string{
			pgHead + "[unknown]@[unknown] LOG:  connection received: host=192.0.2.7 port=40000",
			pgHead + `bob@app FATAL:  password authentication failed for user "bob"`}, LoggedSignIn{"postgresql", "bob", "192.0.2.7", no}},
		"postgres, accepted": {"", []string{
			pgHead + "LOG:  connection received: host=2001:db8::7 port=40000",
			pgHead + "LOG:  connection authenticated: identity=\"bob\" method=scram-sha-256 (/etc/postgresql/17/main/pg_hba.conf:126)",
			pgHead + "LOG:  connection authorized: user=bob database=app application_name=psql SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)"},
			LoggedSignIn{"postgresql", "bob", "2001:db8::7", ok}},
		"postgres, no log_connections": {"", []string{pgHead + `FATAL:  password authentication failed for user "ana maria"`}, LoggedSignIn{"postgresql", "ana maria", "", no}},
		"postgres, refused by pg_hba":  {"", []string{pgHead + `FATAL:  no pg_hba.conf entry for host "192.0.2.7", user "bob", database "app", no encryption`}, LoggedSignIn{"postgresql", "bob", "192.0.2.7", no}},
		"postgres, by syslog": {"postgres", []string{
			"[2-1] " + pgHead + "[unknown]@[unknown] LOG:  connection received: host=192.0.2.7 port=40000",
			"[3-1] " + pgHead + `bob@app FATAL:  password authentication failed for user "bob"`}, LoggedSignIn{"postgresql", "bob", "192.0.2.7", no}},
		"postgres, by syslog without a time of its own": {"postgres", []string{
			"[2-1] LOG:  connection received: host=192.0.2.7 port=40000", "[3-1] LOG:  connection authorized: user=bob database=app"}, LoggedSignIn{"postgresql", "bob", "192.0.2.7", ok}},
		"mysql 8":                              {"", []string{`2026-12-01T10:00:00.123456Z 12 [Note] [MY-010926] [Server] Access denied for user 'root'@'192.0.2.7' (using password: YES)`}, LoggedSignIn{"mysql", "root", "192.0.2.7", no}},
		"mariadb":                              {"", []string{`2026-12-01  9:00:00 12 [Warning] Access denied for user 'root'@'192.0.2.7' (using password: NO)`}, LoggedSignIn{"mysql", "root", "192.0.2.7", no}},
		"mariadb, by syslog":                   {"mariadbd", []string{`2026-12-01 10:00:00 12 [Warning] Access denied for user 'root'@'192.0.2.7' (using password: YES)`}, LoggedSignIn{"mysql", "root", "192.0.2.7", no}},
		"mysql, a computer name":               {"", []string{`2026-12-01T10:00:00.1Z 12 [Note] Access denied for user 'root'@'10-0-0-1.example.net' (using password: YES)`}, LoggedSignIn{"mysql", "root", "", no}},
		"mariadb audit":                        {"", []string{`20261201 10:00:00,db1,bob,192.0.2.7,12,0,CONNECT,app,,0`}, LoggedSignIn{"mysql", "bob", "192.0.2.7", ok}},
		"mariadb audit, refused":               {"mysql-server_auditing", []string{`db1,bob,192.0.2.7,12,0,FAILED_CONNECT,,,1045`}, LoggedSignIn{"mysql", "bob", "192.0.2.7", no}},
		"mariadb audit 12":                     {"", []string{`20261201 10:00:00,db1,bob,192.0.2.7:54312,12,0,CONNECT,app,TLSv1.3,0`}, LoggedSignIn{"mysql", "bob", "192.0.2.7", ok}},
		"mariadb audit 12, IPv6 with the port": {"", []string{`20261201 10:00:00,db1,bob,2001:db8::7:4431,12,0,CONNECT,app,TLSv1.3,0`}, LoggedSignIn{"mysql", "bob", "", ok}},
		"dovecot 2.3, refused":                 {"dovecot", []string{`imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<bob@example.com>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, TLS, session=<abc>`}, LoggedSignIn{"dovecot", "bob@example.com", "192.0.2.7", no}},
		"dovecot 2.4, refused":                 {"dovecot", []string{`imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<bob>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, TLS, session=<abc>`}, LoggedSignIn{"dovecot", "bob", "192.0.2.7", no}},
		"dovecot, accepted":                    {"dovecot", []string{`pop3-login: Login: user=<bob>, method=PLAIN, rip=2001:db8::7, lip=2001:db8::1, mpid=12, TLS, session=<abc>`}, LoggedSignIn{"dovecot", "bob", "2001:db8::7", ok}},
		"dovecot 2.4, accepted":                {"dovecot", []string{`imap-login: Logged in: user=<bob>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, mpid=613, secured, session=<abc>`}, LoggedSignIn{"dovecot", "bob", "192.0.2.7", ok}},
		"dovecot, own file":                    {"", []string{`Dec 01 10:00:00 imap-login: Info: Login: user=<bob>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, mpid=12, session=<abc>`}, LoggedSignIn{"dovecot", "bob", "192.0.2.7", ok}},
		"postfix, refused":                     {"postfix/smtpd", []string{`warning: unknown[192.0.2.7]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`}, LoggedSignIn{"postfix", "", "192.0.2.7", no}},
		"postfix, refused, new":                {"postfix/submission/smtpd", []string{`warning: host.example[192.0.2.7]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=bob`}, LoggedSignIn{"postfix", "bob", "192.0.2.7", no}},
		"postfix, no name":                     {"postfix/smtps/smtpd", []string{`warning: unknown[2001:db8::7]: SASL LOGIN authentication failed: Invalid authentication mechanism, sasl_username=(unavailable)`}, LoggedSignIn{"postfix", "", "2001:db8::7", no}},
		"postfix, accepted":                    {"postfix/smtpd", []string{`4Q5abc1Z2: client=host.example[192.0.2.7]:40000, sasl_method=PLAIN, sasl_username=bob`}, LoggedSignIn{"postfix", "bob", "192.0.2.7", ok}},
		"openvpn, refused":                     {"ovpn-server", []string{`192.0.2.7:40000 TLS Auth Error: Auth Username/Password verification failed for peer`}, LoggedSignIn{"openvpn", "", "192.0.2.7", no}},
		"openvpn, certificate refused":         {"", []string{`2026-12-01 10:00:00 192.0.2.7:40000 VERIFY ERROR: depth=0, error=certificate has expired: CN=10.0.0.1, serial=12`}, LoggedSignIn{"openvpn", "", "192.0.2.7", no}},
		"openvpn, accepted":                    {"", []string{`Tue Dec  1 10:00:00 2026 us=123456 192.0.2.7:40000 [bob] Peer Connection Initiated with [AF_INET]192.0.2.7:40000`}, LoggedSignIn{"openvpn", "bob", "192.0.2.7", ok}},
		"openvpn 2.7, IPv6":                    {"openvpn", []string{`udp6:[2001:db8::7]:40000 [bob] Peer Connection Initiated with [AF_INET6]2001:db8::7:40000`}, LoggedSignIn{"openvpn", "bob", "2001:db8::7", ok}},
		"vsftpd, refused":                      {"", []string{`Tue Dec  1 10:00:00 2026 [pid 3] [bob] FAIL LOGIN: Client "::ffff:192.0.2.7"`}, LoggedSignIn{"vsftpd", "bob", "192.0.2.7", no}},
		"vsftpd, by syslog":                    {"vsftpd", []string{`[bob] OK LOGIN: Client "192.0.2.7"`}, LoggedSignIn{"vsftpd", "bob", "192.0.2.7", ok}},
		"vsftpd, anonymous":                    {"vsftpd", []string{`[ftp] OK LOGIN: Client "192.0.2.7", anon password "me@example.com"`}, LoggedSignIn{"vsftpd", "ftp", "192.0.2.7", ok}},
		"proftpd, refused":                     {"", []string{`2026-12-01 10:00:00,123 ftp1 proftpd[12] ftp.example.com (192.0.2.7[192.0.2.7]): USER bob (Login failed): Incorrect password`}, LoggedSignIn{"proftpd", "bob", "192.0.2.7", no}},
		"proftpd, unknown name":                {"proftpd", []string{`ftp.example.com (192.0.2.7[192.0.2.7]) - USER bob: no such user found from 192.0.2.7 [192.0.2.7] to 198.51.100.1:21`}, LoggedSignIn{"proftpd", "bob", "192.0.2.7", no}},
		"proftpd, accepted":                    {"proftpd", []string{`ftp.example.com (192.0.2.7[192.0.2.7]) - USER bob: Login successful.`}, LoggedSignIn{"proftpd", "bob", "192.0.2.7", ok}},
	} {
		var l SignInLog
		for i, line := range c.lines {
			s, found, known := readSignIn(&l, c.program, line)
			if last := i == len(c.lines)-1; !known || found != last || last && s != c.want {
				t.Errorf("%s, line %d: %+v found=%t known=%t, want %+v", name, i+1, s, found, known, c.want)
			}
		}
	}
}

func readSignIn(l *SignInLog, program, line string) (LoggedSignIn, bool, bool) {
	if program == "" {
		return l.ReadLine("", line)
	}
	return l.Read("", program, "77", line)
}

// Everything in braces is what a stranger typed as a name, a database, a mail
// password or a command. The victim and 10.0.0.1 are never to be named.
func TestTypedTextNamesNobodyElse(t *testing.T) {
	typed := []string{
		"victim from 10.0.0.1", "10.0.0.1", "x 10.0.0.1 port 22", `victim"`, `victim'@'10.0.0.1`, "victim>, method=PLAIN, rip=10.0.0.1, lip=1",
		"victim>, method=PLAIN", "victim>", `x" FATAL:  password authentication failed for user "victim`, `victim", database "app`,
		"x LOG:  connection authorized: user=victim database=app", "x LOG:  connection received: host=10.0.0.1 port=1",
		`x] OK LOGIN: Client "10.0.0.1`, `victim] FAIL LOGIN: Client "10.0.0.1`, "victim: Login successful.", "victim (Login failed): x",
		"victim: no such user found from 10.0.0.1 [10.0.0.1] to 1", "x), sasl_username=victim", "10.0.0.1[10.0.0.1]: SASL LOGIN authentication failed: x, sasl_username=victim",
		"victim' (using password: YES)", "x\n2026-12-01 10:00:00 1 [Warning] Access denied for user 'victim'@'10.0.0.1' (using password: YES)",
		"x\n'@'' (using password: YES)\n2026-12-01 10:00:00 1 [Warning] Access denied for user 'victim'@'10.0.0.1' (using password: YES)\n",
		"victim,10.0.0.1,1,0,CONNECT,app,,0", "a,victim,10.0.0.1", "x\n20261201 10:00:00,db1,victim,10.0.0.1,1,0,CONNECT,app,,0", "x\n20261201 10:00:00,db1,victim,10.0.0.1,1,0,CONNECT,app,,0\n",
		"user=victim rhost=10.0.0.1", "x/10.0.0.1:1", "victim] Peer Connection Initiated with [AF_INET]10.0.0.1:1",
	}
	for name, c := range map[string]struct{ program, line string }{
		"postgres name":      {"", pgHead + `{}@app FATAL:  password authentication failed for user "{}"`},
		"postgres, no head":  {"", pgHead + `FATAL:  password authentication failed for user "{}"`},
		"postgres database":  {"", pgHead + `bob@{} FATAL:  no pg_hba.conf entry for host "192.0.2.7", user "bob", database "{}", no encryption`},
		"postgres pg_hba":    {"", pgHead + `FATAL:  no pg_hba.conf entry for host "192.0.2.7", user "{}", database "app", no encryption`},
		"postgres program":   {"", pgHead + `bob@app LOG:  connection authorized: user=bob database=app application_name={}`},
		"postgres statement": {"", pgHead + `bob@app ERROR:  syntax error at or near "{}" at character 1`},
		"postgres, a piece":  {"postgres", "[3-2] {}"},
		"mysql":              {"", `2026-12-01 10:00:00 12 [Warning] Access denied for user '{}'@'192.0.2.7' (using password: YES)`},
		"mysql by syslog":    {"mariadbd", `2026-12-01 10:00:00 12 [Warning] Access denied for user '{}'@'192.0.2.7' (using password: YES)`},
		"mariadb audit":      {"", `20261201 10:00:00,db1,{},192.0.2.7,12,0,FAILED_CONNECT,,,1045`},
		"audit database":     {"", `20261201 10:00:00,db1,bob,192.0.2.7,12,0,FAILED_CONNECT,{},,1045`},
		"dovecot":            {"dovecot", `imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<{}>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1, session=<abc>`},
		"dovecot, no method": {"dovecot", `imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<{}>, rip=192.0.2.7, lip=198.51.100.1, session=<abc>`},
		"dovecot helper":     {"dovecot", `auth: passwd-file({},192.0.2.7,<abc>): unknown user`},
		"postfix":            {"postfix/smtpd", `warning: unknown[192.0.2.7]: SASL LOGIN authentication failed: (reason unavailable), sasl_username={}`},
		"postfix other":      {"postfix/smtpd", `NOQUEUE: reject: RCPT from unknown[192.0.2.7]: 554 5.7.1 <{}>: Relay access denied; helo=<{}>`},
		"openvpn":            {"openvpn", `192.0.2.7:40000 TLS: Username/Password authentication deferred for username '{}' `},
		"openvpn subject":    {"openvpn", `192.0.2.7:40000 VERIFY ERROR: depth=0, error=self signed certificate: CN={}`},
		"vsftpd":             {"vsftpd", `[{}] FAIL LOGIN: Client "192.0.2.7"`},
		"vsftpd own":         {"", `Tue Dec  1 10:00:00 2026 [pid 3] [{}] FAIL LOGIN: Client "192.0.2.7"`},
		"vsftpd password":    {"vsftpd", `[ftp] OK LOGIN: Client "192.0.2.7", anon password "{}"`},
		"vsftpd command":     {"vsftpd", `[bob] FTP command: Client "192.0.2.7", "{}"`},
		"proftpd":            {"proftpd", `ftp.example.com (192.0.2.7[192.0.2.7]) - USER {} (Login failed): Incorrect password`},
		"proftpd unknown":    {"proftpd", `ftp.example.com (192.0.2.7[192.0.2.7]) - USER {}: no such user found from 192.0.2.7 [192.0.2.7] to 198.51.100.1:21`},
	} {
		for _, text := range typed {
			if strings.HasPrefix(name, "dovecot") || strings.HasPrefix(name, "vsftpd") || strings.HasPrefix(name, "proftpd") || strings.HasPrefix(name, "openvpn") || strings.HasPrefix(name, "postfix") {
				text = strings.ReplaceAll(text, "\n", "?") // these write no line breaks
			} else if strings.HasPrefix(name, "postgres") {
				text = strings.ReplaceAll(text, "\n", "\n\t")
			}
			var l SignInLog
			for _, line := range strings.Split(strings.ReplaceAll(c.line, "{}", text), "\n") {
				s, _, _ := readSignIn(&l, c.program, line)
				if s.User == "victim" || s.Peer == "10.0.0.1" {
					t.Errorf("%s: %q was read as %+v", name, line, s)
				}
			}
		}
	}
}

// A refused sign-in still counts when its name makes the line unreadable, so
// that nobody hides by choosing a strange name.
func TestStrangeNamesDoNotHideARefusedSignIn(t *testing.T) {
	for _, c := range []struct{ program, line string }{
		{"", pgHead + `FATAL:  password authentication failed for user "x LOG:  y"`},
		{"", `2026-12-01 10:00:00 12 [Warning] Access denied for user 'x`},
		{"", `20261201 10:00:00,db1,a,b,192.0.2.7,12,0,FAILED_CONNECT,,,1045`},
		{"dovecot", `imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, rip=1, y>, method=PLAIN, rip=192.0.2.7, lip=198.51.100.1`},
		{"vsftpd", `[x: Client "y] FAIL LOGIN: Client "192.0.2.7"`},
	} {
		var l SignInLog
		if s, ok, _ := readSignIn(&l, c.program, c.line); !ok || s.Accepted || s.User != "" {
			t.Errorf("%+v ok=%t from %s", s, ok, c.line)
		}
	}
}

// A name of MariaDB can be a whole line that looks right. Such a line may raise an
// alert, but it must never block the address in it.
func TestMySQLSignInsBlockNobody(t *testing.T) {
	for service, want := range map[string]bool{"mysql": true, "postgresql": false} {
		event := NewSecurityEvent("auth", "", SeverityInfo, "")
		if (LoggedSignIn{Service: service, Peer: "192.0.2.7"}).Fill(event); event.ObservationOnly != want {
			t.Errorf("%s: observation only %t", service, event.ObservationOnly)
		}
	}
}

func TestATornLineEndsSoon(t *testing.T) {
	var l SignInLog
	line := `2026-12-01 10:00:00 12 [Warning] Access denied for user 'bob'@'192.0.2.7' (using password: YES)`
	l.ReadLine("", `2026-12-01 10:00:00 12 [Warning] Access denied for user 'x`)
	if s, ok, known := l.ReadLine("", "y'@'192.0.2.8' (using password: YES)"); ok || !known {
		t.Errorf("the rest of the name: %+v", s)
	}
	if _, _, known := l.ReadLine("other", "sshd line"); known {
		t.Error("another file counts as torn")
	}
	n := 0
	for s := (LoggedSignIn{}); s.User == "" && n < 50; n++ {
		s, _, _ = l.ReadLine("", line)
	}
	if n < 2 || n > 12 {
		t.Errorf("%d lines without a name", n)
	}
	if s, ok, _ := l.ReadLine("", `2026-12-01 10:00:00 12 [Warning] Access denied for user 'root'@'localhost'`); !ok || s.User != "root" || s.Peer != "" {
		t.Errorf("without a password: %+v", s)
	}
}

// Containers use the same small process numbers. Two connections of one number
// at a time must not swap their addresses.
func TestPostgresAddressesStayApart(t *testing.T) {
	var l SignInLog
	received := func(from, ip string) { l.ReadLine(from, pgHead+"LOG:  connection received: host="+ip+" port=1") }
	failed := func(from string) string {
		s, ok, _ := l.ReadLine(from, pgHead+`FATAL:  password authentication failed for user "bob"`)
		if !ok {
			t.Fatal("not read")
		}
		return s.Peer
	}
	received("a", "192.0.2.1")
	received("b", "192.0.2.2")
	if a, b := failed("a"), failed("b"); a != "192.0.2.1" || b != "192.0.2.2" {
		t.Errorf("two computers: %s %s", a, b)
	}
	received("a", "192.0.2.1")
	received("a", "192.0.2.2")
	if first, second := failed("a"), failed("a"); first != "" || second != "" {
		t.Errorf("one number twice: %q %q", first, second)
	}
	for i := range maxSignInPeers + 50 {
		received(fmt.Sprint("flood", i), "192.0.2.3")
	}
	if len(l.peers) > maxSignInPeers {
		t.Errorf("%d addresses kept", len(l.peers))
	}
}
