package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

const mailPassword = "correct-horse-password"

type receivedMail struct {
	from string
	to   []string
	data string
	tls  bool
}

// smtpServer is a small real mail server on this computer.
type smtpServer struct {
	address  string
	cert     *tls.Certificate
	implicit bool   // TLS from the first byte
	offers   string // the AUTH methods
	refuse   string // answer to RCPT for this address

	mu       sync.Mutex
	mails    []receivedMail
	commands []string
}

func startSMTP(t *testing.T, s *smtpServer) *smtpServer {
	t.Helper()
	listener := listen(t, "127.0.0.1:0")
	s.address = listener.Addr().String()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *smtpServer) serve(conn net.Conn) {
	defer func() { conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	secure := false
	if s.implicit {
		conn, secure = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*s.cert}}), true
	}
	reader := textproto.NewReader(bufio.NewReader(conn))
	say := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	say("220 test")
	var current receivedMail
	signIn := func(user, password string) {
		if user == "alerts" && password == mailPassword {
			say("235 ok")
		} else {
			say("535 5.7.8 bad credentials for " + password)
		}
	}
	decode := func(text string) string {
		data, _ := base64.StdEncoding.DecodeString(text)
		return string(data)
	}
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return
		}
		verb, rest, _ := strings.Cut(line, " ")
		s.mu.Lock()
		s.commands = append(s.commands, strings.ToUpper(verb))
		s.mu.Unlock()
		switch strings.ToUpper(verb) {
		case "EHLO":
			say("250-test")
			if s.cert != nil && !secure {
				say("250-STARTTLS")
			}
			say("250 AUTH " + s.offers)
		case "STARTTLS":
			say("220 go")
			conn, secure = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*s.cert}}), true
			reader = textproto.NewReader(bufio.NewReader(conn))
		case "AUTH":
			method, first, _ := strings.Cut(rest, " ")
			if method == "PLAIN" {
				parts := strings.Split(decode(first), "\x00")
				signIn(parts[1], parts[2])
				continue
			}
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			user, _ := reader.ReadLine()
			say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			password, _ := reader.ReadLine()
			signIn(decode(user), decode(password))
		case "MAIL":
			current = receivedMail{from: rest, tls: secure}
			say("250 ok")
		case "RCPT":
			if s.refuse != "" && strings.Contains(rest, s.refuse) {
				say("550 no such user")
				continue
			}
			current.to = append(current.to, rest)
			say("250 ok")
		case "DATA":
			say("354 go")
			data, err := reader.ReadDotBytes()
			if err != nil {
				return
			}
			current.data = string(data)
			s.mu.Lock()
			s.mails = append(s.mails, current)
			s.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (s *smtpServer) received() []receivedMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.mails)
}

func (s *smtpServer) sawCommand(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.commands, name)
}

func (s *smtpServer) wait(t *testing.T, count int) []receivedMail {
	t.Helper()
	waitFor(t, "mail", func() bool { return len(s.received()) >= count })
	return s.received()
}

// read decodes a message and gives its headers, subject and body.
func readMail(t *testing.T, data string) (mail.Header, string, string) {
	t.Helper()
	message, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil {
		t.Fatal(err)
	}
	return message.Header, subject, strings.ReplaceAll(string(body), "\r\n", "\n")
}

func emailOutput(server *smtpServer, caFile string) OutputConfig {
	o := OutputConfig{Name: "mail", Type: "email", Address: server.address, CAFile: caFile,
		From: "1-SEC <alerts@example.test>", To: []string{"ops@example.test", "Night Shift <night@example.test>"}}
	if caFile == "" {
		o.Protocol = "plain"
	}
	return o
}

func fastGroups(t *testing.T, unit time.Duration) {
	t.Helper()
	old := mailGroupUnit
	mailGroupUnit = unit
	t.Cleanup(func() { mailGroupUnit = old })
}

func outputRow(all *AlertOutputs) map[string]interface{} { return all.Stats()[0] }

func TestEmailOverSTARTTLSWithSignIn(t *testing.T) {
	quickOutputs(t)
	t.Setenv("ONESEC_TEST_MAIL", mailPassword)
	caFile, cert := testCA(t)
	for _, offers := range []string{"PLAIN LOGIN", "LOGIN"} {
		server := startSMTP(t, &smtpServer{cert: &cert, offers: offers})
		o := emailOutput(server, caFile)
		o.Username, o.PasswordEnv = "alerts", "ONESEC_TEST_MAIL"
		var logs bytes.Buffer
		all := startOutputs(t, zerolog.New(zerolog.SyncWriter(&logs)), "", o)

		alert := testAlert("Password guessing")
		alert.Description = "Many failed sign-ins. Command: /usr/bin/x --password=hunter2 secret-argument (parent: bash)."
		alert.Mitigations = []string{"Block the address", "Check the account"}
		alert.Metadata["hostname"] = "web1"
		alert.Metadata["raw_line"] = "RAW-RECORD-MARKER"
		low := testAlert("Only medium")
		low.Severity = SeverityMedium
		all.Send(low) // below the lowest severity, which is high by default
		all.Send(alert)

		got := server.wait(t, 1)[0]
		header, subject, body := readMail(t, got.data)
		if !got.tls || len(got.to) != 2 || !strings.Contains(got.from, "<alerts@example.test>") {
			t.Fatalf("%+v", got)
		}
		if subject != "[1-SEC] HIGH: Password guessing on web1" || header.Get("To") == "" || header.Get("Message-Id") == "" {
			t.Fatal(subject, header)
		}
		for _, want := range []string{"Title:    Password guessing", "Severity: HIGH", "Module:   auth_fortress", "Computer: web1",
			"Alert ID: " + alert.ID, "Many failed sign-ins.", "- Block the address", "1sec alerts get"} {
			if !strings.Contains(body, want) {
				t.Fatalf("%q missing in\n%s", want, body)
			}
		}
		for _, secret := range []string{"hunter2", "secret-argument", "/usr/bin/x", "RAW-RECORD-MARKER", "203.0.113.9"} {
			if strings.Contains(got.data, secret) {
				t.Fatalf("%q must not be mailed:\n%s", secret, got.data)
			}
		}
		waitFor(t, "count", func() bool { return outputRow(all)["sent"] == uint64(1) })
		if len(server.received()) != 1 || strings.Contains(logs.String(), mailPassword) {
			t.Fatal("extra mail or a password in the log")
		}
	}
}

func TestEmailOverTLSChecksTheCertificate(t *testing.T) {
	quickOutputs(t)
	caFile, cert := testCA(t)
	otherCA, _ := testCA(t)
	server := startSMTP(t, &smtpServer{cert: &cert, implicit: true})
	o := emailOutput(server, caFile)
	o.Protocol = "tls"
	all := startOutputs(t, zerolog.Nop(), "", o)
	all.Send(testAlert("over tls"))
	if got := server.wait(t, 1)[0]; !got.tls {
		t.Fatal("not encrypted")
	}

	wrong := startSMTP(t, &smtpServer{cert: &cert})
	o = emailOutput(wrong, otherCA)
	all = startOutputs(t, zerolog.Nop(), "", o)
	all.Send(testAlert("untrusted"))
	waitFor(t, "a certificate error", func() bool { return strings.Contains(outputRow(all)["last_error"].(string), "certificate") })

	// STARTTLS not offered: nothing is sent in clear.
	clear := startSMTP(t, &smtpServer{})
	all = startOutputs(t, zerolog.Nop(), "", emailOutput(clear, caFile))
	all.Send(testAlert("no starttls"))
	waitFor(t, "a STARTTLS error", func() bool { return strings.Contains(outputRow(all)["last_error"].(string), "STARTTLS") })
	if len(wrong.received())+len(clear.received()) != 0 || clear.sawCommand("MAIL") {
		t.Fatal("sent without a checked connection")
	}
}

func TestEmailWrongPassword(t *testing.T) {
	quickOutputs(t)
	const wrong = "wrong-password-value"
	t.Setenv("ONESEC_TEST_MAIL", wrong)
	caFile, cert := testCA(t)
	server := startSMTP(t, &smtpServer{cert: &cert, offers: "PLAIN"}) // its answer repeats the password
	o := emailOutput(server, caFile)
	o.Username, o.PasswordEnv = "alerts", "ONESEC_TEST_MAIL"
	var logs bytes.Buffer
	all := startOutputs(t, zerolog.New(zerolog.SyncWriter(&logs)), "", o)
	all.Send(testAlert("never arrives"))
	waitFor(t, "a sign-in error", func() bool {
		return strings.Contains(outputRow(all)["last_error"].(string), "refused the user name or password (answer 535)")
	})
	waitFor(t, "giving up or holding", func() bool {
		row := outputRow(all)
		return row["failed"].(uint64) > 0 || row["waiting"].(int) > 0
	})
	all.Stop()
	if len(server.received()) != 0 || strings.Contains(logs.String(), wrong) || strings.Contains(outputRow(all)["last_error"].(string), wrong) {
		t.Fatal("mail sent or password shown", logs.String())
	}
}

func TestEmailGroupsLaterAlerts(t *testing.T) {
	quickOutputs(t)
	fastGroups(t, 300*time.Millisecond)
	server := startSMTP(t, &smtpServer{})
	o := emailOutput(server, "")
	o.GroupMinutes = 1
	all := startOutputs(t, zerolog.Nop(), "", o)

	all.Send(testAlert("first"))
	server.wait(t, 1) // at once
	for range maxAlertsInMail + 3 {
		all.Send(testAlert("later"))
	}
	critical := testAlert("worst")
	critical.Severity = SeverityCritical
	all.Send(critical) // more serious than the first, so it does not wait
	all.Send(critical)
	if row := outputRow(all); row["collecting"] != maxAlertsInMail+4 || row["not_listed"] != uint64(4) || len(server.received()) > 2 {
		t.Fatal(outputRow(all), len(server.received()))
	}
	mails := server.wait(t, 3)
	if _, subject, _ := readMail(t, mails[1].data); !strings.HasPrefix(subject, "[1-SEC] CRITICAL: worst on ") {
		t.Fatal(subject)
	}
	_, subject, body := readMail(t, mails[2].data)
	if !strings.HasPrefix(subject, "[1-SEC] 29 alerts, highest CRITICAL, on ") || strings.Count(body, "Title:    later") != maxAlertsInMail-1 ||
		!strings.Contains(body, "4 more alerts are not listed") {
		t.Fatal(subject, body)
	}
	// The grouped message began a new wait: only something worse goes at once.
	all.Send(testAlert("waits again"))
	if row := outputRow(all); row["collecting"] != 1 {
		t.Fatal("an alert after a grouped message did not wait", row)
	}
	server.wait(t, 4)
	// After a quiet group time the next alert goes at once again.
	time.Sleep(800 * time.Millisecond)
	started := time.Now()
	all.Send(testAlert("after the quiet"))
	server.wait(t, 5)
	if time.Since(started) > 250*time.Millisecond {
		t.Fatal("not sent at once", time.Since(started))
	}
}

func TestEmailListsTheMostSeriousAlerts(t *testing.T) {
	var sent []map[string]interface{}
	g := newMailGroup(OutputConfig{}, func(m map[string]interface{}) { sent = append(sent, m) })
	add := func(title string, severity Severity) {
		a := testAlert(title)
		a.Severity = severity
		g.add(a)
	}
	add("probe", SeverityCritical)
	for range maxAlertsInMail {
		add("noise", SeverityHigh)
	}
	add("the one", SeverityCritical)
	g.stop()
	text := fmt.Sprint(sent[1])
	if len(sent) != 2 || !strings.Contains(text, "the one") || strings.Count(text, "title:noise") != maxAlertsInMail-1 || sent[1]["more"] != float64(1) {
		t.Fatal(text)
	}
}

func TestEmailHourlyLimit(t *testing.T) {
	quickOutputs(t)
	fastGroups(t, 30*time.Millisecond)
	server := startSMTP(t, &smtpServer{})
	o := emailOutput(server, "")
	o.MaxPerHour, o.GroupMinutes = 2, 1
	all := startOutputs(t, zerolog.Nop(), "", o)
	all.Send(testAlert("one"))
	all.Send(testAlert("two"))
	server.wait(t, 2)
	all.Send(testAlert("three"))
	time.Sleep(200 * time.Millisecond)
	row := outputRow(all)
	if len(server.received()) != 2 || row["collecting"] != 1 || row["held_by_hourly_limit"].(uint64) == 0 {
		t.Fatal(len(server.received()), row)
	}
}

func TestEmailHostileTitleAddsNoHeaderOrRecipient(t *testing.T) {
	quickOutputs(t)
	server := startSMTP(t, &smtpServer{refuse: "night@"})
	all := startOutputs(t, zerolog.Nop(), "", emailOutput(server, ""))
	hostile := "x\r\nBcc: evil@example.test\r\n\r\n.\r\nMAIL FROM:<evil@example.test>\r\nRCPT TO:<evil@example.test> ü"
	alert := testAlert(hostile)
	alert.Module, alert.ID = "m\r\nCc: evil@example.test", "id\r\nX-Evil: 1"
	alert.Description = ".\r\n.\r\nRCPT TO:<evil@example.test>"
	alert.Metadata["hostname"] = "h\r\nReply-To: evil@example.test"
	all.Send(alert)
	got := server.wait(t, 1)[0]
	header, subject, _ := readMail(t, got.data)
	// The refused address was dropped, the other one got the mail.
	if len(got.to) != 1 || !strings.Contains(got.to[0], "ops@example.test") {
		t.Fatal(got.to)
	}
	for _, name := range []string{"Bcc", "Cc", "Reply-To", "X-Evil"} {
		if header.Get(name) != "" {
			t.Fatal("a forged header", name, got.data)
		}
	}
	if !strings.Contains(subject, "Bcc: evil@example.test") || !strings.Contains(subject, "ü") || len(server.received()) != 1 {
		t.Fatal(subject)
	}
}

func TestEmailWaitsForTheServerAndSurvivesARestart(t *testing.T) {
	quickOutputs(t)
	dir := t.TempDir()
	down := listen(t, "127.0.0.1:0")
	address := down.Addr().String()
	down.Close()
	o := emailOutput(&smtpServer{address: address}, "")
	all := startOutputs(t, zerolog.Nop(), dir, o)
	all.Send(testAlert("kept"))
	all.Send(testAlert("collected when the engine stopped"))
	waitFor(t, "an error", func() bool { return outputRow(all)["last_error"].(string) != "" })
	all.Stop()

	server := &smtpServer{address: address}
	listener := listen(t, address)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.serve(conn)
		}
	}()
	startOutputs(t, zerolog.Nop(), dir, o)
	var bodies string
	for _, m := range server.wait(t, 2) {
		_, _, body := readMail(t, m.data)
		bodies += body
	}
	if !strings.Contains(bodies, "Title:    kept") || !strings.Contains(bodies, "Title:    collected when the engine stopped") {
		t.Fatal(bodies)
	}
}

func TestEmailSettingsAreChecked(t *testing.T) {
	good := OutputConfig{Name: "mail", Type: "email", Address: "mail.example.test:587", From: "a@example.test", To: []string{"b@example.test"}}
	if err := good.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*OutputConfig){
		"no port":                 func(o *OutputConfig) { o.Address = "mail.example.test" },
		"plain to another server": func(o *OutputConfig) { o.Protocol = "plain" },
		"unknown protocol":        func(o *OutputConfig) { o.Protocol = "ssl" },
		"no from":                 func(o *OutputConfig) { o.From = "" },
		"from with a line break":  func(o *OutputConfig) { o.From = "a@example.test\r\nBcc: x@example.test" },
		"no recipient":            func(o *OutputConfig) { o.To = nil },
		"two in one":              func(o *OutputConfig) { o.To = []string{"a@example.test, b@example.test"} },
		"too many":                func(o *OutputConfig) { o.To = slices.Repeat(o.To, maxMailRecipients+1) },
		"user without password":   func(o *OutputConfig) { o.Username = "a" },
		"password in the file":    func(o *OutputConfig) { o.Username, o.PasswordEnv = "a", "p@ss word" },
		"unknown severity":        func(o *OutputConfig) { o.MinSeverity = "urgent" },
		"negative group":          func(o *OutputConfig) { o.GroupMinutes = -1 },
		"negative limit":          func(o *OutputConfig) { o.MaxPerHour = -1 },
		"a syslog setting":        func(o *OutputConfig) { o.Format = "cef" },
	} {
		o := good
		change(&o)
		err := o.check()
		if err == nil {
			t.Error("accepted:", name)
		} else if strings.Contains(err.Error(), "p@ss word") {
			t.Error("the value is repeated:", err)
		}
	}
	other := OutputConfig{Name: "s", Type: "syslog", Address: "127.0.0.1:514", Protocol: "udp", To: good.To}
	if other.check() == nil {
		t.Error("an email setting was accepted for syslog")
	}
}
