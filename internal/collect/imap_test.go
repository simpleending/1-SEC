package collect

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// mailServer speaks as much IMAP as the collector uses. tests/real/mailbox.py
// does the same with Dovecot.
type mailServer struct {
	net.Listener
	mu       sync.Mutex
	validity int
	mails    map[int]string
	password string
	login    bool // offers only LOGIN
	damaged  int  // the server cannot give this one
	commands []string
	trust    *tls.Config
}

func startMailServer(t *testing.T) *mailServer {
	t.Helper()
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(web.Certificate())
	cert := web.TLS.Certificates[0]
	web.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	s := &mailServer{Listener: l, validity: 7, mails: map[int]string{}, password: `open "sesame"\`, trust: &tls.Config{RootCAs: pool}}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *mailServer) serve(conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	say := func(format string, args ...any) { fmt.Fprintf(conn, format+"\r\n", args...) }
	say("* OK ready {not a block}")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		tag, command, _ := strings.Cut(strings.TrimSpace(line), " ")
		s.mu.Lock()
		s.commands = append(s.commands, command)
		numbers := make([]int, 0, len(s.mails))
		for n := range s.mails {
			numbers = append(numbers, n)
		}
		slices.Sort(numbers)
		switch {
		case command == "CAPABILITY" && s.login:
			say("* CAPABILITY IMAP4rev1")
		case command == "CAPABILITY":
			say("* capability IMAP4rev1 AUTH=PLAIN")
		case command == "AUTHENTICATE PLAIN":
			say("+ ")
			answer, _ := in.ReadString('\n')
			secret, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(answer))
			if string(secret) != "\x00anna@harborline.test\x00"+s.password {
				say("%s NO [AUTHENTICATIONFAILED] no", tag)
				s.mu.Unlock()
				continue
			}
		case strings.HasPrefix(command, "LOGIN "):
			if command != `LOGIN "anna@harborline.test" "open \"sesame\"\\"` {
				say("%s NO no", tag)
				s.mu.Unlock()
				continue
			}
		case command == `EXAMINE "Archive"`:
			next := 1
			if len(numbers) > 0 {
				next = numbers[len(numbers)-1] + 1
			}
			say("* %d EXISTS", len(numbers))
			say("* OK [UIDVALIDITY %d] valid", s.validity)
			say("* OK [UIDNEXT %d] next", next)
		case strings.HasPrefix(command, "UID SEARCH UID "):
			from, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(command, "UID SEARCH UID "), ":*"))
			found := ""
			for i, n := range numbers {
				if n >= from || i == len(numbers)-1 { // as real servers do
					found += " " + strconv.Itoa(n)
				}
			}
			say("* SEARCH%s", found)
		case strings.HasPrefix(command, "UID FETCH "):
			n, _ := strconv.Atoi(strings.Fields(command)[2])
			if n == s.damaged {
				say("%s NO [SERVERBUG] cannot be read", tag)
				s.mu.Unlock()
				continue
			}
			if text, ok := s.mails[n]; ok {
				say("* 1 FETCH (UID %d BODY[]<0> {%d}", n, len(text))
				_, _ = io.WriteString(conn, text+")\r\n")
			}
		case command == "LOGOUT":
			say("* BYE")
		default:
			say("%s BAD unknown", tag)
			s.mu.Unlock()
			continue
		}
		s.mu.Unlock()
		say("%s OK done", tag)
	}
}

func (s *mailServer) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

func testMail(subject string) string {
	return "From: Ben <ben@partner.test>\r\nTo: anna@harborline.test\r\nSubject: " + subject + "\r\nMessage-ID: <" + subject + "@partner.test>\r\n\r\nSee you at {12}\r\n"
}

func TestMailboxIsReadOnceAndNeverChanged(t *testing.T) {
	s := startMailServer(t)
	t.Setenv("IMAP_PASSWORD", s.password)
	folder := t.TempDir()
	var got []string
	publish := func(e *core.SecurityEvent) error {
		if e.Type != "email_received" || e.Source != "collector:mail" {
			t.Errorf("unexpected event %s from %s", e.Type, e.Source)
		}
		got = append(got, fmt.Sprint(e.Details["subject"]))
		return nil
	}
	newOne := func() *IMAPCollector {
		c := NewIMAPCollector("imaps://anna%40harborline.test@"+s.Addr().String()+"/Archive", "")
		c.tls = s.trust
		c.useCheckpointDir(folder)
		if err := c.prepare(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	look := func(c *IMAPCollector, state string, want ...string) {
		t.Helper()
		got = nil
		if answer := c.poll(context.Background(), publish, zerolog.Nop()); answer != state || !slices.Equal(got, want) {
			t.Fatalf("%s with %q, want %s with %q", answer, got, state, want)
		}
	}
	s.set(func() { s.mails[3] = testMail("old") })
	c := newOne()
	look(c, "current")
	look(c, "current") // the server answers 4:* with message 3
	s.set(func() { s.mails[4], s.mails[9] = testMail("first"), testMail("second") })
	look(c, "current", "first", "second")
	s.set(func() { s.login, s.mails[10] = true, testMail("third") })
	look(newOne(), "current", "third") // after a restart, and with LOGIN
	s.set(func() {
		for n := range imapRound + 5 {
			s.mails[11+n] = testMail(strconv.Itoa(n))
		}
	})
	c = newOne()
	if state := c.poll(context.Background(), publish, zerolog.Nop()); state != "catching_up" {
		t.Fatal(state)
	}
	look(c, "current", "200", "201", "202", "203", "204")
	s.set(func() { s.mails[400] = testMail("again") })
	busy := errors.New("busy")
	if state := c.poll(context.Background(), func(*core.SecurityEvent) error { return busy }, zerolog.Nop()); state != "publish_failed" {
		t.Fatal(state)
	}
	look(c, "current", "again")
	// A message that the server cannot give is left out after a few tries.
	s.set(func() { s.damaged, s.mails[401], s.mails[402] = 401, testMail("damaged"), testMail("behind") })
	for range imapTries {
		look(c, "fetch_failed")
	}
	look(c, "current", "behind")
	s.set(func() { s.validity, s.mails = 8, map[int]string{1: testMail("renumbered")} })
	look(c, "partial_response")
	s.set(func() { s.mails[2] = testMail("after") })
	look(c, "current", "after")

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, command := range s.commands {
		if strings.HasPrefix(command, "UID FETCH") && !strings.Contains(command, "BODY.PEEK[]") || strings.HasPrefix(command, "SELECT") || strings.Contains(command, "STORE") {
			t.Errorf("%q can change the mailbox", command)
		}
	}
}

func TestMailboxWithAWrongPasswordIsNotHammered(t *testing.T) {
	s := startMailServer(t)
	t.Setenv("IMAP_PASSWORD", "wrong")
	c := NewIMAPCollector("imaps://anna%40harborline.test@"+s.Addr().String()+"/Archive", "")
	c.tls = s.trust
	if err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c.now = func() time.Time { return now }
	var log strings.Builder
	for range 24 * 60 {
		if state := c.poll(context.Background(), nil, zerolog.New(&log)); state != "fetch_failed" {
			t.Fatal(state)
		}
		now = now.Add(time.Minute)
	}
	s.mu.Lock()
	tries := strings.Count(strings.Join(s.commands, "\n"), "AUTHENTICATE")
	s.mu.Unlock()
	if tries < 20 || tries > 40 {
		t.Errorf("%d tries in a day", tries)
	}
	if strings.Contains(log.String(), "wrong") || strings.Contains(log.String(), "anna") || !strings.Contains(log.String(), "app password") {
		t.Error("the log shows a secret or lacks the hint: " + log.String()[:300])
	}
	// A certificate that nobody vouches for ends the connection before the password.
	c.tls, c.notBefore = nil, time.Time{}
	s.set(func() { s.commands = nil })
	if state := c.poll(context.Background(), nil, zerolog.Nop()); state != "fetch_failed" {
		t.Fatal(state)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.commands) > 0 {
		t.Errorf("sent %q to an unknown server", s.commands)
	}
}

func TestMailboxSettings(t *testing.T) {
	t.Setenv("IMAP_PASSWORD", "x")
	t.Setenv("IMAP_USER", "")
	for target, ok := range map[string]bool{
		"imaps://anna@mail.harborline.test/INBOX": true, "imaps://anna@mail.harborline.test": true, "imap://anna@127.0.0.1:1143": true,
		"imap://anna@mail.harborline.test": false, "imaps://mail.harborline.test/INBOX": false, "mail.harborline.test": false,
		"imaps://anna:secret@mail.harborline.test": false, "https://anna@mail.harborline.test": false,
		"imaps://anna%0d%0aA@mail.harborline.test": false, "": false,
	} {
		c := NewIMAPCollector(target, "")
		if err := c.prepare(); (err == nil) != ok {
			t.Errorf("%s: %v", target, err)
		} else if err != nil && strings.Contains(err.Error(), "secret") || strings.Contains(c.Name(), "secret") {
			t.Errorf("%s: the password is shown", target)
		}
	}
	t.Setenv("IMAP_PASSWORD", "")
	for _, name := range []string{"ENTRA_TENANT", "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"} {
		t.Setenv(name, "harborline.test")
	}
	c := NewIMAPCollector("imaps://archive%40harborline.test@outlook.office365.com", "")
	c.useCheckpointDir(filepath.Join(t.TempDir(), "state"))
	if err := c.prepare(); err != nil || c.microsoft == nil || c.microsoft.graph != "https://outlook.office365.com" {
		t.Errorf("Exchange Online: %v", err)
	}
	if err := NewIMAPCollector("imaps://archive%40harborline.test@mail.harborline.test", "").prepare(); err == nil {
		t.Error("the token for Microsoft must not go to another server")
	}
}
