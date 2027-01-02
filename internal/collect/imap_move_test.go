package collect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// folderServer is a mail server with folders that can be changed.
// tests/real/imap_server.py does the same with Dovecot.
type folderServer struct {
	net.Listener
	mu       sync.Mutex
	offers   string
	folders  map[string]map[int]string
	next     map[string]int
	validity int
	below    bool // all folders are below INBOX
	silent   bool // does not say where a copy went
	lose     bool // says yes to a copy and cuts it
	commands []string
	// The next command that starts like this goes wrong: the connection ends after
	// the work, or before it, or the server says no.
	cut, drop, refuse string
}

// fails takes one fault away when the command meets it.
func (s *folderServer) fails(fault *string, command string) bool {
	if *fault == "" || !strings.HasPrefix(command, *fault) {
		return false
	}
	*fault = ""
	return true
}

var imapWords = regexp.MustCompile(`"([^"]*)"`)

func startFolderServer(t *testing.T, offers string) *folderServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &folderServer{Listener: l, offers: offers, validity: 7, folders: map[string]map[int]string{"INBOX": {}}, next: map[string]int{"INBOX": 1}}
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

func (s *folderServer) put(folder, text string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(folder, text)
}

func (s *folderServer) add(folder, text string) int {
	n := max(s.next[folder], 1)
	s.folders[folder][n], s.next[folder] = text, n+1
	return n
}

func (s *folderServer) all(folder string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Values(s.folders[folder]))
}

func (s *folderServer) serve(conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	say := func(format string, args ...any) { fmt.Fprintf(conn, format+"\r\n", args...) }
	say("* OK ready")
	open, write := "", false
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		tag, command, _ := strings.Cut(strings.TrimSpace(line), " ")
		word, uid := "", 0
		if m := imapWords.FindAllStringSubmatch(command, -1); m != nil {
			word = m[len(m)-1][1]
		}
		if part := strings.Fields(command); len(part) > 2 && part[0] == "UID" {
			uid, _ = strconv.Atoi(part[2])
		}
		answer := "OK done"
		s.mu.Lock()
		s.commands = append(s.commands, command)
		box := s.folders[open]
		if s.fails(&s.drop, command) {
			s.mu.Unlock()
			return
		}
		cut := s.fails(&s.cut, command)
		switch {
		case s.fails(&s.refuse, command):
			answer = "NO not now"
		case command == "CAPABILITY":
			say("* CAPABILITY IMAP4rev1 %s", s.offers)
		case strings.HasPrefix(command, "LOGIN "), command == "LOGOUT", strings.HasPrefix(command, "SUBSCRIBE "):
		case command == `LIST "" ""`:
			say(`* LIST (\Noselect) "." ""`)
		case strings.HasPrefix(command, "LIST "):
			if s.folders[word] != nil {
				say(`* LIST (\HasNoChildren) "." "%s"`, word)
			}
		case strings.HasPrefix(command, "CREATE "):
			if s.below && !strings.HasPrefix(word, "INBOX.") {
				answer = "NO only below INBOX"
			} else {
				s.folders[word] = map[int]string{}
			}
		case strings.HasPrefix(command, "SELECT "), strings.HasPrefix(command, "EXAMINE "):
			if s.folders[word] == nil {
				answer = "NO no such folder"
				break
			}
			open, write = word, strings.HasPrefix(command, "SELECT ")
			say("* OK [UIDVALIDITY %d] valid", s.validity)
			say("* OK [UIDNEXT %d] next", max(s.next[word], 1))
		case strings.HasPrefix(command, "UID SEARCH"):
			found := ""
			for _, n := range slices.Sorted(maps.Keys(box)) {
				found += " " + strconv.Itoa(n)
			}
			say("* SEARCH%s", found)
		case strings.HasPrefix(command, "UID FETCH"):
			text, there := box[uid]
			head, _, _ := strings.Cut(text, "\r\n\r\n")
			head += "\r\n\r\n"
			switch {
			case !there:
			case strings.Contains(command, "RFC822.SIZE"):
				say("* 1 FETCH (UID %d RFC822.SIZE %d)", uid, len(text))
			case strings.Contains(command, "[HEADER]"):
				say("* 1 FETCH (UID %d BODY[HEADER] {%d}", uid, len(head))
				_, _ = io.WriteString(conn, head+")\r\n")
			default:
				say("* 1 FETCH (UID %d BODY[]<0> {%d}", uid, len(text))
				_, _ = io.WriteString(conn, text+")\r\n")
			}
		case strings.HasPrefix(command, "UID MOVE") && write && strings.Contains(s.offers, "MOVE"), strings.HasPrefix(command, "UID COPY"):
			if s.folders[word] == nil || box[uid] == "" {
				answer = "NO [TRYCREATE] no"
				break
			}
			text := box[uid]
			if s.lose {
				text = text[:len(text)-5]
			}
			to := s.add(word, text)
			if strings.HasPrefix(command, "UID MOVE") {
				delete(box, uid)
				if !s.silent {
					say("* OK [COPYUID %d %d %d] moved", s.validity, uid, to)
				}
			} else if !s.silent {
				answer = fmt.Sprintf("OK [COPYUID %d %d %d] copied", s.validity, uid, to)
			}
		case strings.HasPrefix(command, "UID STORE") && write:
		case strings.HasPrefix(command, "UID EXPUNGE") && write && strings.Contains(s.offers, "UIDPLUS"):
			delete(box, uid)
		default:
			answer = "BAD unknown"
		}
		s.mu.Unlock()
		if cut {
			return
		}
		say("%s %s", tag, answer)
	}
}

// moving is a collector on that server and the last message that it read.
type moving struct {
	*IMAPCollector
	s      *folderServer
	events []*core.SecurityEvent
}

func startMoving(t *testing.T, s *folderServer, folder string) *moving {
	t.Helper()
	t.Setenv("IMAP_PASSWORD", "x")
	c := NewIMAPCollector("imap://anna@"+s.Addr().String(), "")
	c.mayMove = true
	c.useCheckpointDir(folder)
	if err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	m := &moving{IMAPCollector: c, s: s}
	m.read(t, 0)
	return m
}

func (m *moving) read(t *testing.T, want int) {
	t.Helper()
	m.events = nil
	if state := m.poll(context.Background(), func(e *core.SecurityEvent) error { m.events = append(m.events, e); return nil }, zerolog.Nop()); state != "current" {
		t.Fatal(state)
	}
	if len(m.events) != want {
		t.Fatalf("%d messages were read, want %d", len(m.events), want)
	}
}

func placeOf(c *IMAPCollector, uid int, text string) core.MailPlace {
	return core.MailPlace{Mailbox: c.moves.name, Validity: 7, UID: uint32(uid), Key: mailKey([]byte(text))}
}

func TestMailIsPutAsideAndBack(t *testing.T) {
	for name, change := range map[string]func(*folderServer){
		"MOVE":                        func(s *folderServer) { s.offers = "MOVE UIDPLUS" },
		"MOVE that says no number":    func(s *folderServer) { s.offers, s.silent = "MOVE", true },
		"COPY and EXPUNGE":            func(s *folderServer) { s.offers = "UIDPLUS" },
		"all folders are below INBOX": func(s *folderServer) { s.offers, s.below = "MOVE UIDPLUS", true },
	} {
		t.Run(name, func(t *testing.T) {
			s := startFolderServer(t, "")
			change(s)
			state := t.TempDir()
			m := startMoving(t, s, state)
			s.put("INBOX", testMail("good"))
			bad := testMail("bad")
			uid := s.put("INBOX", bad)
			s.put("INBOX", testMail("better"))
			m.read(t, 3)
			if !strings.Contains(fmt.Sprint(m.events[1].Details["mail_mark"]), fmt.Sprintf(" 7 %d %s ", uid, mailKey([]byte(bad)))) {
				t.Errorf("mark %v", m.events[1].Details["mail_mark"])
			}
			id, details, err := m.MoveMail(context.Background(), placeOf(m.IMAPCollector, uid, bad))
			if err != nil || !strings.Contains(details, "1sec enforce undo "+id) {
				t.Fatalf("%s %s %v", id, details, err)
			}
			aside := imapAside
			if s.below {
				aside = "INBOX." + imapAside
			}
			if got := s.all("INBOX"); !slices.Equal(got, []string{testMail("better"), testMail("good")}) || !slices.Equal(s.all(aside), []string{bad}) {
				t.Fatalf("inbox %q, aside %q", got, s.all(aside))
			}
			m.read(t, 0)
			again, _, err := m.MoveMail(context.Background(), placeOf(m.IMAPCollector, uid, bad))
			if again != id || err != nil {
				t.Errorf("a second alert about the same mail: %s %v", again, err)
			}

			m = startMoving(t, s, state) // the list survives a restart
			if err := m.ReturnMail(context.Background(), "mail-unknown"); !errors.Is(err, core.ErrNoSuchMail) {
				t.Error(err)
			}
			if err := m.ReturnMail(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			if len(s.all("INBOX")) != 3 || len(s.all(aside)) != 0 {
				t.Fatalf("after the undo: inbox %q, aside %q", s.all("INBOX"), s.all(aside))
			}
			m.read(t, 0) // it came back with a new number and is not judged again
			if err := m.ReturnMail(context.Background(), id); err == nil {
				t.Error("put back twice")
			}
		})
	}
}

func TestNothingMovesWhenSomethingDoesNotFit(t *testing.T) {
	for name, change := range map[string]func(*folderServer, *core.MailPlace){
		"neither MOVE nor UIDPLUS": func(s *folderServer, _ *core.MailPlace) { s.offers = "IDLE" },
		"numbered anew":            func(s *folderServer, _ *core.MailPlace) { s.validity = 8 },
		"another mail":             func(s *folderServer, p *core.MailPlace) { p.UID-- },
		"mail is gone":             func(_ *folderServer, p *core.MailPlace) { p.UID += 50 },
		"copy without a number":    func(s *folderServer, _ *core.MailPlace) { s.offers, s.silent = "UIDPLUS", true },
		"copy is cut":              func(s *folderServer, _ *core.MailPlace) { s.offers, s.lose = "UIDPLUS", true },
	} {
		s := startFolderServer(t, "MOVE UIDPLUS")
		m := startMoving(t, s, t.TempDir())
		s.put("INBOX", testMail("good"))
		uid := s.put("INBOX", testMail("bad"))
		place := placeOf(m.IMAPCollector, uid, testMail("bad"))
		s.mu.Lock()
		change(s, &place)
		s.mu.Unlock()
		if _, _, err := m.MoveMail(context.Background(), place); err == nil {
			t.Errorf("%s: no error", name)
		} else if got := s.all("INBOX"); len(got) != 2 {
			t.Errorf("%s: the inbox changed: %q", name, got)
		}
	}
}

// A lost connection hides what the server did. The note must survive it, and the
// mail must never be in the inbox twice.
func TestHalfMoves(t *testing.T) {
	const notKnown, still = "not known whether the mail moved", "still in the mailbox"
	for name, tc := range map[string]struct {
		offers string
		fault  func(*folderServer)
		says   string // empty: nothing happened, and no note is left
		left   int    // mails in the inbox after the attempt
		undo   string // empty: the undo brings it back
	}{
		"MOVE was done, no answer":     {"MOVE UIDPLUS", func(s *folderServer) { s.cut = "UID MOVE" }, notKnown, 0, ""},
		"MOVE was not done, no answer": {"MOVE UIDPLUS", func(s *folderServer) { s.drop = "UID MOVE" }, notKnown, 1, still},
		"MOVE was refused":             {"MOVE UIDPLUS", func(s *folderServer) { s.refuse = "UID MOVE" }, "", 1, ""},
		"COPY was done, no answer":     {"UIDPLUS", func(s *folderServer) { s.cut = "UID COPY" }, still, 1, still},
		"COPY without a number":        {"UIDPLUS", func(s *folderServer) { s.silent = true }, still, 1, still},
		"COPY was refused":             {"UIDPLUS", func(s *folderServer) { s.refuse = "UID COPY" }, "", 1, ""},
		"the mark was made, no answer": {"UIDPLUS", func(s *folderServer) { s.cut = "UID STORE" }, still, 1, still},
		"EXPUNGE was refused":          {"UIDPLUS", func(s *folderServer) { s.refuse = "UID EXPUNGE" }, still, 1, still},
		"EXPUNGE was done, no answer":  {"UIDPLUS", func(s *folderServer) { s.cut = "UID EXPUNGE" }, notKnown, 0, ""},
		"EXPUNGE not done, no answer":  {"UIDPLUS", func(s *folderServer) { s.drop = "UID EXPUNGE" }, notKnown, 1, still},
		"lost before the first change": {"UIDPLUS", func(s *folderServer) { s.drop = "SELECT" }, "", 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := startFolderServer(t, tc.offers)
			state := t.TempDir()
			m := startMoving(t, s, state)
			bad := testMail("bad")
			place := placeOf(m.IMAPCollector, s.put("INBOX", bad), bad)
			s.mu.Lock()
			tc.fault(s)
			s.mu.Unlock()
			_, _, err := m.MoveMail(context.Background(), place)
			if err == nil || !strings.Contains(err.Error(), tc.says) || tc.says == "" && strings.Contains(err.Error(), "not known") {
				t.Fatalf("the history says %v", err)
			}
			if got := len(s.all("INBOX")); got != tc.left {
				t.Fatalf("%d mails in the inbox", got)
			}
			id := core.MailIDPrefix + place.Key[:10]
			if tc.says == "" {
				if err := m.ReturnMail(context.Background(), id); !errors.Is(err, core.ErrNoSuchMail) {
					t.Fatalf("a note is left: %v", err)
				}
				return
			}
			m = startMoving(t, s, state) // the note survives a restart
			if _, _, err := m.MoveMail(context.Background(), place); err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("a second alert about the same mail: %v", err)
			}
			if err := m.ReturnMail(context.Background(), id); tc.undo == "" && err != nil || tc.undo != "" && (err == nil || !strings.Contains(err.Error(), tc.undo)) {
				t.Errorf("the undo says %v", err)
			}
			if got := s.all("INBOX"); !slices.Equal(got, []string{bad}) {
				t.Errorf("after the undo: %q", got)
			}
		})
	}
}

func TestHalfReturn(t *testing.T) {
	for _, offers := range []string{"MOVE UIDPLUS", "UIDPLUS"} {
		for _, fault := range []func(*folderServer){
			func(s *folderServer) {
				s.cut = "UID" + map[bool]string{true: " MOVE", false: " COPY"}[strings.Contains(s.offers, "MOVE")]
			},
			func(s *folderServer) {
				s.drop = "UID" + map[bool]string{true: " MOVE", false: " COPY"}[strings.Contains(s.offers, "MOVE")]
			},
		} {
			s := startFolderServer(t, offers)
			m := startMoving(t, s, t.TempDir())
			bad := testMail("bad")
			id, _, err := m.MoveMail(context.Background(), placeOf(m.IMAPCollector, s.put("INBOX", bad), bad))
			if err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			fault(s)
			s.mu.Unlock()
			if err := m.ReturnMail(context.Background(), id); err == nil || !strings.Contains(err.Error(), "not known whether the mail is back") {
				t.Errorf("%s: %v", offers, err)
			}
			if err := m.ReturnMail(context.Background(), id); err != nil {
				t.Errorf("%s: the second try: %v", offers, err)
			}
			if got := s.all("INBOX"); !slices.Equal(got, []string{bad}) {
				t.Errorf("%s: the inbox holds %q", offers, got)
			}
			if _, _, err := m.MoveMail(context.Background(), placeOf(m.IMAPCollector, 1, bad)); err == nil || !strings.Contains(err.Error(), "put this mail back") {
				t.Errorf("%s: an alert after the undo: %v", offers, err)
			}
		}
	}
}

func TestAtMostTwentyMailsAnHourAreMoved(t *testing.T) {
	s := startFolderServer(t, "MOVE UIDPLUS")
	m := startMoving(t, s, t.TempDir())
	now := time.Now()
	m.now = func() time.Time { return now }
	move := func(n int) error {
		text := testMail(strconv.Itoa(n))
		_, _, err := m.MoveMail(context.Background(), placeOf(m.IMAPCollector, s.put("INBOX", text), text))
		return err
	}
	for n := range movesPerHour {
		if err := move(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := move(100); err == nil || len(s.all("INBOX")) != 1 {
		t.Errorf("number 21 was moved too: %v", err)
	}
	now = now.Add(time.Hour + time.Second)
	if err := move(101); err != nil {
		t.Error(err)
	}
}

func TestMovingNeedsAPlaceForItsList(t *testing.T) {
	t.Setenv("IMAP_PASSWORD", "x")
	c := NewIMAPCollector("imap://anna@127.0.0.1", "")
	c.mayMove = true
	if err := c.prepare(); err == nil {
		t.Error("started without a data folder")
	}
	// Without move: true nothing is marked and nothing is skipped.
	folder := t.TempDir()
	s := startFolderServer(t, "MOVE")
	c = NewIMAPCollector("imap://anna@"+s.Addr().String(), "")
	c.useCheckpointDir(folder)
	if err := c.prepare(); err != nil {
		t.Fatal(err)
	}
	m := &moving{IMAPCollector: c, s: s}
	m.read(t, 0)
	s.put("INBOX", testMail("x"))
	m.read(t, 1)
	if m.events[0].Details["mail_mark"] != nil {
		t.Error("a mailbox that is only read was marked")
	}
	if files, _ := filepath.Glob(filepath.Join(folder, "*-moved.json")); len(files) > 0 {
		t.Error(files)
	}
	_ = os.Remove(folder)
}
