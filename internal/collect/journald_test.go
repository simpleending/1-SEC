package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// journalEntryOf is an entry as journalctl writes it, from a real sshd unless
// the changes say otherwise. A nil value removes a field.
func journalEntryOf(cursor int, message string, changes map[string]any) map[string]any {
	e := map[string]any{
		"__CURSOR": "s=abc;i=" + strconv.Itoa(cursor), "__REALTIME_TIMESTAMP": strconv.FormatInt(time.Now().UnixMicro(), 10),
		"_COMM": "sshd", "_EXE": "/usr/sbin/sshd", "_UID": "0", "_CAP_EFFECTIVE": "1ffffffffff", "_HOSTNAME": "web1",
		"SYSLOG_IDENTIFIER": "sshd", "SYSLOG_PID": "4242", "SYSLOG_FACILITY": "4", "MESSAGE": message,
	}
	for key, value := range changes {
		if value == nil {
			delete(e, key)
		} else {
			e[key] = value
		}
	}
	return e
}

const failedPassword = "Failed password for invalid user admin from 203.0.113.7 port 50022 ssh2"

func fieldsOf(t *testing.T, entry map[string]any) map[string]json.RawMessage {
	t.Helper()
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

// same compares what the two readers make of the same record.
func same(t *testing.T, got, want *core.SecurityEvent) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got.Type != want.Type || got.Module != want.Module || got.Source != want.Source || got.Severity != want.Severity ||
		got.Summary != want.Summary || got.SourceIP != want.SourceIP || !reflect.DeepEqual(got.Details, want.Details) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestJournalEntryGivesTheSameEventAsAuthLog(t *testing.T) {
	journal, file := NewJournalCollector("sign-ins"), NewAuthLogCollector("auth.log", "sign-ins")
	sudo := map[string]any{"_COMM": "sudo", "_EXE": "/usr/bin/sudo", "_UID": "1000", "SYSLOG_IDENTIFIER": "sudo", "SYSLOG_PID": nil, "SYSLOG_FACILITY": "10"}
	su := map[string]any{"_COMM": "su", "_EXE": "/bin/su", "_UID": "1000", "SYSLOG_IDENTIFIER": "su"}
	login := map[string]any{"_COMM": "login", "_EXE": "/usr/bin/login", "SYSLOG_IDENTIFIER": "login"}
	newSSH := map[string]any{"_COMM": "sshd-session", "_EXE": "/usr/lib/openssh/sshd-session (deleted)", "SYSLOG_IDENTIFIER": "sshd-session"}
	for name, c := range map[string]struct {
		message string
		changes map[string]any
		line    string
	}{
		"failed password": {failedPassword, nil, "Jan  2 15:04:05 web1 sshd[4242]: " + failedPassword},
		"accepted key": {"Accepted publickey for bob from 198.51.100.4 port 22 ssh2: ED25519 SHA256:x", nil,
			"Jan  2 15:04:05 web1 sshd[4242]: Accepted publickey for bob from 198.51.100.4 port 22 ssh2: ED25519 SHA256:x"},
		"new openssh": {failedPassword, newSSH, "Jan  2 15:04:05 web1 sshd-session[4242]: " + failedPassword},
		"sudo": {"   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id", sudo,
			"Jan  2 15:04:05 web1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"},
		"sudo refused": {"bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh", sudo,
			"Jan  2 15:04:05 web1 sudo: bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh"},
		"su": {"pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)", su,
			"Jan  2 15:04:05 web1 su[4242]: pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)"},
		"login": {"FAILED LOGIN (1) on '/dev/tty1' FOR 'root', Authentication failure", login,
			"Jan  2 15:04:05 web1 login[4242]: FAILED LOGIN (1) on '/dev/tty1' FOR 'root', Authentication failure"},
	} {
		t.Run(name, func(t *testing.T) {
			line, at, claimed := journalAuthLine(fieldsOf(t, journalEntryOf(1, c.message, c.changes)))
			if line == "" || claimed != "" || time.Since(at) > time.Minute {
				t.Fatalf("not read: %q %q %v", line, claimed, at)
			}
			same(t, journal.parser.parseLine(line), file.parseLine(c.line))
		})
	}
}

func TestJournalTrustsOnlyWhatTheJournalSet(t *testing.T) {
	sudo := func(more map[string]any) map[string]any {
		m := map[string]any{"_COMM": "sudo", "_EXE": "/usr/bin/sudo", "_UID": "1000", "SYSLOG_IDENTIFIER": "sudo"}
		for k, v := range more {
			m[k] = v
		}
		return m
	}
	for name, changes := range map[string]map[string]any{
		"logger -t sshd":             {"_COMM": "logger", "_EXE": "/usr/bin/logger", "_UID": "1000"},
		"logger run by root":         {"_COMM": "logger", "_EXE": "/usr/bin/logger"},
		"copy named sshd":            {"_EXE": "/tmp/sshd", "_UID": "1000"},
		"root program in a home":     {"_EXE": "/home/eve/sshd"},
		"own sshd started by a user": {"_UID": "1000"},
		"wrong file":                 {"_EXE": "/usr/bin/python3"},
		"no program fields":          {"_COMM": nil, "_EXE": nil},
		"sudo without rights":        sudo(map[string]any{"_CAP_EFFECTIVE": "0"}),
		"sudo with no rights field":  sudo(map[string]any{"_CAP_EFFECTIVE": nil}),
		"sudo elsewhere":             sudo(map[string]any{"_EXE": "/var/tmp/sudo"}),
		"two program names":          {"_COMM": []string{"sshd", "sshd"}},
	} {
		line, _, claimed := journalAuthLine(fieldsOf(t, journalEntryOf(1, failedPassword, changes)))
		if line != "" || claimed == "" {
			t.Errorf("%s: line %q claimed %q", name, line, claimed)
		}
	}
	// Records of other programs in the same facilities are left alone.
	line, _, claimed := journalAuthLine(fieldsOf(t, journalEntryOf(1, "New session 4 of user root.",
		map[string]any{"_COMM": "systemd-logind", "SYSLOG_IDENTIFIER": "systemd-logind"})))
	if line != "" || claimed != "" {
		t.Error("systemd-logind is not a sign-in program here", line, claimed)
	}
	// The identifier is chosen by the sender and never decides.
	line, _, _ = journalAuthLine(fieldsOf(t, journalEntryOf(1, failedPassword,
		map[string]any{"_COMM": "su", "_EXE": "/usr/bin/su", "_UID": "1000", "SYSLOG_IDENTIFIER": "sshd"})))
	if !strings.Contains(line, " su[4242]: ") || NewJournalCollector("").parser.parseLine(line).SourceIP != "" {
		t.Error("su must not pass as sshd", line)
	}
}

func TestJournalMessageCannotBecomeTwoLines(t *testing.T) {
	line, _, _ := journalAuthLine(fieldsOf(t, journalEntryOf(1, "a\nJan  2 15:04:05 web1 sshd[1]: "+failedPassword, nil)))
	if strings.Contains(line, "\n") || !strings.Contains(line, "a#012Jan") {
		t.Fatalf("%q", line)
	}
	bytes := []int{}
	for _, b := range []byte(failedPassword + " \xff") {
		bytes = append(bytes, int(b))
	}
	if line, _, _ = journalAuthLine(fieldsOf(t, journalEntryOf(1, "", map[string]any{"MESSAGE": bytes}))); !strings.Contains(line, failedPassword+" ?") {
		t.Fatalf("bytes: %q", line)
	}
	for name, message := range map[string]any{"too long for journalctl": nil, "too long here": strings.Repeat("x", maxJournalMessage+1)} {
		entry := journalEntryOf(1, "", map[string]any{"MESSAGE": message})
		if line, _, claimed := journalAuthLine(fieldsOf(t, entry)); line != "" || claimed != "sshd" {
			t.Errorf("%s: %q %q", name, line, claimed)
		}
	}
	var lines []string
	readJournalLines(strings.NewReader("one\n"+strings.Repeat("x", maxJournalEntry+10)+"\nthree\nunfinished"), func(line []byte) bool {
		lines = append(lines, string(line))
		return true
	})
	if !slices.Equal(lines, []string{"one\n", "", "three\n"}) {
		t.Fatalf("%d lines", len(lines))
	}
}

// TestFakeJournalctl is not a test. Run as a child, it stands in for
// journalctl: it writes the entries after the asked position, then waits.
func TestFakeJournalctl(t *testing.T) {
	file := os.Getenv("FAKE_JOURNAL")
	if file == "" {
		return
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	record, _ := os.OpenFile(file+".args", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintln(record, strings.Join(args, " "))
	record.Close()
	after := 0
	for _, a := range args {
		if cursor, ok := strings.CutPrefix(a, "--after-cursor=s=abc;i="); ok {
			after, _ = strconv.Atoi(cursor)
		} else if strings.HasPrefix(a, "--after-cursor=") {
			fmt.Fprintln(os.Stderr, "Failed to seek to cursor: Invalid argument")
			os.Exit(1)
		}
	}
	data, _ := os.ReadFile(file)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		var e struct {
			Cursor string `json:"__CURSOR"`
		}
		_ = json.Unmarshal(scanner.Bytes(), &e)
		n, _ := strconv.Atoi(strings.TrimPrefix(e.Cursor, "s=abc;i="))
		if e.Cursor == "" || n > after {
			fmt.Println(scanner.Text())
		}
	}
	if os.Getenv("FAKE_JOURNAL_ENDS") == "" {
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}

type fakeJournal struct {
	t    *testing.T
	file string
	ends bool

	mu     sync.Mutex
	events []*core.SecurityEvent
	refuse int // publishes that fail
}

func newFakeJournal(t *testing.T) *fakeJournal {
	old := journalRestart
	journalRestart = 20 * time.Millisecond
	t.Cleanup(func() { journalRestart = old })
	return &fakeJournal{t: t, file: filepath.Join(t.TempDir(), "journal")}
}

func (f *fakeJournal) write(entries ...map[string]any) {
	f.t.Helper()
	out, err := os.OpenFile(f.file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		f.t.Fatal(err)
	}
	defer out.Close()
	for _, e := range entries {
		if err := json.NewEncoder(out).Encode(e); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fakeJournal) start(ctx context.Context, state string) *JournalCollector {
	f.t.Helper()
	c := NewJournalCollector("sign-ins")
	c.useCheckpointDir(state)
	env := append(os.Environ(), "FAKE_JOURNAL="+f.file)
	if f.ends {
		env = append(env, "FAKE_JOURNAL_ENDS=1")
	}
	c.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestFakeJournalctl$", "--"}, args...)...)
		cmd.Env = env
		return cmd
	}
	f.take(c)
	if err := c.Start(ctx, nil, zerolog.Nop()); err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *fakeJournal) take(c *JournalCollector) {
	c.publish = func(event *core.SecurityEvent) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.refuse > 0 {
			f.refuse--
			return false
		}
		f.events = append(f.events, event)
		return true
	}
}

func (f *fakeJournal) users() (names []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		names = append(names, fmt.Sprint(e.Details["username"]))
	}
	return names
}

func (f *fakeJournal) wait(want ...string) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(f.users(), want) {
		if time.Now().After(deadline) {
			f.t.Fatalf("got %v, want %v", f.users(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *fakeJournal) args() []string {
	data, _ := os.ReadFile(f.file + ".args")
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func signIn(cursor int, user string) map[string]any {
	return journalEntryOf(cursor, "Accepted password for "+user+" from 198.51.100.4 port 22 ssh2", nil)
}

func TestJournalResumesWithoutLossOrRepeats(t *testing.T) {
	f, state := newFakeJournal(t), filepath.Join(t.TempDir(), "state")
	f.write(signIn(1, "ann"), signIn(2, "ben"))
	c := f.start(context.Background(), state)
	f.wait("ann", "ben")
	first := f.args()[0]
	for _, want := range []string{"--output=json --follow", "--lines=all --since=@", "SYSLOG_FACILITY=4 SYSLOG_FACILITY=10"} {
		if !strings.Contains(first, want) {
			t.Fatalf("first start %q lacks %q", first, want)
		}
	}
	started := time.Now()
	c.Stop()
	if time.Since(started) > 5*time.Second {
		t.Fatal("stop waits for journalctl")
	}

	f.write(signIn(3, "cam")) // written while the engine was stopped
	c = f.start(context.Background(), state)
	defer c.Stop()
	f.wait("ann", "ben", "cam")
	if last := f.args(); !strings.Contains(last[len(last)-1], "--after-cursor=s=abc;i=2 ") {
		t.Fatal(last)
	}
}

func TestJournalReaderIsStartedAgain(t *testing.T) {
	f := newFakeJournal(t)
	f.ends = true // each journalctl ends after what it has
	f.write(signIn(1, "ann"))
	c := f.start(context.Background(), t.TempDir())
	defer c.Stop()
	f.wait("ann")
	f.write(signIn(2, "ben"))
	f.wait("ann", "ben")
	if len(f.args()) < 2 {
		t.Fatal("journalctl was not started again")
	}
}

func TestJournalKeepsAnEntryThatCouldNotBePublished(t *testing.T) {
	f := newFakeJournal(t)
	f.refuse = 2
	f.write(signIn(1, "ann"), signIn(2, "ben"))
	c := f.start(context.Background(), t.TempDir())
	defer c.Stop()
	f.wait("ann", "ben")
}

func TestJournalRecoversFromADamagedPosition(t *testing.T) {
	f, state := newFakeJournal(t), t.TempDir()
	f.write(signIn(1, "ann"))
	probe := NewJournalCollector("sign-ins")
	probe.useCheckpointDir(state)
	for _, damaged := range []string{"rm -rf /", "s=zzz;i=5"} { // the second only journalctl can refuse
		os.Remove(f.file + ".args")
		if err := os.WriteFile(probe.stateFile, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.events = nil
		f.mu.Unlock()
		c := f.start(context.Background(), state)
		f.wait("ann")
		c.Stop()
		for _, line := range f.args() {
			if strings.Contains(line, "rm -rf") {
				t.Fatal("an unchecked position reached journalctl:", line)
			}
		}
	}
}

func TestJournalEntriesFromBeforeDoNotBlock(t *testing.T) {
	f := newFakeJournal(t)
	old := signIn(1, "ann")
	old["__REALTIME_TIMESTAMP"] = strconv.FormatInt(time.Now().Add(-time.Hour).UnixMicro(), 10)
	forged := journalEntryOf(2, failedPassword, map[string]any{"_COMM": "logger"})
	f.write(old, forged, signIn(3, "ben"))
	var files fileCounters
	c := f.start(context.WithValue(context.Background(), fileCountersKey{}, &files), t.TempDir())
	f.wait("ann", "ben")
	c.Stop()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.events[0].ObservationOnly || f.events[0].Details["logged_at"] == nil || f.events[1].ObservationOnly || f.events[1].Details["logged_at"] != nil {
		t.Fatalf("%+v", f.events)
	}
	if files.summary.Lines != 3 || files.summary.Unconfirmed != 1 || files.summary.Active != 0 {
		t.Fatalf("the forged entry must be counted: %+v", files.summary)
	}
}
