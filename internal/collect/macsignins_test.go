package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// macRecord is a record as macOS 26 writes it, from the real SSH server unless
// the changes say otherwise.
func macRecord(at time.Time, message string, changes map[string]any) map[string]any {
	record := map[string]any{"timestamp": at.Format("2006-01-02 15:04:05.000000-0700"), "eventType": "logEvent", "messageType": "Info", "formatString": "%.500s",
		"processID": 1087, "userID": 0, "processImagePath": "/usr/libexec/sshd-session", "senderImagePath": "/usr/libexec/sshd-session",
		"subsystem": "", "category": "", "eventMessage": message}
	for key, value := range changes {
		record[key] = value
	}
	return record
}

func TestMacRecordGivesTheSameEventAsAuthLog(t *testing.T) {
	mac, file := NewMacSignInCollector("sign-ins"), NewAuthLogCollector("auth.log", "sign-ins")
	for _, message := range []string{
		"Failed password for jtest from 127.0.0.1 port 49161 ssh2",
		"error: PAM: authentication error for jtest from 203.0.113.7",
		"Invalid user nobodyhere from 203.0.113.7 port 49163",
		"Failed keyboard-interactive/pam for invalid user nobodyhere from 203.0.113.7 port 49164 ssh2",
		"Accepted password for jtest from 203.0.113.7 port 49165 ssh2",
		"Accepted keyboard-interactive/pam for jtest from 203.0.113.7 port 49166 ssh2",
		"Accepted publickey for jtest from 203.0.113.7 port 49167 ssh2: ED25519 SHA256:x",
	} {
		event, at, claimed := mac.read(fieldsOf(t, macRecord(time.Now(), message, nil)))
		if claimed != "" || time.Since(at) > time.Minute {
			t.Fatalf("%s: %q %v", message, claimed, at)
		}
		same(t, event, file.parseLine("2027-01-02T03:04:05.000000+00:00 localhost sshd-session[1087]: "+message))
	}
}

func TestMacTrustsOnlyTheSSHServer(t *testing.T) {
	mac := NewMacSignInCollector("")
	guess := "Failed password for root from 203.0.113.7 port 1 ssh2"
	for name, c := range map[string]struct {
		changes map[string]any
		claimed string
	}{
		"another program":              {map[string]any{"processImagePath": "/usr/bin/logger", "senderImagePath": "/usr/bin/logger"}, ""},
		"the same name in a folder":    {map[string]any{"processImagePath": "/tmp/sshd-session", "senderImagePath": "/tmp/sshd-session"}, ""},
		"a library in the server":      {map[string]any{"senderImagePath": "/usr/lib/libpam.2.dylib"}, ""},
		"started by somebody":          {map[string]any{"userID": 501}, "sshd-session"},
		"no account":                   {map[string]any{"userID": nil}, "sshd-session"},
		"too long":                     {map[string]any{"eventMessage": strings.Repeat("x", 9000)}, "sshd-session"},
		"no time":                      {map[string]any{"timestamp": "today"}, ""},
		"the second line of one guess": {map[string]any{"eventMessage": "error: PAM: unknown user for illegal user x from 203.0.113.7"}, ""},
		"a goodbye":                    {map[string]any{"eventMessage": "Connection closed by invalid user x 203.0.113.7 port 1 [preauth]"}, ""},
	} {
		event, _, claimed := mac.read(fieldsOf(t, macRecord(time.Now(), guess, c.changes)))
		if event != nil || claimed != c.claimed {
			t.Errorf("%s: %v %q", name, event, claimed)
		}
	}
}

// TestFakeMacLog is not a test. Run as a child, it stands in for the program log
// of macOS: "show" writes what is there, "stream" what comes later.
func TestFakeMacLog(t *testing.T) {
	file := os.Getenv("FAKE_MAC_LOG")
	if file == "" {
		return
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	data, _ := os.ReadFile(file)
	slow := os.Getenv("FAKE_MAC_SLOW") != ""
	if args[0] == "show" {
		for end := time.Now().Add(5 * time.Second); slow; time.Sleep(5 * time.Millisecond) { // until all new records are taken
			if _, err := os.Stat(file + ".taken"); err == nil {
				break
			} else if time.Now().After(end) {
				_ = os.WriteFile(file+".stuck", nil, 0o600)
				break
			}
		}
		fmt.Print(string(data))
		fmt.Printf("{\"count\":%d,\"finished\":1}\n", strings.Count(string(data), "\n"))
		_ = os.WriteFile(file+".shown", []byte(strings.Join(args, " ")), 0o600)
		os.Exit(0)
	}
	fmt.Println(`Filtering the log data using "x"`)
	_ = os.WriteFile(file+".streams", nil, 0o600)
	for at := len(data); ; time.Sleep(5 * time.Millisecond) {
		if now, _ := os.ReadFile(file); len(now) > at {
			fmt.Print(string(now[at:]))
			at = len(now)
			if slow && strings.Contains(string(now), " the-last ") {
				_ = os.WriteFile(file+".taken", nil, 0o600)
			}
		}
	}
}

func TestMacLogIsReadOnceAndWithoutAGap(t *testing.T) {
	settle := macLogSettle
	macLogSettle = 300 * time.Millisecond
	t.Cleanup(func() { macLogSettle = settle })
	f, state := newFakeJournal(t), filepath.Join(t.TempDir(), "state")
	start := func() *JournalCollector {
		_ = os.Remove(f.file + ".streams")
		c := NewMacSignInCollector("sign-ins")
		c.useCheckpointDir(state)
		c.command = func(ctx context.Context, args []string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestFakeMacLog$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "FAKE_MAC_LOG="+f.file)
			return cmd
		}
		f.take(c)
		if err := c.Start(context.Background(), nil, zerolog.Nop()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	until := func(name string) {
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(f.file + name); err == nil {
				return
			} else if time.Now().After(end) {
				t.Fatal(name, "never came")
			}
		}
	}
	accepted := func(user string, at time.Time) map[string]any {
		return macRecord(at, "Accepted password for "+user+" from 198.51.100.4 port 22 ssh2", nil)
	}
	f.write(accepted("before", time.Now().Add(-time.Hour)))
	c := start()
	until(".streams")
	f.write(accepted("both", time.Now().Add(time.Second))) // the stream and the look back hold it
	until(".shown")
	f.wait("both")
	f.write(accepted("later", time.Now().Add(2*time.Second)))
	f.wait("both", "later")
	c.Stop()

	f.write(accepted("stopped", time.Now().Add(3*time.Second)))
	_ = os.Remove(f.file + ".shown")
	c = start()
	defer c.Stop()
	until(".shown")
	f.wait("both", "later", "stopped")
	time.Sleep(200 * time.Millisecond)
	f.wait("both", "later", "stopped")
	shown, _ := os.ReadFile(f.file + ".shown")
	if !strings.Contains(string(shown), "--info --style ndjson --start @") || !strings.Contains(string(shown), `processImagePath == "/usr/libexec/sshd-session"`) {
		t.Fatal(string(shown))
	}
}

// The pipe of the stream is small, and macOS drops what does not fit.
func TestMacStreamIsTakenWhileTheOldRecordsAreRead(t *testing.T) {
	settle := macLogSettle
	macLogSettle = 50 * time.Millisecond
	t.Cleanup(func() { macLogSettle = settle })
	f := newFakeJournal(t)
	f.write(macRecord(time.Now().Add(-time.Hour), "Accepted password for before from 198.51.100.4 port 22 ssh2", nil))
	c := NewMacSignInCollector("sign-ins")
	c.useCheckpointDir(filepath.Join(t.TempDir(), "state"))
	c.command = func(ctx context.Context, args []string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestFakeMacLog$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "FAKE_MAC_LOG="+f.file, "FAKE_MAC_SLOW=1")
		return cmd
	}
	f.take(c)
	if err := c.Start(context.Background(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	wait := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	there := func(name string) bool { _, err := os.Stat(f.file + name); return err == nil }
	wait("the stream never began", func() bool { return there(".streams") })
	const many = 1500 // much more than a pipe holds
	var records []map[string]any
	for i := range many {
		who := fmt.Sprint("user", i)
		if i == many-1 {
			who = "the-last"
		}
		records = append(records, macRecord(time.Now(), "Accepted password for "+who+" from 198.51.100.4 port 22 ssh2", nil))
	}
	f.write(records...)
	wait("the old records were never read", func() bool { return there(".shown") })
	if there(".stuck") {
		t.Error("nobody took the new records while the old ones were read")
	}
	wait("records are missing", func() bool { return slices.Contains(f.users(), "the-last") })
}

func TestMacPosition(t *testing.T) {
	at := time.UnixMicro(1798847596439369)
	fields := fieldsOf(t, macRecord(at, "Failed password for a from 203.0.113.7 port 1 ssh2", nil))
	_, _, _ = macSSHLine(fields)
	var place string
	_ = json.Unmarshal(fields["__CURSOR"], &place)
	if !journalPosition.MatchString(place) || !macPosition(place).Equal(at) || !macPosition("@1798847596").Equal(time.Unix(1798847596, 0)) {
		t.Fatal(place)
	}
}
