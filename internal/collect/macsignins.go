package collect

// A Mac keeps the records of its SSH server in its own log and in no file. The
// program log follows it. Each record becomes the line that auth.log would hold
// on Linux, so both give the same events.
//
// Every program can write into this log, so only the fields that macOS sets
// decide: the program file, the file that holds the text, and the account it
// runs as. Seen on macOS 15 and 26 with tests/real/mac_signins.py.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

const (
	macLog      = "/usr/bin/log"
	macLogStamp = "2006-01-02 15:04:05.999999-0700"
	macMaxGap   = 24 * time.Hour // macOS keeps these records only for a short time
	macMaxEarly = 20000          // new records that wait while the old ones are read
)

// The server was one program up to macOS 14. System Integrity Protection guards
// these files.
var macSSHPrograms = []string{"/usr/sbin/sshd", "/usr/libexec/sshd-session", "/usr/libexec/sshd-auth"}

// NewMacSignInCollector follows the sign-ins over SSH on a Mac.
func NewMacSignInCollector(tag string) *JournalCollector {
	c := NewJournalCollector(tag)
	c.name, c.state = "macos_signins:system", "macos-signins"
	c.skipOthers = true // goodbyes and details
	c.find = func() (string, error) { return macLog, MacSignInsProblem() }
	c.read = func(fields map[string]json.RawMessage) (*core.SecurityEvent, time.Time, string) {
		line, at, claimed := macSSHLine(fields)
		if line == "" {
			return nil, at, claimed
		}
		return c.parser.parseLine(line), at, ""
	}
	seen, _ := lru.New[string, struct{}](4096)
	c.run = func(ctx context.Context, evidence *fileReader, logger zerolog.Logger) (int, error) {
		return c.followMac(ctx, seen, evidence, logger)
	}
	return c
}

// MacSignInsProblem says why the log cannot be read, or returns nil.
func MacSignInsProblem() error {
	if runtime.GOOS != "darwin" {
		return errors.New("macos_signins works only on macOS")
	}
	if os.Geteuid() != 0 {
		return errors.New("reading the log of macOS needs root; start 1-SEC with sudo or install it as a service")
	}
	if _, err := os.Stat(macLog); err != nil {
		return err
	}
	return nil
}

func macSSHFilter() string {
	var programs []string
	for _, program := range macSSHPrograms {
		programs = append(programs, fmt.Sprintf("processImagePath == %q", program))
	}
	return "eventType == logEvent AND (" + strings.Join(programs, " OR ") + ")"
}

// followMac reads the records since the last place, and then the new ones until
// the reader ends. The new ones are followed first, so nothing between the two is
// lost, and seen keeps a record from counting twice.
func (c *JournalCollector) followMac(ctx context.Context, seen *lru.Cache[string, struct{}], evidence *fileReader, logger zerolog.Logger) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	live, wait, err := c.lines(ctx, []string{"stream", "--level", "info", "--style", "ndjson", "--predicate", macSSHFilter()})
	if err != nil {
		return 0, err
	}
	defer wait()
	read := 0
	each := func(line []byte, from time.Time) bool {
		text := string(line)
		if line != nil && !strings.HasPrefix(text, "{") || strings.HasPrefix(text, `{"count"`) {
			return true // the first and the last line of the program are no records
		}
		var record struct {
			Timestamp    string `json:"timestamp"`
			ProcessID    int64  `json:"processID"`
			EventMessage string `json:"eventMessage"`
		}
		key := ""
		if json.Unmarshal(line, &record) == nil {
			at, _ := time.Parse(macLogStamp, record.Timestamp)
			key = fmt.Sprint(at.UnixMicro(), " ", record.ProcessID, " ", record.EventMessage[:min(len(record.EventMessage), 1024)])
			if !from.IsZero() && !at.After(from) || seen.Contains(key) {
				return true
			}
		}
		read++
		if !c.entry(line, evidence, logger) {
			return false
		}
		if key != "" {
			seen.Add(key, struct{}{})
		}
		return true
	}
	lost := errors.New("an event could not be published")

	// The stream says with its first line that it began.
	var early [][]byte
	timer := time.NewTimer(macLogWait)
	defer timer.Stop()
	for waiting := true; waiting; {
		select {
		case line, open := <-live:
			if !open {
				return read, wait()
			}
			early = append(early, line)
			waiting = len(early) < 100 && strings.HasPrefix(string(line), "{")
		case <-timer.C:
			waiting = false
		case <-ctx.Done():
			return read, ctx.Err()
		}
	}
	select { // a little later it also gives every record
	case <-time.After(macLogSettle):
	case <-ctx.Done():
		return read, ctx.Err()
	}
	from, oldest := macPosition(c.position), time.Now().Add(-macMaxGap)
	if from.Before(oldest) {
		from = oldest
	}
	old, waitOld, err := c.lines(ctx, []string{"show", "--info", "--style", "ndjson", "--start", fmt.Sprintf("@%d", from.Unix()), "--predicate", macSSHFilter()})
	if err != nil {
		return read, err
	}
	failed, next := false, live
	for old != nil {
		select {
		case line, open := <-old:
			if !open {
				old = nil
			} else if !failed && !each(line, from) {
				failed = true
			}
		case line, open := <-next: // macOS drops records that nobody takes
			if open {
				early = append(early, line)
			}
			if !open || len(early) >= macMaxEarly {
				next = nil
			}
		}
	}
	if err := waitOld(); err != nil {
		logger.Warn().Err(err).Msg("the earlier sign-ins in the log of macOS could not be read; only new ones are followed")
	}
	if failed {
		return read, lost
	}
	for _, line := range early {
		if !each(line, time.Time{}) {
			return read, lost
		}
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return read, ctx.Err()
		case <-ticker.C:
			evidence.health(false)
			c.savePosition(logger)
		case line, open := <-live:
			if !open {
				return read, wait()
			}
			if !each(line, time.Time{}) {
				return read, lost
			}
		}
	}
}

// Tests shorten these.
var macLogWait, macLogSettle = 10 * time.Second, 2 * time.Second

// lines starts the log reader and hands over its lines. wait ends it and says
// what it complained about.
func (c *JournalCollector) lines(ctx context.Context, args []string) (<-chan []byte, func() error, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := c.command(ctx, args)
	cmd.WaitDelay = 2 * time.Second
	complaint := &firstBytes{max: 1024}
	cmd.Stderr = complaint
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		return nil, nil, err
	}
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		readJournalLines(out, func(line []byte) bool {
			select {
			case lines <- line:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}()
	return lines, sync.OnceValue(func() error {
		cancel()
		for range lines {
		}
		err := cmd.Wait()
		if text := strings.TrimSpace(complaint.String()); text != "" {
			return fmt.Errorf("the log of macOS: %s", text)
		}
		if errors.Is(err, context.Canceled) {
			err = nil
		}
		return err
	}), nil
}

// macPosition reads a saved place: seconds before the first record, or "mac" and
// the microseconds of the last one.
func macPosition(saved string) time.Time {
	var n int64
	if _, err := fmt.Sscanf(saved, "mac%d", &n); err == nil {
		return time.UnixMicro(n)
	}
	if _, err := fmt.Sscanf(saved, "@%d", &n); err == nil {
		return time.Unix(n, 0)
	}
	return time.Now()
}

// macSSHLine rebuilds the auth.log line of a record. For a record that only
// claims to be from the SSH server it returns that claim instead.
func macSSHLine(fields map[string]json.RawMessage) (line string, at time.Time, claimed string) {
	program := journalText(fields, "processImagePath")
	at, err := time.Parse(macLogStamp, journalText(fields, "timestamp"))
	if err != nil {
		return "", time.Time{}, ""
	}
	fields["__CURSOR"], _ = json.Marshal(fmt.Sprintf("mac%d", at.UnixMicro()))
	if !slices.Contains(macSSHPrograms, program) {
		return "", at, ""
	}
	var account, pid int64 = -1, 0
	_ = json.Unmarshal(fields["userID"], &account)
	_ = json.Unmarshal(fields["processID"], &pid)
	if journalText(fields, "senderImagePath") != program {
		return "", at, "" // a library inside the server, which writes much else
	}
	if account != 0 {
		return "", at, path.Base(program) // somebody started the program without rights
	}
	message := journalText(fields, "eventMessage")
	if message == "" || len(message) > maxJournalMessage {
		return "", at, path.Base(program)
	}
	// The same guess follows as "Failed keyboard-interactive/pam".
	if strings.HasPrefix(message, "error: PAM: unknown user for illegal user ") {
		return "", at, ""
	}
	return fmt.Sprintf("%s localhost %s[%d]: %s", at.Format("2006-01-02T15:04:05.000000-07:00"), path.Base(program), pid, escapeControls(message)), at, ""
}
