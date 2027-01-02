package collect

// Recent Debian, Fedora and others keep sign-ins only in the systemd journal.
// journalctl follows it, and each entry becomes the line that auth.log would
// hold, so both give the same events.
//
// Any user can write an entry that claims to be sshd. The fields whose name
// starts with "_" are set by the journal itself, so only they decide which
// program wrote a line.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const (
	maxJournalEntry   = 64 << 10
	maxJournalMessage = 8 << 10
	// An older entry is read after a stop of the engine. It is shown, but must
	// not block an address now.
	journalOldAfter = 10 * time.Minute
)

// How long to wait before journalctl is started again. Tests shorten it.
var journalRestart = time.Second

var journalPosition = regexp.MustCompile(`^(@[0-9]{1,12}|[A-Za-z0-9=;]{1,512})$`)

// Folders only an administrator can write to.
var journalProgramDirs = []string{
	"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec", "/usr/libexec/openssh",
	"/usr/libexec/sudo", "/usr/libexec/ssh", "/usr/lib", "/usr/lib/openssh", "/usr/lib/ssh", "/usr/lib/cargo/bin", "/usr/lib/gdm", "/usr/lib/gdm3", "/usr/lib/sddm",
	"/usr/lib/x86_64-linux-gnu/sddm", "/usr/lib/aarch64-linux-gnu/sddm",
}

type journalProgram struct {
	files []string // names the program file may have
	// asUser marks sudo and su: the journal records the person who runs them.
	asUser bool
}

// The keys are the names the journal gives in _COMM, which keeps 15 bytes.
var journalPrograms = map[string]journalProgram{
	"sshd":            {files: []string{"sshd"}},
	"sshd-session":    {files: []string{"sshd-session"}},
	"sshd-auth":       {files: []string{"sshd-auth"}},
	"login":           {files: []string{"login"}},
	"sudo":            {files: []string{"sudo", "sudo-rs"}, asUser: true},
	"su":              {files: []string{"su", "su-rs"}, asUser: true},
	"gdm-session-wor": {files: []string{"gdm-session-worker"}},
	"sddm-helper":     {files: []string{"sddm-helper"}},
	"lightdm":         {files: []string{"lightdm"}},
	"useradd":         {files: []string{"useradd"}},
	"usermod":         {files: []string{"usermod"}},
	"userdel":         {files: []string{"userdel"}},
	"chpasswd":        {files: []string{"chpasswd"}},
	"passwd":          {files: []string{"passwd"}, asUser: true},
	"gpasswd":         {files: []string{"gpasswd"}, asUser: true},
	"chsh":            {files: []string{"chsh"}, asUser: true},
}

// JournalCollector follows the systemd journal for sign-ins.
type JournalCollector struct {
	tag, stateFile string
	parser         *AuthLogCollector
	skipOthers     bool     // entries without an event are expected, not unread
	nothing        bool     // the last entry was read, and it holds no sign-in
	name           string   // of the source
	state          string   // first part of the name of stateFile
	matches        []string // which entries journalctl gives
	// read turns an entry into an event, or names a program that the entry only
	// claims to come from.
	read    func(fields map[string]json.RawMessage) (event *core.SecurityEvent, at time.Time, claimed string)
	find    func() (program string, err error)
	run     func(context.Context, *fileReader, zerolog.Logger) (int, error) // reads until its program ends
	command func(ctx context.Context, args []string) *exec.Cmd              // tests replace it
	publish func(*core.SecurityEvent) bool                                  // tests replace it

	position, saved string // a cursor, or "@seconds" before the first entry
	rejected        uint64
	stop            func()
}

func NewJournalCollector(tag string) *JournalCollector {
	if tag == "" {
		tag = "authlog"
	}
	parser := NewAuthLogCollector("journal", tag)
	c := &JournalCollector{tag: tag, parser: parser, name: "journald:system", state: "journald", find: journalctl,
		matches: []string{"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"}, // what auth.log receives
		read: func(fields map[string]json.RawMessage) (*core.SecurityEvent, time.Time, string) {
			line, at, claimed := journalAuthLine(fields)
			if line == "" {
				return nil, at, claimed
			}
			return parser.parseLine(line), at, ""
		}}
	c.run = c.follow
	return c
}

func (c *JournalCollector) Name() string { return c.name }

func (c *JournalCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("%s-%x.cursor", c.state, hash[:8]))
	}
}

// journalctl finds the program in its fixed places, never through PATH, and
// says whether this process may read the system journal.
func journalctl() (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("journald reads the systemd journal and works only on Linux")
	}
	program := ""
	for _, candidate := range []string{"/usr/bin/journalctl", "/bin/journalctl"} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			program = candidate
			break
		}
	}
	if program == "" {
		return "", fmt.Errorf("journalctl was not found: %w", fs.ErrNotExist)
	}
	err := fmt.Errorf("there is no system journal: %w", fs.ErrNotExist)
	for _, pattern := range []string{"/var/log/journal/*/system.journal", "/run/log/journal/*/system.journal"} {
		files, _ := filepath.Glob(pattern)
		for _, file := range files {
			f, openErr := os.Open(file)
			if openErr == nil {
				f.Close()
				return program, nil
			}
			err = fmt.Errorf("the system journal cannot be read: %w", openErr)
		}
	}
	return "", err
}

// JournalProblem says why the journal cannot be read, or returns nil.
func JournalProblem() error {
	_, err := journalctl()
	return err
}

func (c *JournalCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if c.command == nil {
		program, err := c.find()
		if err != nil {
			return err
		}
		c.command = func(ctx context.Context, args []string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, program, args...) // #nosec G204 -- fixed program, no shell
			cmd.Env = []string{"LANG=C.UTF-8", "SYSTEMD_COLORS=0"}
			return cmd
		}
	}
	if c.publish == nil {
		c.publish = taken(bus.PublishEvent, logger)
	}
	c.loadPosition(logger)

	counters, _ := ctx.Value(fileCountersKey{}).(*fileCounters)
	evidence := counters.start()
	if evidence != nil {
		evidence.source, _ = ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.stop = func() { cancel(); <-done }
	go func() {
		defer close(done)
		defer evidence.stop()
		delay := journalRestart
		for {
			started := time.Now()
			read, err := c.run(ctx, evidence, logger)
			c.savePosition(logger)
			if ctx.Err() != nil {
				return
			}
			evidence.health(true)
			if time.Since(started) > time.Minute {
				delay = journalRestart
			}
			// A damaged cursor would end every new reader the same way.
			if read == 0 && err != nil && strings.Contains(err.Error(), "cursor") {
				c.position = fmt.Sprintf("@%d", time.Now().Unix())
				logger.Warn().Msg("the saved place in the journal cannot be used; reading from now, so entries may be missing")
			}
			logger.Warn().Err(err).Msg("the journal reader ended; it is started again")
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(2*delay, 30*journalRestart)
		}
	}()
	return nil
}

func (c *JournalCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

func (c *JournalCollector) loadPosition(logger zerolog.Logger) {
	if c.stateFile == "" {
		logger.Warn().Msg("no folder for the place in the journal; entries written while the engine is stopped are not read")
	} else if data, err := os.ReadFile(c.stateFile); err == nil && journalPosition.MatchString(strings.TrimSpace(string(data))) {
		c.position = strings.TrimSpace(string(data))
		c.saved = c.position
		return
	} else if !errors.Is(err, fs.ErrNotExist) {
		logger.Warn().Msg("the saved place in the journal cannot be read; reading from now, so entries may be missing")
	}
	c.position = fmt.Sprintf("@%d", time.Now().Unix())
	c.savePosition(logger)
}

func (c *JournalCollector) savePosition(logger zerolog.Logger) {
	if c.stateFile == "" || c.position == c.saved {
		return
	}
	dir := filepath.Dir(c.stateFile)
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = core.RestrictPrivatePath(dir, true)
	}
	if err == nil {
		err = core.WritePrivateFile(c.stateFile, []byte(c.position+"\n"))
	}
	if err != nil {
		logger.Error().Err(err).Msg("the place in the journal cannot be saved; entries may repeat after a restart")
		return
	}
	c.saved = c.position
}

// follow runs one journalctl until it ends or an event cannot be published. It
// reports how many entries it read.
func (c *JournalCollector) follow(ctx context.Context, evidence *fileReader, logger zerolog.Logger) (read int, err error) {
	args := []string{"--output=json", "--follow", "--no-pager", "--quiet", "--lines=all"}
	if since, ok := strings.CutPrefix(c.position, "@"); ok {
		args = append(args, "--since=@"+since)
	} else {
		args = append(args, "--after-cursor="+c.position)
	}
	args = append(args, c.matches...)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := c.command(ctx, args)
	cmd.WaitDelay = 2 * time.Second
	complaint := &firstBytes{max: 1024}
	cmd.Stderr = complaint
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	entries := make(chan []byte)
	go func() {
		defer close(entries)
		readJournalLines(out, func(line []byte) bool {
			select {
			case entries <- line:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastSave := time.Now()
	for err == nil {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-ticker.C:
			evidence.health(false)
			c.savePosition(logger)
		case line, open := <-entries:
			if !open {
				err = io.EOF
				break
			}
			read++
			if !c.entry(line, evidence, logger) {
				err = errors.New("an event could not be published")
			} else if time.Since(lastSave) > 500*time.Millisecond {
				c.savePosition(logger)
				lastSave = time.Now()
			}
		}
	}
	cancel() // ends journalctl
	for range entries {
	}
	_ = cmd.Wait()
	if text := strings.TrimSpace(complaint.String()); text != "" {
		err = fmt.Errorf("journalctl: %s", text)
	}
	return read, err
}

// readJournalLines hands over each line, or nil for one that is too long.
func readJournalLines(r io.Reader, each func([]byte) bool) {
	reader := bufio.NewReader(r)
	var line []byte
	tooLong := false
	for {
		part, err := reader.ReadSlice('\n')
		if !tooLong && len(line)+len(part) <= maxJournalEntry {
			line = append(line, part...)
		} else {
			tooLong, line = true, nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return // an unfinished line has no cursor, so it is read again
		}
		if !each(line) {
			return
		}
		line, tooLong = nil, false
	}
}

// entry handles one line of journalctl. It returns false when the event could
// not be published, so that the entry is read again.
func (c *JournalCollector) entry(data []byte, evidence *fileReader, logger zerolog.Logger) bool {
	var fields map[string]json.RawMessage
	if data == nil || json.Unmarshal(data, &fields) != nil {
		evidence.line(false)
		logger.Warn().Msg("a journal entry that is too long or unreadable was skipped")
		return true
	}
	c.nothing = false
	event, at, claimed := c.read(fields)
	if event == nil && claimed != "" {
		// Somebody wrote in the name of a sign-in program, or the program ended
		// before the journal could look at it.
		c.rejected++
		if c.rejected == 1 || c.rejected%100 == 0 {
			logger.Warn().Str("claimed", claimed).Uint64("total", c.rejected).
				Msg("journal entries in the name of a sign-in program were not trusted and not read")
		}
	}
	published := false
	if event != nil {
		if !at.IsZero() && time.Since(at) > journalOldAfter {
			event.ObservationOnly = true
			event.Details["logged_at"] = at.UTC().Format(time.RFC3339)
		}
		if published = c.publish(event); !published {
			evidence.line(false)
			return false
		}
	}
	evidence.line(published && !core.IsCut(event) || (c.skipOthers || c.nothing) && event == nil)
	var cursor string
	if json.Unmarshal(fields["__CURSOR"], &cursor) == nil && journalPosition.MatchString(cursor) {
		c.position = cursor
	}
	return true
}

func journalText(fields map[string]json.RawMessage, name string) string {
	var text string
	if json.Unmarshal(fields[name], &text) == nil {
		return text
	}
	return ""
}

func journalTime(fields map[string]json.RawMessage) time.Time {
	if micro, err := strconv.ParseInt(journalText(fields, "__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		return time.UnixMicro(micro)
	}
	return time.Time{}
}

func journalExe(fields map[string]json.RawMessage) string {
	return strings.TrimSuffix(journalText(fields, "_EXE"), " (deleted)") // replaced by an update
}

// journalTrusted gives the program that wrote an entry, from the fields only
// the journal can set.
func journalTrusted(fields map[string]json.RawMessage) string {
	comm := journalText(fields, "_COMM")
	program, known := journalPrograms[comm]
	exe := journalExe(fields)
	if !known || !slices.Contains(program.files, path.Base(exe)) || !slices.Contains(journalProgramDirs, path.Dir(exe)) {
		return ""
	}
	if journalText(fields, "_UID") != "0" {
		// A user can start su without its administrator rights and then make it
		// write anything. Such a process has no capabilities.
		caps := strings.Trim(journalText(fields, "_CAP_EFFECTIVE"), "0")
		if !program.asUser || caps == "" {
			return ""
		}
	}
	return program.files[0]
}

// journalAuthLine rebuilds the auth.log line of an entry. For an entry that
// only claims to be from a sign-in program it returns that claim instead.
func journalAuthLine(fields map[string]json.RawMessage) (line string, at time.Time, claimed string) {
	program := journalTrusted(fields)
	if program == "" {
		switch name := journalText(fields, "SYSLOG_IDENTIFIER"); name {
		case "sshd", "sshd-session", "sshd-auth", "sudo", "su", "login":
			claimed = name
		}
		return "", at, claimed
	}
	message, whole := journalMessage(fields)
	if !whole {
		return "", at, program
	}
	at = journalTime(fields)
	return journalLine(fields, program, message, at), at, ""
}

// journalMessage gives the text of an entry, on one line. journalctl leaves out
// very long texts.
func journalMessage(fields map[string]json.RawMessage) (message string, whole bool) {
	message = journalText(fields, "MESSAGE")
	if message == "" { // bytes that are not text come as numbers
		var numbers []uint16
		if json.Unmarshal(fields["MESSAGE"], &numbers) == nil && len(numbers) <= maxJournalMessage {
			b := make([]byte, len(numbers))
			for i, n := range numbers {
				b[i] = byte(n & 0xff)
			}
			message = strings.ToValidUTF8(string(b), "?")
		}
	}
	return escapeControls(message), message != "" && len(message) <= maxJournalMessage
}

// journalLine writes an entry as syslog writes it into a file.
func journalLine(fields map[string]json.RawMessage, program, message string, stamp time.Time) string {
	if stamp.IsZero() {
		stamp = time.Now()
	}
	pid := journalText(fields, "SYSLOG_PID")
	if _, err := strconv.ParseUint(pid, 10, 32); err == nil {
		pid = "[" + pid + "]"
	} else {
		pid = ""
	}
	host := strings.Join(strings.Fields(journalText(fields, "_HOSTNAME")), "")
	if host == "" {
		host = "localhost"
	}
	return fmt.Sprintf("%s %s %s%s: %s", stamp.Format("2006-01-02T15:04:05.000000-07:00"), host, program, pid, message)
}

// escapeControls writes control characters as rsyslog does, so that one entry
// can never look like two lines.
func escapeControls(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "#%03o", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// firstBytes keeps the start of what a program complains about.
type firstBytes struct {
	strings.Builder
	max int
}

func (f *firstBytes) Write(p []byte) (int, error) {
	f.Builder.Write(p[:min(len(p), max(f.max-f.Len(), 0))])
	return len(p), nil
}
