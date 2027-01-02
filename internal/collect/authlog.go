package collect

import (
	"context"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// AuthLogCollector tails /var/log/auth.log (or similar) and emits sign-ins,
// sessions, sudo commands, and changes of accounts and groups. It also reads the
// logs of databases, mail servers and others that core.SignInLog knows.
type AuthLogCollector struct {
	path    string
	tag     string
	stop    func()
	servers core.SignInLog
	tries   SSHTries
	ownLog  bool // the file belongs to one of these servers, so a line without its head is the rest of a text
}

var (
	// sshd: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2
	authFailRe = regexp.MustCompile(`(?i)(?:failed\s+password|authentication\s+failure|invalid\s+user|access\s+denied|user\s+\S+\s+(?:from\s+\S+\s+)?not\s+allowed\s+because)`)
	// sshd: Accepted publickey for user from 1.2.3.4 port 22 ssh2
	authSuccRe = regexp.MustCompile(`(?i)(?:accepted\s+password|accepted\s+publickey|session\s+opened|successful\s+login)`)
	// session closed/expired
	authSessRe = regexp.MustCompile(`(?i)(?:session\s+closed|session\s+expired|session\s+timeout)`)
	// Every program writes "time host program: text" here, most of it no sign-in.
	logLineRe = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+\d+\s+[\d:.]+|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+([^\s:\[]+)[^\s:]*:\s`)
	// sudo: user : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/bin/bash
	// Only sudo's own name counts, not one that somebody typed further on.
	sudoLineRe  = regexp.MustCompile(`^(?:(?:[A-Z][a-z]{2}\s+\d+\s+[\d:.]+|\d{4}-\S+)\s+\S+\s+)?sudo(?:\[\d+\])?:\s+(\S+) : (.*)$`)
	sudoFieldRe = regexp.MustCompile(`(?:^|; )(?:TTY|PWD|USER|GROUP|TSID|ENV|COMMAND)=`)
	sudoAsRe    = regexp.MustCompile(` ?USER=(\S+)(?: ;|$)`)
	// Extract user from "for user X" or "user=X"
	userExtractRe = regexp.MustCompile(`(?i)(?:for(?:\s+invalid)?\s+user\s+|user[=:\s]+)(\S+?)(?:\s|$|"|')`)
	// With PAM and codes sshd writes the failure like this. The name comes from
	// the client, so only the last "from" counts.
	sshPAMFailRe = regexp.MustCompile(`^error: PAM: .+? for (?:illegal user )?(.*) from (\S+)$`)
)

// SSHTries keeps a try with a refused account from counting twice. sshd writes
// "User bob from 192.0.2.7 not allowed because", and after it "Failed password for
// invalid user bob" when a password comes. Without one, only the first is written.
type SSHTries struct {
	mu      sync.Mutex
	refused map[string]bool
}

const maxRefusedTries = 4096 // that wait for a password

// Told is true when an earlier record told of the same try. process names the
// process of sshd, and may be empty.
func (t *SSHTries) Told(process, message string) bool {
	peer, valid := core.SSHAuthPeer(message)
	if process == "" || !valid {
		return false
	}
	key := process + "\x00" + peer + "\x00" + core.SSHAuthUser(message)
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.HasPrefix(message, "User ") {
		if t.refused == nil || len(t.refused) >= maxRefusedTries {
			t.refused = map[string]bool{}
		}
		t.refused[key] = true
		return false
	}
	if !t.refused[key] || !strings.HasPrefix(message, "Failed ") || !strings.Contains(message, " for invalid user ") {
		return false
	}
	delete(t.refused, key) // the next password is another try
	return true
}

func NewAuthLogCollector(path, tag string) *AuthLogCollector {
	if tag == "" {
		tag = "authlog"
	}
	if path == "" {
		path = "/var/log/auth.log"
	}
	return &AuthLogCollector{path: path, tag: tag}
}

func (c *AuthLogCollector) Name() string { return "authlog:" + c.path }

func (c *AuthLogCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		if event := c.parseLine(line); event != nil {
			return publishCollectedEvent(bus, event, logger)
		}
		return c.ownLog || logLineRe.MatchString(line) // read, but about something else
	}, nil, logger)
	c.stop = stop
	return err
}

func (c *AuthLogCollector) parseLine(line string) *core.SecurityEvent {
	if signIn, ok, known := c.servers.ReadLine("", line); known {
		c.ownLog = true
		return c.serverEvent(signIn, ok, line)
	}
	if c.ownLog && !logLineRe.MatchString(line) {
		return nil
	}

	var eventType string
	var severity core.Severity
	var summary string

	sudo, isSudo := readSudoLine(line)
	message, fromSSH := core.SSHLogMessage(line)
	pam, fromPAM, process := core.PAMAuth{}, false, ""
	if head := logLineRe.FindStringSubmatchIndex(line); head != nil {
		program, text := line[head[2]:head[3]], strings.TrimSpace(line[head[1]:])
		process = strings.Trim(line[head[3]:head[1]], "[]: \t")
		if slices.Contains(accountPrograms, path.Base(program)) {
			if event := c.accountEvent(path.Base(program), text, line); event != nil {
				return event
			}
		}
		if pam, fromPAM = core.ReadPAMAuth(program, text); !fromPAM {
			if signIn, ok, known := c.servers.Read("syslog", program, process, text); known {
				return c.serverEvent(signIn, ok, line)
			}
		}
	}
	if pam.Echo || fromSSH && (core.SSHGoodbye(message) || c.tries.Told(process, message)) {
		return nil
	}
	switch {
	case fromSSH && !isSudo && !fromPAM && strings.HasPrefix(message, "Accepted "): // also keyboard-interactive/pam
		eventType = "auth_success"
		severity = core.SeverityInfo
		summary = "authentication success"
	case isSudo && strings.Contains(sudo.refused, "incorrect password attempt"), !isSudo && authFailRe.MatchString(line),
		fromSSH && sshPAMFailRe.MatchString(message):
		eventType = "auth_failure"
		severity = core.SeverityMedium
		summary = "authentication failure"
	case isSudo:
		eventType = "privilege_change"
		severity = core.SeverityMedium
		summary = "sudo command execution"
	case authSuccRe.MatchString(line):
		eventType = "auth_success"
		severity = core.SeverityInfo
		summary = "authentication success"
	case authSessRe.MatchString(line):
		eventType = "session_activity"
		severity = core.SeverityInfo
		summary = "session activity"
	default:
		// Skip lines that don't match known auth patterns
		return nil
	}

	event := core.NewSecurityEvent(c.tag, eventType, severity, summary)
	event.Source = "collector:" + c.tag
	event.Details[core.LogKind] = "auth"

	// Extract username
	var user []string
	if fromSSH {
		if name := core.SSHAuthUser(message); name != "" {
			user = []string{"", name}
		}
	}
	if failed := sshPAMFailRe.FindStringSubmatch(message); fromSSH && failed != nil {
		user = failed[:2]
		if peer, err := netip.ParseAddr(failed[2]); err == nil && peer.Zone() == "" {
			event.SourceIP = peer.Unmap().String()
		}
	}
	if fromPAM {
		event.SourceIP = pam.Peer
		if pam.User != "" {
			user = []string{"", pam.User}
		}
	} else if user == nil && !isSudo {
		user = userExtractRe.FindStringSubmatch(line)
	}
	if user != nil {
		event.Details["username"] = user[1]
		summary += " user=" + user[1]
	}

	// The daemon owns the peer field; username substrings do not identify it.
	if fromSSH {
		if peer, valid := core.SSHAuthPeer(message); valid {
			event.SourceIP = peer
		}
	}

	if isSudo {
		// These events are stored, and people type passwords in commands.
		command := core.RedactCommandLine(sudo.command)
		event.Details["command_line"], event.Details["target"] = command, command
		event.Details["username"], event.Details["user"] = sudo.user, sudo.user
		if sudo.as != "" {
			event.Details["target_user"] = sudo.as
		}
		event.Details["action"] = "sudo"
		if sudo.refused != "" {
			event.Details["action"] = "sudo refused: " + sudo.refused
		}
		summary += " user=" + sudo.user
		line = strings.TrimSuffix(line, sudo.command) + command
	}

	event.Summary = summary
	event.RawData = []byte(line)

	return event
}

func (c *AuthLogCollector) serverEvent(signIn core.LoggedSignIn, ok bool, line string) *core.SecurityEvent {
	if !ok {
		return nil
	}
	event := core.NewSecurityEvent(c.tag, "", core.SeverityInfo, "")
	event.Source = "collector:" + c.tag
	event.RawData = []byte(line)
	signIn.Fill(event)
	return event
}

type sudoLine struct {
	user, as, command string
	refused           string // "user NOT in sudoers", "command not allowed"
}

// readSudoLine reads the record sudo writes for each command. The folder and the
// command are text the person chose, so the command starts at the first COMMAND=:
// what somebody adds to look like another field stays visible in it.
func readSudoLine(line string) (sudoLine, bool) {
	m := sudoLineRe.FindStringSubmatch(line)
	if m == nil {
		return sudoLine{}, false
	}
	about, command, ok := strings.Cut(strings.TrimLeft(m[2], " "), " ; COMMAND=") // without a terminal sudo writes a second space
	if !ok {
		return sudoLine{}, false
	}
	s := sudoLine{user: m[1], command: strings.TrimSpace(command)}
	if field := sudoFieldRe.FindStringIndex(about); field != nil {
		s.refused = strings.TrimRight(about[:field[0]], " ;")
	}
	// A folder name may hold " ; USER=", so the last one counts. With a second
	// COMMAND= it is not clear which one sudo wrote.
	if as := sudoAsRe.FindAllStringSubmatch(about, -1); as != nil && !strings.Contains(command, " ; COMMAND=") {
		s.as = as[len(as)-1][1]
	}
	return s, true
}

func (c *AuthLogCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}
