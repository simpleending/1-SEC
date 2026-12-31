package collect

import (
	"context"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// AuthLogCollector tails /var/log/auth.log (or similar) and emits
// auth_failure, auth_success, and session_activity canonical events.
type AuthLogCollector struct {
	path string
	tag  string
	stop func()
}

var (
	// sshd: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2
	authFailRe = regexp.MustCompile(`(?i)(?:failed\s+password|authentication\s+failure|invalid\s+user|access\s+denied)`)
	// sshd: Accepted publickey for user from 1.2.3.4 port 22 ssh2
	authSuccRe = regexp.MustCompile(`(?i)(?:accepted\s+password|accepted\s+publickey|session\s+opened|successful\s+login)`)
	// session closed/expired
	authSessRe = regexp.MustCompile(`(?i)(?:session\s+closed|session\s+expired|session\s+timeout)`)
	// sudo: user : TTY=pts/0 ; PWD=/home/user ; USER=root ; COMMAND=/bin/bash
	sudoCmdRe = regexp.MustCompile(`(?i)sudo(?:\[\d+\])?:.*COMMAND=(.+)`)
	// sudo pads the name, and writes what went wrong before the first field.
	sudoWhoRe = regexp.MustCompile(`\bsudo(?:\[\d+\])?:\s+(\S+) : (.*?) ?;? ?(?:TTY=[^;]* ; )?(?:PWD=.*? ; )?USER=(\S+) ;`)
	sudoTryRe = regexp.MustCompile(`\bsudo(?:\[\d+\])?:\s+\S+ : \d+ incorrect password attempts?\b`)
	// Extract user from "for user X" or "user=X"
	userExtractRe = regexp.MustCompile(`(?i)(?:for(?:\s+invalid)?\s+user\s+|user[=:\s]+)(\S+?)(?:\s|$|"|')`)
	// OpenSSH writes "Failed password for root from ..." without the word "user".
	sshUserRe = regexp.MustCompile(`^(?:Failed|Accepted) \S+ for (?:invalid user )?(\S+) from `)
)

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
		return false
	}, nil, logger)
	c.stop = stop
	return err
}

func (c *AuthLogCollector) parseLine(line string) *core.SecurityEvent {
	var eventType string
	var severity core.Severity
	var summary string

	switch {
	case authFailRe.MatchString(line), sudoTryRe.MatchString(line):
		eventType = "auth_failure"
		severity = core.SeverityMedium
		summary = "authentication failure"
	case authSuccRe.MatchString(line):
		eventType = "auth_success"
		severity = core.SeverityInfo
		summary = "authentication success"
	case authSessRe.MatchString(line):
		eventType = "session_activity"
		severity = core.SeverityInfo
		summary = "session activity"
	case sudoCmdRe.MatchString(line):
		eventType = "privilege_change"
		severity = core.SeverityMedium
		summary = "sudo command execution"
	default:
		// Skip lines that don't match known auth patterns
		return nil
	}

	event := core.NewSecurityEvent(c.tag, eventType, severity, summary)
	event.Source = "collector:" + c.tag

	message, fromSSH := core.SSHLogMessage(line)

	// Extract username
	var user []string
	if fromSSH {
		user = sshUserRe.FindStringSubmatch(message)
	}
	if user == nil {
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

	// Extract sudo command
	if m := sudoCmdRe.FindStringSubmatch(line); m != nil {
		command := strings.TrimSpace(m[1])
		event.Details["command_line"] = command
		if who := sudoWhoRe.FindStringSubmatch(line); who != nil {
			event.Details["username"], event.Details["user"] = who[1], who[1]
			event.Details["target_user"], event.Details["target"] = who[3], command
			event.Details["action"] = "sudo"
			if who[2] != "" { // "user NOT in sudoers", "command not allowed"
				event.Details["action"] = "sudo refused: " + who[2]
			}
			summary += " user=" + who[1]
		}
	}

	event.Summary = summary
	event.RawData = []byte(line)

	return event
}

func (c *AuthLogCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}
