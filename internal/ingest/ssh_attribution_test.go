package ingest

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestSyslogRefusedAccountCountsOncePerTry(t *testing.T) {
	const refused, password = "User bob from 198.51.100.8 not allowed because listed in DenyUsers", "Failed password for invalid user bob from 198.51.100.8 port 50000 ssh2"
	s := &SyslogServer{logger: zerolog.Nop()}
	for i, line := range []struct{ sender, text, want string }{
		{"192.0.2.1", "sshd[7]: " + refused, "auth_failure"},
		{"192.0.2.2", "sshd[7]: " + password, "auth_failure"}, // another computer
		{"192.0.2.1", "sshd[7]: " + password, "syslog_event"},
		{"192.0.2.1", "sshd[7]: " + password, "auth_failure"}, // the next password
		{"192.0.2.1", "sshd: " + refused, "auth_failure"},
		{"192.0.2.1", "sshd: " + password, "auth_failure"}, // nobody can say that it is the same process
	} {
		if e := s.messageEvent("<38>Jan  1 10:00:00 web1 "+line.text, line.sender); e.Type != line.want || e.SourceIP != "198.51.100.8" {
			t.Errorf("line %d: %s from %q, want %s", i+1, e.Type, e.SourceIP, line.want)
		}
	}
}

func TestSyslogSSHPeerCannotComeFromUsername(t *testing.T) {
	for _, daemon := range []string{"sshd", "sshd-session", "sshd-auth"} {
		for _, peer := range []string{"198.51.100.8", "2001:db8::8"} {
			e := core.NewSecurityEvent("syslog", "auth_failure", core.SeverityMedium, "failure")
			e.SourceIP = "127.0.0.1"
			enrichEventFromSyslog(e, &syslogMessage{AppName: daemon, Message: "Failed password for invalid user from 192.0.2.99 from " + peer + " port 22 ssh2"})
			if e.SourceIP != peer {
				t.Fatalf("%s: poisoned peer %q", daemon, e.SourceIP)
			}
		}
	}
	for _, message := range []string{"Failed password for from 192.0.2.99 from invalid port 22 ssh2", "Failed password for from 192.0.2.99 port 22 ssh2 from 2001:db8::8 port 22 ssh2"} {
		e := core.NewSecurityEvent("syslog", "auth_failure", core.SeverityMedium, "failure")
		e.SourceIP = "127.0.0.1"
		enrichEventFromSyslog(e, &syslogMessage{AppName: "sshd", Message: message})
		if e.SourceIP != "" || e.Details["syslog_reported_ip"] != nil {
			t.Fatalf("ambiguous record acquired target: %+v", e)
		}
	}
}

func TestSSHAttributionSurvivesSyslogRepresentations(t *testing.T) {
	for _, raw := range []string{
		`<38>sshd[42]: Failed password for invalid user from 192.0.2.99 from 198.51.100.8 port 50000 ssh2`,
		`sshd[42]: Failed password for invalid user from 192.0.2.99 from 198.51.100.8 port 50000 ssh2`,
		`<38>Nov  5 00:00:00 host SSHD[42]: Failed password for invalid user from 192.0.2.99 from 198.51.100.8 port 50000 ssh2`,
		`<38>1 2026-11-05T00:00:00Z host SSHD 42 - - Failed password for root from 198.51.100.8 port 50000 ssh2`,
		`<38>1 2026-11-05T00:00:00Z host sshd 42 - [meta@1 x="from 192.0.2.99 port 22" escaped="a\]b"][other@1 a="b"] Failed password for root from 198.51.100.8 port 50000 ssh2`,
		"<38>1 2026-11-05T00:00:00Z host sshd 42 - - \xef\xbb\xbfFailed password for root from 198.51.100.8 port 50000 ssh2",
	} {
		msg := parseSyslog(raw)
		if msg == nil {
			msg = &syslogMessage{Message: raw}
		}
		e := core.NewSecurityEvent("syslog", "auth_failure", core.SeverityMedium, msg.Message)
		e.SourceIP = "127.0.0.1"
		enrichEventFromSyslog(e, msg)
		if e.SourceIP != "198.51.100.8" {
			t.Errorf("%q lost/poisoned peer: %q", raw, e.SourceIP)
		}
	}
}
