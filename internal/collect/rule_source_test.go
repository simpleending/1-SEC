package collect

import (
	"slices"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/sigma"
	"github.com/rs/zerolog"
)

// The operator chooses the tag of a source, so rules must not depend on it.
func TestRulesKnowTheLogWhateverItsTag(t *testing.T) {
	has := func(event *core.SecurityEvent, want sigma.LogSource) bool {
		return event != nil && slices.Contains(core.RuleEvent(event).Sources, want)
	}
	sshd, sudo := sigma.LogSource{Product: "linux", Service: "sshd"}, sigma.LogSource{Product: "linux", Service: "sudo"}
	const header = "Jan  1 03:00:00 web1 "
	for _, tag := range []string{"", "auth", "sign-ins"} {
		c := NewAuthLogCollector("x", tag)
		for _, program := range []string{"sshd", "sshd-session"} {
			e := c.parseLine(header + program + "[1]: Failed password for root from 192.0.2.1 port 22 ssh2")
			if !has(e, sshd) || has(e, sudo) || !has(e, sigma.LogSource{Product: "linux", Service: "auth"}) {
				t.Errorf("tag %q, %s", tag, program)
			}
		}
		if e := c.parseLine(header + "sudo:    ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"); !has(e, sudo) || has(e, sshd) {
			t.Errorf("tag %q, sudo", tag)
		}
		// A name typed at the sign-in is not the program.
		if e := c.parseLine(header + "sshd[1]: Failed password for invalid user a sudo: x from 192.0.2.1 port 22 ssh2"); !has(e, sshd) || has(e, sudo) {
			t.Errorf("tag %q, forged name", tag)
		}
	}
	web := NewNginxCollector("x", "web")
	var events []*core.SecurityEvent
	web.publish(`192.0.2.1 - - [01/Jan/2027:03:00:00 +0700] "GET / HTTP/1.1" 404 1 "-" "x"`,
		func(e *core.SecurityEvent) error { events = append(events, e); return nil }, zerolog.Nop())
	if len(events) == 0 {
		t.Fatal("no event")
	}
	for _, e := range events {
		if !has(e, sigma.LogSource{Category: "webserver", Service: "nginx"}) {
			t.Error("nginx with another tag", e.Type)
		}
	}
}
