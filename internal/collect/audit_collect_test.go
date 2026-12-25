package collect

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Apache writes "-" for a response without a body.
func TestAccessLogWithoutBodySizeIsKept(t *testing.T) {
	var events []*core.SecurityEvent
	c := NewNginxCollector("", "")
	line := `198.51.100.7 - - [10/Oct/2026:13:55:36 +0000] "GET /private HTTP/1.1" 401 - "-" "curl/8"`
	c.publish(line, func(ev *core.SecurityEvent) error { events = append(events, ev); return nil }, zerolog.Nop())
	if len(events) == 0 {
		t.Fatal("line with size - was dropped")
	}
	for _, ev := range events {
		if ev.SourceIP != "198.51.100.7" || ev.Details["status_code"] != "401" || ev.Details["response_size"] != "0" {
			t.Fatalf("%s: %q %+v", ev.Type, ev.SourceIP, ev.Details)
		}
	}
}

func TestSSHLoginKeepsUserName(t *testing.T) {
	c := NewAuthLogCollector("", "")
	for line, want := range map[string]string{
		"Nov  5 00:00:00 host sshd[42]: Failed password for root from 198.51.100.7 port 50000 ssh2":               "root",
		"Nov  5 00:00:00 host sshd[42]: Accepted publickey for alice from 198.51.100.7 port 50000 ssh2":           "alice",
		"Nov  5 00:00:00 host sshd[42]: Failed password for invalid user admin from 198.51.100.7 port 50000 ssh2": "admin",
		"Nov  5 00:00:00 host sshd[42]: Failed password for user from 198.51.100.7 port 50000 ssh2":               "user",
	} {
		e := c.parseLine(line)
		switch {
		case e == nil:
			t.Errorf("%q: not classified", line)
		case e.Details["username"] != want:
			t.Errorf("%q: username = %v, want %q", line, e.Details["username"], want)
		}
	}
}
