package ingest

import (
	"errors"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestLinesOfLogShippers(t *testing.T) {
	const failed = `Failed password for bob from 198.51.100.9 port 4000 ssh2`
	for name, c := range map[string]struct {
		body, format, kind, host, user string
		taken, skipped                 int
	}{
		"syslog":                {"<38>Jan  1 10:00:00 web1 sshd[77]: " + failed, "lines", "auth_failure", "web1", "bob", 1, 0},
		"refused account":       {"<38>Jan  1 10:00:00 web1 sshd[77]: User bob from 198.51.100.9 not allowed because not listed in AllowUsers", "lines", "auth_failure", "web1", "bob", 1, 0},
		"old log file":          {"Jan  1 10:00:00 web1 sshd[77]: " + failed + "\r\n\r\n", "lines", "auth_failure", "web1", "bob", 1, 0},
		"new log file":          {"2027-01-01T10:00:00.123456+07:00 web1 sshd[77]: " + failed, "lines", "auth_failure", "web1", "bob", 1, 0},
		"Fluent Bit, a file":    {`[{"date":1.5,"log":"Jan  1 10:00:00 web1 sshd[77]: ` + failed + `"}]`, "lines", "auth_failure", "web1", "bob", 1, 0},
		"Fluent Bit, systemd":   {`[{"_HOSTNAME":"web1","SYSLOG_IDENTIFIER":"sshd","_PID":"77","MESSAGE":"` + failed + `"}]`, "lines", "auth_failure", "web1", "bob", 1, 0},
		"Vector":                {`{"host":"web1","appname":"sshd","message":"` + failed + `"}`, "lines", "auth_failure", "web1", "bob", 1, 0},
		"begins with a digit":   {"5 times: " + failed, "lines", "auth_failure", "", "", 1, 0},
		"a number and a time":   {"1 2027-01-01T10:00:00Z web1 sshd 77 - - " + failed, "lines", "auth_failure", "web1", "bob", 1, 0},
		"a list of plain lines": {`["Jan  1 10:00:00 web1 sshd[77]: ` + failed + `"]`, "lines", "auth_failure", "web1", "bob", 1, 0},
		"a container as sshd":   {`{"host":"web1","container_name":"guestbook","log":"Jan  1 10:00:00 dc01 sshd[77]: ` + failed + `"}`, "lines", "auth_failure", "web1", "bob", 1, 0},
		"any text":              {"hello", "lines", "syslog_event", "", "", 1, 0},
		"JSON without a line":   {`{"a":1}`, "lines", "", "", "", 0, 1},
		"a program cannot fake": {`{"log":"{\"eventName\":\"StopLogging\",\"eventSource\":\"cloudtrail.amazonaws.com\"}"}`, "lines", "syslog_event", "", "", 1, 0},
		"nor in the open":       {`{"eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com"}`, "lines", "", "", "", 0, 1},
		"cloud record":          {`{"eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com","eventVersion":"1.08"}`, "json", "config_change", "", "", 1, 0},
		"damaged record":        {`{"eventName":`, "json", "", "", "", 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			var got []*core.SecurityEvent
			taken, skipped, err := NewLineReader(zerolog.Nop()).Read(t.Context(), []byte(c.body), c.format, "192.0.2.1", func(e *core.SecurityEvent) error {
				got = append(got, e)
				return nil
			})
			if err != nil || taken != c.taken || skipped != c.skipped || len(got) != c.taken {
				t.Fatal(taken, skipped, err, len(got))
			}
			if len(got) == 0 {
				return
			}
			e := got[0]
			host, _ := e.Details["syslog_hostname"].(string)
			user, _ := e.Details["username"].(string)
			if app := e.Details["syslog_app"]; name == "a container as sshd" && app != "guestbook" {
				t.Errorf("program %v", app)
			}
			if e.Type != c.kind || host != c.host || user != c.user || !e.ObservationOnly {
				t.Fatalf("%s host %q user %q %+v", e.Type, host, user, e)
			}
		})
	}
}

func TestLinesStopAtAFailure(t *testing.T) {
	sent, broken := 0, errors.New("full")
	taken, _, err := NewLineReader(zerolog.Nop()).Read(t.Context(), []byte("a\nb\nc"), "lines", "", func(*core.SecurityEvent) error {
		if sent++; sent == 2 {
			return broken
		}
		return nil
	})
	if taken != 1 || sent != 2 || !errors.Is(err, broken) {
		t.Fatal(taken, sent, err)
	}
}
