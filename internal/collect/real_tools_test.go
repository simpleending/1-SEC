package collect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// These lines and files were written by the real programs.

func TestSudoWithoutATerminalIsNotRefused(t *testing.T) {
	line := "2026-12-31T20:33:25.000000+00:00 vm sudo:   runner :  PWD=/home/runner ; USER=root ; COMMAND=/usr/bin/cat /etc/hostname"
	e := NewAuthLogCollector("", "").parseLine(line)
	if e == nil || e.Details["action"] != "sudo" || e.Details["target"] != "/usr/bin/cat /etc/hostname" || e.Details["target_user"] != "root" {
		t.Fatalf("event: %+v", e)
	}
}

func TestOtherProgramsInTheSignInLogAreRead(t *testing.T) {
	for line, want := range map[string]bool{
		"Dec 31 20:33:25 vm CRON[812]: pam_env(cron:session): deprecated reading of user environment enabled": true,
		"2026-12-31T20:33:25.1+00:00 vm systemd-logind[711]: New seat seat0.":                                 true,
		"no log line at all": false,
		`{"some":"json"}`:    false,
	} {
		if e := NewAuthLogCollector("", "").parseLine(line); e != nil {
			t.Errorf("%q became %s", line, e.Type)
		}
		if got := logLineRe.MatchString(line); got != want {
			t.Errorf("%q read: %v", line, got)
		}
	}
}

func TestNginxReadsRequestsThatAreNone(t *testing.T) {
	for line, want := range map[string][3]string{
		`127.0.0.1 - - [31/Dec/2026:20:33:25 +0000] "junk" 400 166 "-" "-"`:                               {"", "junk", "400"},
		`127.0.0.1 - - [31/Dec/2026:20:33:25 +0000] "\x16\x03\x01\x06" 400 166 "-" "-"`:                   {"", `\x16\x03\x01\x06`, "400"},
		`127.0.0.1 - - [31/Dec/2026:20:33:25 +0000] "GET /etc/passwd" 404 162 "-" "-"`:                    {"GET", "/etc/passwd", "404"},
		`127.0.0.1 - - [31/Dec/2026:20:33:25 +0000] "" 400 0 "-" "-"`:                                     {"", "", "400"},
		`127.0.0.1 - - [31/Dec/2026:20:33:25 +0000] "GET /a b?q=<script> HTTP/1.1" 200 5 "-" "curl/8"`:    {"GET", "/a b?q=<script>", "200"},
		`127.0.0.1 - ana [31/Dec/2026:20:33:25 +0000] "GET /a HTTP/2.0" 200 5 "https://x/" "Mozilla/5.0"`: {"GET", "/a", "200"},
	} {
		var got *core.SecurityEvent
		c := NewNginxCollector("", "")
		if !c.publish(line, func(e *core.SecurityEvent) error { got = e; return nil }, zerolog.Nop()) || got == nil {
			t.Errorf("not read: %s", line)
			continue
		}
		if have := [3]string{got.Details["method"].(string), got.Details["path"].(string), got.Details["status_code"].(string)}; have != want {
			t.Errorf("%s: %q", line, have)
		}
	}
}

func TestTetragonConnectionPolicyIsNoRuleMatch(t *testing.T) {
	line := func(action string) string {
		return `{"process_kprobe":{"process":{"pid":7,"binary":"/usr/bin/curl"},"parent":{"binary":"/usr/bin/bash"},"function_name":"tcp_connect","policy_name":"connect","action":"` + action +
			`","args":[{"sock_arg":{"saddr":"10.0.0.5","daddr":"203.0.113.9","sport":4000,"dport":443,"protocol":"IPPROTO_TCP"}}]},"node_name":"k1"}`
	}
	for action, want := range map[string]int{"KPROBE_ACTION_POST": 1, "KPROBE_ACTION_SIGKILL": 2} {
		events, ok := endpointReader("tetragon").read(line(action))
		if !ok || len(events) != want || events[0].Type != "network_connection" || events[0].DestIP != "203.0.113.9" {
			t.Fatalf("%s: ok=%v %+v", action, ok, events)
		}
		if want == 2 && (events[1].Type != "external_finding" || events[1].Severity != core.SeverityHigh) {
			t.Errorf("a stopped connection: %+v", events[1])
		}
	}
}

// Winlogbeat gives every new file a name of its own.
func TestPatternFollowsEachNewFile(t *testing.T) {
	old := logLookPause
	logLookPause = 20 * time.Millisecond
	defer func() { logLookPause = old }()
	dir := t.TempDir()
	start := time.Now().Add(-time.Hour)
	files := 0
	add := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		files++
		if err := os.Chtimes(path, start, start.Add(time.Duration(files)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	add("w-20261230.ndjson", "old\n")
	add("w-20261231.ndjson", "before\n")
	add("other.log", "other\n")
	var got lineLog
	stop, err := tailFile(context.Background(), filepath.Join(dir, "w-*.ndjson"), got.add, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	f, err := openShared(filepath.Join(dir, "w-20261231.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("one\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	waitFor(t, "the line in the current file", func() bool { return len(got.get()) == 1 })
	files += 7200 // later than the current file
	add("w-20261231-1.ndjson", "two\nthree\n")
	add("w-20261231-1.ndjson.gz", "packed\n")
	add("w-20270101.ndjson", "four\n")
	waitFor(t, "both new files", func() bool { return len(got.get()) == 4 })
	time.Sleep(200 * time.Millisecond)
	want := []string{"one", "two", "three", "four"}
	lines := got.get()
	if len(lines) != len(want) {
		t.Fatalf("lines %q", lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("lines %q", lines)
		}
	}
}

func TestPatternWithoutFilesWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w-*.ndjson")
	if _, err := tailFile(context.Background(), path, func(string) {}, zerolog.Nop()); !os.IsNotExist(unwrapAll(err)) {
		t.Fatalf("error %v", err)
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok || os.IsNotExist(err) {
			return err
		}
		err = u.Unwrap()
	}
}

// Tetragon under heavy load replaces its file several times in a second.
func TestSkippedFilesAreCounted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tetragon.log")
	touch := func(names ...string) {
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(filepath.Dir(path), name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	touch("tetragon.log", "tetragon-2026-12-31T22-00-00.000.log.gz", "tetragon.log.1")
	l := &logFiles{}
	f, err := l.openFirst(path, false)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	touch("tetragon-2026-12-31T22-27-36.369.log", "tetragon-2026-12-31T22-27-36.369.log.gz", "tetragon-operator.log", "other.log.1")
	if n := l.skipped(); n != 0 {
		t.Errorf("one ordinary rotation: %d skipped", n)
	}
	touch("tetragon-2026-12-31T22-28-21.370.log.gz", "tetragon-2026-12-31T22-28-21.900.log.gz", "tetragon-2026-12-31T22-28-22.100.log")
	if n := l.skipped(); n != 2 {
		t.Errorf("three rotations at once: %d skipped", n)
	}
	if n := l.skipped(); n != 0 {
		t.Errorf("told again: %d", n)
	}
}
