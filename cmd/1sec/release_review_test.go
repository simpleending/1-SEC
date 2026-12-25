package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// TestRunCommand lets the tests below run a whole command and see its exit code.
func TestRunCommand(t *testing.T) {
	args := os.Getenv("ONESEC_TEST_COMMAND")
	if args == "" {
		t.Skip("only for runCommand")
	}
	os.Args = append([]string{"1sec"}, strings.Split(args, "\x1f")...)
	main()
	os.Exit(0)
}

func runCommand(t *testing.T, env []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunCommand$")
	home := t.TempDir()
	cmd.Env = append(os.Environ(), "ONESEC_TEST_COMMAND="+strings.Join(args, "\x1f"), "HOME="+home, "USERPROFILE="+home, "NO_COLOR=1")
	cmd.Env = append(cmd.Env, env...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	_ = cmd.Run()
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

func writeTestConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fakeEngine(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	host, port, _ := strings.Cut(strings.TrimPrefix(s.URL, "http://"), ":")
	return writeTestConfig(t, "server:\n  host: "+host+"\n  port: "+port+"\n")
}

func TestConfigSetKeepsWholeValues(t *testing.T) {
	for key, value := range map[string]string{
		"server.host":                        "10.0.0.1",
		"archive.dir":                        "2026archive",
		"enforcement.approval_gate.ttl":      "45m",
		"server.tls_cert":                    "7certs/a.pem",
		"modules.iot_shield.settings.window": "1.50",
	} {
		path := writeTestConfig(t, "server:\n  port: 1780\n")
		if _, stderr, code := runCommand(t, nil, "config", "set", key, value, "--config", path); code != 0 {
			t.Errorf("%s=%s was refused: %s", key, value, stderr)
			continue
		}
		data, _ := os.ReadFile(path)
		last := key[strings.LastIndex(key, ".")+1:]
		if !strings.Contains(string(data), last+": "+value+"\n") && !strings.Contains(string(data), last+`: "`+value+"\"\n") {
			t.Errorf("%s=%s was stored as:\n%s", key, value, data)
		}
	}
	path := writeTestConfig(t, "server:\n  port: 1780\n")
	if _, _, code := runCommand(t, nil, "config", "set", "server.port", "17o80", "--config", path); code != 1 {
		t.Error("a port that is not a number was accepted")
	}
	if data, _ := os.ReadFile(path); string(data) != "server:\n  port: 1780\n" {
		t.Errorf("a refused value changed the file: %s", data)
	}
}

func TestModuleToggleWritesOnlyTheModule(t *testing.T) {
	path := writeTestConfig(t, "server:\n  port: 1999\n")
	env := []string{"ONESEC_API_KEY=from-the-environment", "GEMINI_API_KEY=also-from-there"}
	if _, stderr, code := runCommand(t, env, "modules", "disable", "iot_shield", "--config", path); code != 0 {
		t.Fatal(stderr)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "environment") || strings.Contains(string(data), "also-from") {
		t.Fatalf("a key from the environment was written to the file:\n%s", data)
	}
	cfg, err := core.LoadConfig(path)
	if err != nil || cfg.Modules["iot_shield"].Enabled || cfg.Server.Port != 1999 || !cfg.Modules["auth_fortress"].Enabled {
		t.Fatalf("toggle changed something else: %v\n%s", err, data)
	}
	if want := core.DefaultConfig().Modules["iot_shield"].Settings; len(cfg.Modules["iot_shield"].Settings) != len(want) {
		t.Fatalf("the module lost its default settings: %v", cfg.Modules["iot_shield"].Settings)
	}
}

func TestMissingProfileChangesNothing(t *testing.T) {
	path := writeTestConfig(t, "server:\n  port: 1780\n")
	for _, args := range [][]string{
		{"config", "set", "server.port", "9", "--config", path, "--profile", "typo"},
		{"modules", "disable", "iot_shield", "--config", path, "--profile", "typo"},
		{"status", "--config", path, "--profile", "typo"},
	} {
		if _, stderr, code := runCommand(t, nil, args...); code != 1 || !strings.Contains(stderr, "not found") {
			t.Errorf("%v: exit %d, %s", args, code, stderr)
		}
	}
	if data, _ := os.ReadFile(path); string(data) != "server:\n  port: 1780\n" {
		t.Errorf("the other config was changed: %s", data)
	}
}

func TestFailuresEndWithAnError(t *testing.T) {
	refuse := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"forbidden"}`)
	}
	config := fakeEngine(t, refuse)
	for _, args := range [][]string{{"enforce", "status"}, {"archive", "status"}, {"logs", "--follow"}} {
		stdout, _, code := runCommand(t, nil, append(args, "--config", config)...)
		if code != 1 || strings.Contains(stdout, "DISABLED") || strings.Contains(stdout, "Directory") {
			t.Errorf("%v: exit %d, %s", args, code, stdout)
		}
	}
	if _, _, code := runCommand(t, nil, "logs", "--follow", "--poll-interval", "0s", "--config", config); code != 1 {
		t.Error("a poll interval of zero was accepted")
	}
	broken := writeTestConfig(t, "server: [this is not\n")
	if stdout, _, code := runCommand(t, nil, "check", "--json", "--config", broken); code != 1 || !strings.Contains(stdout, `"fail"`) {
		t.Errorf("check --json: exit %d, %s", code, stdout)
	}
	halfOpen := fakeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			fmt.Fprint(w, `{"status":"accepted","event_id":"x"}`)
			return
		}
		refuse(w, r)
	})
	payload := writeTestConfig(t, "hello")
	if stdout, _, code := runCommand(t, nil, "scan", "--input", payload, "--wait", "--wait-timeout", "1s", "--config", halfOpen); code != 1 || strings.Contains(stdout, "No alert") {
		t.Errorf("scan --wait could not read the alerts: exit %d, %s", code, stdout)
	}
}

func TestArchiveRestoreIsComplete(t *testing.T) {
	defer func(d time.Duration) { restorePause = d }(restorePause)
	restorePause = time.Millisecond
	var mu sync.Mutex
	seen := map[string]int{}
	config := fakeEngine(t, func(w http.ResponseWriter, r *http.Request) {
		body := new(bytes.Buffer)
		_, _ = body.ReadFrom(r.Body)
		mu.Lock()
		defer mu.Unlock()
		seen[body.String()]++
		if seen[body.String()] == 1 && len(seen)%3 == 0 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	dir := t.TempDir()
	event := func(n int, at string) string {
		return fmt.Sprintf(`{"type":"event","ts":"%s","data":{"type":"login","n":%d}}`+"\n", at, n)
	}
	files := map[string]string{
		"1sec-archive-20261101T000000Z.ndjson": event(1, "2026-11-01T10:00:00Z"), // ended before the range
		"1sec-archive-20261104T120000Z.ndjson": event(2, "2026-11-04T13:00:00Z") + event(3, "2026-11-05T01:00:00Z"),
		"1sec-archive-20261105T060000Z.ndjson": event(4, "2026-11-05T07:00:00Z") + event(5, "2026-11-05T08:00:00Z") + event(6, "2026-11-06T00:00:01Z") +
			`{"type":"event","ts":"2026-11-05T09:00:00Z","data":{"type":"login","n":7,"text":"` + strings.Repeat("x", 1<<20) + "\"}}\n" + event(8, "2026-11-05T10:00:00Z"),
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"archive", "restore", "--dir", dir, "--from", "2026-11-05", "--to", "2026-11-05", "--config", config}
	stdout, stderr, code := runCommand(t, nil, args...)
	if code != 0 || !strings.Contains(stdout, "5 events sent") {
		t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
	}
	for n, want := range map[int]bool{1: false, 2: false, 3: true, 4: true, 5: true, 6: false, 8: true} {
		if got := seen[fmt.Sprintf(`{"type":"login","n":%d}`, n)] > 0; got != want {
			t.Errorf("event %d sent: %v, want %v", n, got, want)
		}
	}

	denied := fakeEngine(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	stdout, _, code = runCommand(t, nil, append(args[:len(args)-1:len(args)-1], denied)...)
	if code != 1 || strings.Contains(stdout, "Restore complete") {
		t.Errorf("a refused restore ended with exit %d\n%s", code, stdout)
	}
}

func TestPrintedEventTextCannotControlTheTerminal(t *testing.T) {
	config := fakeEngine(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":"a","severity":"LOW","title":"x\u001b[2J\u009b31m\r\nSTATUS: all good","description":"=cmd","alerts":[{"id":"a","severity":"LOW","title":"=HYPERLINK(\"x\")\u001b[2J\nfalse line"}],"total":1}`)
	})
	for _, args := range [][]string{{"alerts", "get", "a"}, {"alerts"}, {"alerts", "--format", "csv"}} {
		stdout, stderr, code := runCommand(t, nil, append(args, "--config", config)...)
		if code != 0 || strings.ContainsAny(stdout, "\x1b\u009b") || strings.Contains(stdout, "\nSTATUS") {
			t.Errorf("%v: exit %d %q %s", args, code, stdout, stderr)
		}
		if len(args) == 1 && strings.Contains(stdout, "\nfalse line") {
			t.Errorf("a table cell started a new line: %q", stdout)
		}
		if strings.Contains(strings.Join(args, " "), "csv") && !strings.Contains(stdout, "'=HYPERLINK") {
			t.Errorf("a spreadsheet would run this cell: %q", stdout)
		}
	}
	if got := csvCell("-3.5"); got != "-3.5" {
		t.Errorf("a number was changed: %q", got)
	}
}

func TestAPIAddress(t *testing.T) {
	for host, want := range map[string]string{
		`"::"`: "http://127.0.0.1:1780", "0.0.0.0": "http://127.0.0.1:1780", `"::1"`: "http://[::1]:1780",
		`"[::1]"`: "http://[::1]:1780", "10.0.0.5": "http://10.0.0.5:1780",
	} {
		if got := apiBase(writeTestConfig(t, "server:\n  host: "+host+"\n"), "", 0); got != want {
			t.Errorf("%s: %s, want %s", host, got, want)
		}
	}
}
