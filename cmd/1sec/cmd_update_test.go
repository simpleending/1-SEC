package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateCommandAndReminder(t *testing.T) {
	oldTransport, oldVersion := http.DefaultTransport, version
	t.Cleanup(func() { http.DefaultTransport, version = oldTransport, oldVersion })
	version = "0.6.8"
	asked, answer := 0, `{"tag_name":"v0.7.0"}`
	http.DefaultTransport = releaseTransport(func(r *http.Request) (*http.Response, error) {
		asked++
		if answer == "" {
			return nil, errors.New("offline")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(answer)), Header: make(http.Header)}, nil
	})
	t.Setenv("ONESEC_UPDATE_FILE", filepath.Join(t.TempDir(), "1sec", "updates.json"))
	t.Setenv("ONESEC_NO_UPDATE", "")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	notice := func(command string, at time.Time, args ...string) string {
		return updateNotice(command, args, at, 100, false)
	}
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runUpdate(args, &out, now); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	// Nothing asks GitHub before a person does.
	if notice("status", now) != "" || asked != 0 {
		t.Fatal("a command looked for a release without being asked to")
	}
	if out := run(); !strings.Contains(out, "1-SEC 0.7.0 is available.  You have 0.6.8.") || asked != 1 {
		t.Fatal(asked, out)
	}
	if out := run("--json"); !strings.Contains(out, `"update_available":true`) {
		t.Fatal(out)
	}
	// The known answer is shown once a day, and only where people read it.
	tomorrow := now.Add(25 * time.Hour)
	if notice("status", now) != "" || notice("status", tomorrow, "--format", "json") != "" || notice("export", tomorrow) != "" {
		t.Fatal("the notice came at the wrong time or place")
	}
	if card := notice("status", tomorrow); !strings.Contains(card, "0.7.0") || !strings.Contains(card, `/_/||\_\`) || notice("status", tomorrow) != "" {
		t.Fatal(card)
	}
	if asked != 2 {
		t.Fatal("asked without a reminder", asked)
	}
	// With reminders on, once a day; also when there is no internet.
	run("--remind", "on")
	answer = ""
	later := now.Add(50 * time.Hour)
	notice("up", later)
	notice("up", later.Add(time.Hour))
	if asked != 3 {
		t.Fatal("asked", asked)
	}
	t.Setenv("ONESEC_NO_UPDATE", "1")
	if notice("up", later.Add(100*time.Hour)) != "" || asked != 3 || runUpdate(nil, io.Discard, now) == nil {
		t.Fatal("ONESEC_NO_UPDATE is not respected")
	}
	t.Setenv("ONESEC_NO_UPDATE", "")
	// A name with control characters never reaches the screen.
	answer = `{"tag_name":"v9.9.9\u001b[2J"}`
	if runUpdate(nil, io.Discard, now) == nil {
		t.Fatal("an unexpected release name was accepted")
	}
	answer = `{"tag_name":"v0.6.8"}`
	if out := run(); !strings.Contains(out, "The newest release is 0.6.8") || notice("up", now.Add(500*time.Hour)) != "" {
		t.Fatal(out)
	}
	if runUpdate([]string{"--remind="}, io.Discard, now) == nil || runUpdate([]string{"--remind", ""}, io.Discard, now) == nil || runUpdate([]string{"--remind", "maybe"}, io.Discard, now) == nil || runUpdate([]string{"now"}, io.Discard, now) == nil {
		t.Fatal("a mistyped word was accepted")
	}
}

func TestUpdateCardFitsTheTerminal(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		card := renderUpdateCard("0.6.7", "v0.6.8", goos, 80, false)
		for _, line := range strings.Split(card, "\n") {
			if len(line) > 79 {
				t.Errorf("%d columns: %s", len(line), line)
			}
		}
		if strings.ContainsFunc(card, func(r rune) bool { return r > 126 || r < 32 && r != '\n' }) {
			t.Error("not plain ASCII")
		}
	}
	if card := renderUpdateCard("0.6.7", "v0.6.8", "linux", 40, false); strings.Contains(card, "||") || !strings.Contains(card, "0.6.8") {
		t.Error(card)
	}
}
