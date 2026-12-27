package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV071UpdatePromptConsent(t *testing.T) {
	for _, tc := range []struct {
		keys   string
		accept bool
	}{
		{"", false}, {"\r", false}, {"y\r", false}, {"\x1b[A\r", true}, {"\x1bOB\n", true},
		{"\x1b[A\x1b[B\r", false}, {"\x1b[A\x03", false}, {"\x1b[B", false},
		{"\x1b[Bq", false}, {"\x1b[200~\x1b[B\r\x1b[201~\r", false},
	} {
		p := updatePrompt{tag: "v1.2.4", automatic: true}
		var out bytes.Buffer
		if err := serveConsole(context.Background(), strings.NewReader(tc.keys), &out, func() (int, int) { return 50, 12 }, p.frame, p.key); err != nil {
			t.Fatal(err)
		}
		if p.confirmed != tc.accept || !strings.Contains(out.String(), "> No") || !strings.Contains(out.String(), "v1.2.4") {
			t.Fatalf("keys %q: %t %q", tc.keys, p.confirmed, out.String())
		}
	}
	p := updatePrompt{tag: "v1.2.4", automatic: true}
	p.frame(70, 15)
	p.key(context.Background(), "up")
	p.frame(12, 3)
	p.key(context.Background(), "enter")
	if p.confirmed {
		t.Error("accepted with hidden choices")
	}
	if view := (&updatePrompt{tag: "v1.2.4"}).frame(42, 12); !strings.Contains(view, "manual") || strings.Contains(view, "Download and install") {
		t.Fatal(view)
	}
}

func TestV071LaunchLookupAndConsent(t *testing.T) {
	oldTransport, oldVersion := http.DefaultTransport, version
	t.Cleanup(func() { http.DefaultTransport, version = oldTransport, oldVersion })
	version = "1.2.3"
	path := filepath.Join(t.TempDir(), "updates.json")
	t.Setenv("ONESEC_UPDATE_FILE", path)
	t.Setenv("ONESEC_NO_UPDATE", "")
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	calls, prompts := 0, 0
	answer := `{"tag_name":"v1.2.4"}`
	http.DefaultTransport = releaseTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.github.com" || !strings.HasSuffix(req.URL.Path, "/releases/latest") {
			t.Fatal(req.URL)
		}
		calls++
		if answer == "" {
			return nil, errors.New("offline")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(answer)), Header: http.Header{}}, nil
	})
	offer := func(tag string) error {
		prompts++
		if tag != "v1.2.4" {
			t.Fatalf("unexpected release %s", tag)
		}
		return nil
	}
	launch := func(tty bool) {
		t.Helper()
		if err := launchUpdate(tty, now, offer); err != nil {
			t.Fatal(err)
		}
	}
	launch(false)
	t.Setenv("ONESEC_NO_UPDATE", "1")
	launch(true)
	if calls != 0 || prompts != 0 {
		t.Fatal(calls, prompts)
	}
	t.Setenv("ONESEC_NO_UPDATE", "")
	launch(true)
	launch(true)
	if calls != 1 || prompts != 1 {
		t.Fatal(calls, prompts)
	}
	answer = ""
	now = now.Add(25 * time.Hour)
	launch(true)
	launch(true)
	if calls != 2 || prompts != 1 {
		t.Fatal("offline reprompt", calls, prompts)
	}
	for _, data := range []string{`{"tag_name":"v1.2.3"}`, `{"tag_name":"v1.2.2"}`, `{"tag_name":"v2.0.0","prerelease":true}`, `{"tag_name":"v2.0.0","draft":true}`, `{"tag_name":"v2.0.0\u001b"}`} {
		now = now.Add(25 * time.Hour)
		answer = data
		launch(true)
	}
	if calls != 7 || prompts != 1 {
		t.Fatal(calls, prompts)
	}
	answer = `{"tag_name":"v1.2.4"}`
	if err := runUpdate([]string{"--remind", "off"}, io.Discard, now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(25 * time.Hour)
	launch(true)
	for _, data := range []string{`{"remind":false}`, `{"remind":`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		launch(true)
	}
	if calls != 7 || prompts != 1 {
		t.Fatal("ignored opt-out", calls, prompts)
	}
	for _, args := range [][]string{{"--json"}, {"--format=json"}, {"--format", "json"}, {"--remind", "on"}} {
		if err := runUpdateWithOffer(args, io.Discard, now, offer); err != nil {
			t.Fatal(err)
		}
	}
	if prompts != 1 || calls != 10 {
		t.Fatal("noninteractive prompt", calls, prompts)
	}
	if err := runUpdateWithOffer(nil, io.Discard, now, offer); err != nil {
		t.Fatal(err)
	}
	if prompts != 2 || calls != 11 {
		t.Fatal("explicit update", calls, prompts)
	}
}

func TestV071RestartRequiresExactVersion(t *testing.T) {
	for _, line := range []string{"1sec v1.2.4 (123abcd) built yesterday\n", "1sec v1.2.4\n", "1sec v1.2.40", "1sec v1.2.4-rc1", "unrelated v1.2.4", "1sec v1.2.3", ""} {
		if updatedVersion([]byte(line), "v1.2.4") != strings.HasSuffix(line, "\n") {
			t.Fatal(line)
		}
	}
}

func TestV071OnlyExplicitManagedApprovalCanInstall(t *testing.T) {
	for _, tc := range []struct {
		managed, confirmed bool
		promptErr          error
		install, manual    bool
	}{
		{false, false, nil, false, false},
		{false, true, nil, false, true},
		{true, false, nil, false, false},
		{true, true, nil, true, false},
		{true, true, errConsoleTTY, false, true},
		{true, true, io.ErrUnexpectedEOF, false, false},
	} {
		var output bytes.Buffer
		calls := 0
		p := updatePrompt{tag: "v1.2.4", automatic: tc.managed, confirmed: tc.confirmed}
		err := p.finish(tc.promptErr, &output, func(tag string) error {
			calls++
			if tag != p.tag {
				t.Fatal(tag)
			}
			return errors.New("simulated refusal")
		})
		if (calls == 1) != tc.install || calls > 1 || strings.Contains(output.String(), "Get it:") != tc.manual || (err != nil) != (tc.install || tc.promptErr == io.ErrUnexpectedEOF) {
			t.Fatal(tc, calls, err, output.String())
		}
	}
}

func TestV071ReadOnlyUpdateJSON(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	calls := 0
	http.DefaultTransport = releaseTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{\"tag_name\":\"v99.1.2\"}")), Header: http.Header{}}, nil
	})
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	t.Setenv("ONESEC_NO_UPDATE", "")
	for _, args := range [][]string{{"--json"}, {"--format=json"}, {"--format", "json"}} {
		for _, pref := range []string{"", "{\"launch\":true}", "{\"remind\":false}"} {
			path := filepath.Join(t.TempDir(), "updates.json")
			t.Setenv("ONESEC_UPDATE_FILE", path)
			if pref != "" {
				if err := os.WriteFile(path, []byte(pref), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			if err := runUpdate(args, &out, now); err != nil || !strings.Contains(out.String(), "\"update_available\":true") {
				t.Fatal(err, out.String())
			}
			before := calls
			for _, a := range [][]string{append([]string{"--remind", "on"}, args...), append(append([]string{}, args...), "--remind=off")} {
				if runUpdate(a, io.Discard, now) == nil {
					t.Error("accepted mixed reminder and JSON output", a)
				}
			}
			data, err := os.ReadFile(path)
			if calls != before || string(data) != pref || (pref == "" && !os.IsNotExist(err)) {
				t.Error("modified preferences", args, pref, string(data))
			}
			offered := false
			if err := launchUpdate(true, now.Add(time.Minute), func(string) error { offered = true; return nil }); err != nil || offered != (pref != "{\"remind\":false}") {
				t.Error("next prompt changed", args, pref, err)
			}
		}
	}
}

func TestV071ConsoleCachedUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "updates.json")
	t.Setenv("ONESEC_UPDATE_FILE", path)
	for _, cached := range []bool{false, true} {
		if cached {
			if err := (updateMemory{Latest: "v99.1.2"}).save(); err != nil {
				t.Fatal(err)
			}
		}
		s := testConsole(t)
		found := false
		for _, row := range s.tabs[commandsTab] {
			if strings.Contains(row.hint, "99.1.2") != (row.name == "update" && cached) {
				t.Fatalf("unexpected update hint on %s: %s", row.name, row.hint)
			}
			if row.name == "update" {
				found = true
				for _, word := range []string{"--json", "--format json", "--remind", "--version and exits"} {
					if !strings.Contains(row.page, word) {
						t.Error("missing update guidance", word)
					}
				}
			}
		}
		if !found {
			t.Fatal("missing update command")
		}
	}
}
