package main

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
)

func testConsole(t *testing.T, args ...string) *consoleState {
	t.Helper()
	s, err := newConsole(args, false)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func consoleType(s *consoleState, keys string) bool {
	d := consoleDecoder{}
	for i := 0; i < len(keys); i++ {
		if key := d.decode(keys[i]); key != "" && s.key(key) {
			return true
		}
	}
	return false
}

func TestConsoleCommandReference(t *testing.T) {
	s := testConsole(t)
	for _, entry := range commandCatalog {
		if entry.name == "help" || entry.name == "console" {
			continue
		}
		consoleType(s, "/"+entry.name+"\r")
		if !strings.Contains(s.doc, "1sec "+entry.name) {
			t.Fatalf("no reference for %q", entry.name)
		}
	}
	for _, completion := range []string{bashCompletions(), zshCompletions(), fishCompletions(), powershellCompletions()} {
		if !strings.Contains(completion, "console") {
			t.Error("missing console completion")
		}
	}
	if suggest("consol") != "console" {
		t.Error("missing console suggestion")
	}
}

func TestConsoleProgressiveSearch(t *testing.T) {
	s := testConsole(t)
	consoleType(s, "/al")
	found := s.matches()
	if len(found) == 0 || found[0].name != "alerts" {
		t.Fatalf("wrong prefix: %+v", found)
	}
	consoleType(s, "ertS")
	if first := s.matches()[0].name; first != "alerts" {
		t.Fatalf("wrong exact: %s", first)
	}
	s.key("enter")
	if !strings.Contains(s.doc, "--severity") {
		t.Error("flags missing")
	}
	s.key("down")
	s.frame(60, 14)
	if s.scroll != 1 {
		t.Error("help did not scroll")
	}
	s.key("escape")
	if s.doc != "" || s.query != "alerts" || s.scroll != 0 {
		t.Error("search not retained")
	}
	consoleType(s, "/--poll-interval")
	if len(s.matches()) != 1 || s.matches()[0].name != "logs" {
		t.Error("wrong flag lookup")
	}
	consoleType(s, "z\r")
	if len(s.matches()) != 0 || s.doc != "" {
		t.Error("empty match should not open")
	}
	consoleType(s, "\x7f")
	if len(s.matches()) != 1 {
		t.Error("backspace ignored")
	}
	consoleType(s, "\x15")
	if s.query != "" || s.selected != "" {
		t.Error("Ctrl+U did not clear search")
	}
	consoleType(s, "?")
	if s.doc != consoleHelp {
		t.Error("keyboard help unavailable")
	}
}

func TestConsoleFeatureGuides(t *testing.T) {
	s := testConsole(t)
	for _, tc := range []struct{ query, name, label, marker string }{
		{"file-history", "file-history", "File history help", "1sec correlator"},
		{"workload holds", "workload-holds", "Workload holds help", "Holds clear on restart"},
		{"rules only", "rules-only", "Rules only setup help", "writes only to a new file"},
		{"dashboard sync", "dashboard-sync", "Dashboard reporting help", "Optional cloud reporting"},
		{"fleet reports", "dashboard-sync", "Dashboard reporting help", "Optional cloud reporting"},
	} {
		consoleType(s, "/"+tc.query)
		rows := s.matches()
		if len(rows) == 0 || rows[0].name != tc.name || rows[0].label != tc.label {
			t.Fatalf("%s should find %s first, with help label %s", tc.query, tc.name, tc.label)
		}
		compact := s.frame(32, 10)
		if !strings.Contains(compact, "> "+tc.label) || !strings.Contains(compact, "Enter opens help") || strings.Contains(compact, "[Reference]") {
			t.Fatalf("compact view hid %s", tc.label)
		}
		s.key("enter")
		ref := s.doc
		if !strings.Contains(ref, tc.marker) || !strings.Contains(ref, "Related:") || strings.Contains(ref, "[Reference]") ||
			s.key("enter") || s.doc != ref || s.tab != commandsTab || s.theme != "mono" {
			t.Fatalf("%s did not open only the applicable help", tc.query)
		}
	}
}

func TestConsoleSearchKeepsOnlyDeliberateSelection(t *testing.T) {
	s := testConsole(t)
	consoleType(s, "/dashboard")
	picked := func() string {
		rows := s.matches()
		if len(rows) == 0 {
			return ""
		}
		return rows[s.cursor(rows)].name
	}
	if picked() != "dashboard" {
		t.Fatal("exact shipped command should rank before the guide")
	}
	consoleType(s, "\x1b[B")
	if picked() != "dashboard-sync" {
		t.Fatal("Down did not select the related guide")
	}
	consoleType(s, " sync")
	if picked() != "dashboard-sync" {
		t.Fatal("a deliberate selection should survive narrowing")
	}
	for range len(" sync") {
		s.key("backspace")
	}
	if picked() != "dashboard-sync" {
		t.Fatal("a still-matching selection should survive broadening")
	}
	consoleType(s, "z\r")
	if picked() != "" || s.doc != "" || !strings.Contains(s.frame(32, 10), "No matches") {
		t.Fatal("unmatched query should not enter a stale result")
	}
	s.key("backspace")
	if picked() != "dashboard" {
		t.Fatal("after a miss, do not resurrect an unrelated selection")
	}
	consoleType(s, "/help   status")
	if picked() != "status" {
		t.Fatal("help prefix should find the exact command")
	}
	consoleType(s, "/alerts --severity")
	if picked() != "alerts" {
		t.Fatal("multi-word search should find the command's flag")
	}
	consoleType(s, "/rules   only")
	if picked() != "rules-only" {
		t.Fatal("a spaced guide name should outrank the setup summary")
	}
	consoleType(s, "/setup --rules-only")
	if picked() != "setup" {
		t.Fatal("an explicit setup flag should still select the shipped command")
	}
	consoleType(s, "/setup")
	if picked() != "setup" {
		t.Fatal("the published setup command should not be displaced by the rules-only reference")
	}
}

func TestConsoleProviderPreview(t *testing.T) {
	s := testConsole(t)
	if len(s.tabs[providersTab]) != 0 || strings.Contains(s.frame(80, 24), "Providers") {
		t.Fatal("the ordinary session advertised providers without an admitted host")
	}
	for _, q := range []string{"providers", "deepseek", "gemini", "claude", "openai", "llama.cpp", "ollama", "lm studio", "mlx-lm", "ai-setup"} {
		consoleType(s, "/"+q+"\r")
		if s.tab != commandsTab || len(s.matches()) != 0 || s.doc != "" {
			t.Fatalf("unbound query %q exposed a menu entry", q)
		}
	}
	consoleType(s, "/openrouter setup\r")
	if s.tab != commandsTab || len(s.tabs[providersTab]) != 0 ||
		!strings.Contains(s.doc, "--openrouter-purpose-settings") ||
		strings.Contains(s.doc, "In development") {
		t.Fatal("verified setup help must not advertise an unadmitted provider")
	}
	consoleType(s, "/\t")
	if s.tab != themesTab {
		t.Fatal("Tab did not skip the hidden provider tab")
	}
	consoleType(s, "\t")
	if s.tab != commandsTab {
		t.Fatal("Tab did not return to commands")
	}
	consoleType(s, "?")
	for _, term := range []string{"In development", "OpenRouter", "Providers", "Gemini", "Ollama"} {
		if strings.Contains(s.doc, term) {
			t.Fatal("Help leaked a hidden capability")
		}
	}
}

func TestConsoleCatalogDoesNotInventFeatures(t *testing.T) {
	s := testConsole(t)
	for _, q := range []string{"agent reader", "scoped provider status", "upcoming", "jev", "laya", "claude"} {
		consoleType(s, "/"+q+"\r")
		if len(s.matches()) != 0 || s.doc != "" {
			t.Fatalf("unsupported menu item %q should not open", q)
		}
	}
	consoleType(s, "/providers\r")
	for _, q := range []string{"agent reader", "scoped provider status", "upcoming", "jev", "laya"} {
		consoleType(s, q+"\r")
		if len(s.matches()) != 0 || s.doc != "" {
			t.Fatalf("unsupported provider %q should not open", q)
		}
		s.key("clear")
	}
}

func TestConsoleEnforcementReferenceDoesNotDispatch(t *testing.T) {
	s := testConsole(t)
	if consoleType(s, "/enforce\r") || !strings.Contains(s.doc, "1sec enforce") ||
		!strings.Contains(s.doc, "1sec enforce preset balanced --show") ||
		!strings.Contains(s.doc, "1sec enforce preset balanced --config ./balanced-dry-run.yaml") {
		t.Fatal("enforce must open reference with a safe preview example")
	}
	ref := s.doc
	if s.key("enter") || s.doc != ref || s.theme != "mono" {
		t.Fatal("Enter in reference must not dispatch or change console state")
	}
	if s.key("escape") || s.doc != "" || s.query != "enforce" {
		t.Fatal("Escape must return to results")
	}
	if s.key("escape") || s.query != "" {
		t.Fatal("Escape must clear the query before quitting")
	}
	if !s.key("escape") {
		t.Fatal("Escape at the command root must quit")
	}
}

func TestConsoleKeyboardAndTheme(t *testing.T) {
	if s := testConsole(t); s.theme != "mono" || strings.Contains(s.frame(80, 24), "\x1b[0m") {
		t.Fatal("default theme must respect terminal colors")
	}
	s := testConsole(t, "--theme", "ocean")
	consoleType(s, "\x1b[Z")
	if s.tab != themesTab {
		t.Fatal("Shift+Tab failed")
	}
	consoleType(s, "\x1b[B\r")
	if s.theme != "paper" {
		t.Fatal("theme not applied")
	}
	consoleType(s, "\x1b[C")
	if s.tab != commandsTab {
		t.Fatal("right arrow failed")
	}
	consoleType(s, "/theme\rmono\r")
	if s.theme != "mono" {
		t.Fatal("filtered theme not applied")
	}
	if strings.Contains(s.frame(96, 25), "\x1b[0m") {
		t.Error("mono theme colored")
	}
	s, err := newConsole([]string{"--theme=paper"}, true)
	if err != nil {
		t.Fatal(err)
	}
	consoleType(s, "/theme\rocean\r")
	if strings.Contains(s.frame(96, 25), "\x1b[0m") || !strings.Contains(s.frame(96, 25), "Mono *") {
		t.Error("NO_COLOR overridden")
	}
	s = testConsole(t, "--no-color")
	if strings.Contains(s.frame(80, 24), "\x1b[0m") {
		t.Error("--no-color ignored")
	}
}

func TestConsolePasteAndPrivateInput(t *testing.T) {
	const probe = "DUMMY-DO-NOT-DISPLAY-TEST"
	t.Setenv("ONESEC_API_KEY", probe)
	t.Setenv("GEMINI_API_KEY", probe)
	t.Setenv("OPENROUTER_API_KEY", probe)
	s := testConsole(t)
	consoleType(s, "\x1b[200~/theme\rpaper\r"+probe+"\x1b[201~")
	if s.tab != commandsTab || s.query != "" || s.theme != "mono" {
		t.Fatal("paste interpreted as keys")
	}
	consoleType(s, probe)
	if frame := s.frame(110, 35); !strings.Contains(frame, "No matches (") || strings.Contains(strings.ToUpper(frame), probe) {
		t.Fatal("unmatched text echoed")
	}
	for _, arg := range [][]string{{probe}, {"--theme=" + probe}, {"--api-key", probe}, {"--theme"}} {
		if _, err := newConsole(arg, false); err == nil || strings.Contains(err.Error(), probe) {
			t.Fatal("unknown argument accepted or echoed")
		}
	}
	for _, tab := range s.tabs {
		for _, r := range tab {
			if strings.Contains(r.page, probe) {
				t.Error("secret leaked into a page")
			}
		}
	}
	if !consoleType(s, "\x03") {
		t.Fatal("Ctrl+C did not exit")
	}
}

func TestConsoleFrameBounds(t *testing.T) {
	s := testConsole(t)
	ansi := regexp.MustCompile("\x1b\\[[0-9;]*[mHKJ]")
	for _, dir := range []string{"/", "/providers\r", "/theme\r", "/alerts\r", "/enforce\r", "/missing", "/providers\rdeep\r"} {
		consoleType(s, dir)
		for _, wh := range [][2]int{{1, 1}, {19, 5}, {32, 10}, {38, 12}, {40, 14}, {52, 20}, {80, 24}, {110, 34}, {400, 100}} {
			w, h := wh[0], wh[1]
			plain := ansi.ReplaceAllString(s.frame(w, h), "")
			if strings.Contains(plain, "\x1b") {
				t.Error("unexpected escape")
			}
			rows := strings.Split(plain, "\r\n")
			if len(rows) > h {
				t.Errorf("%s %dx%d: %d lines", dir, w, h, len(rows))
			}
			for _, line := range rows {
				if len(line) >= w {
					t.Errorf("%s %dx%d: line %q wrapped", dir, w, h, line)
				}
			}
			if w >= 32 && !strings.Contains(plain, "OFFLINE") {
				t.Errorf("%dx%d: missing offline indicator", w, h)
			}
		}
	}
}

func TestConsoleLoop(t *testing.T) {
	s := testConsole(t, "--theme=mono")
	var output bytes.Buffer
	err := s.serve(context.Background(), iotest.OneByteReader(strings.NewReader("/alerts\r")), &output, func() (int, int) { return 90, 28 })
	if err != nil || !strings.Contains(output.String(), "--severity") {
		t.Errorf("loop: %s / %v", output.String(), err)
	}
	t.Setenv("TERM", "dumb")
	if runConsole(nil) != errConsoleTTY {
		t.Fatal("TERM=dumb should fail safely")
	}
}

func TestConsoleInputFailureIsPrivate(t *testing.T) {
	const probe = "NONSECRET-TERMINAL-ERROR-SENTINEL"
	s := testConsole(t)
	var output bytes.Buffer
	err := s.serve(context.Background(), iotest.ErrReader(errors.New(probe)), &output, func() (int, int) { return 80, 24 })
	if err == nil || err.Error() != "could not read terminal input" || strings.Contains(output.String(), probe) {
		t.Fatal("read failure must be reported without input details")
	}
}
