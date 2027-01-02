package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	legacyAuthMarker     = "DUMMY-LOCAL-AUTH-NEVER-EXPORTED"
	legacyProviderMarker = "DUMMY-PROVIDER-MARKER-NOT-A-KEY"
	legacyPayloadMarker  = "DUMMY-NESTED-PAYLOAD-SECRET"
	legacyEvent          = `{"id":"fixture-e","module":"test","source":"fixture","timestamp":"2026-01-01T00:00:00Z","type":"ordinary"}`
	legacyAlert          = `{"description":"Checked locally","id":"fixture-a","module":"test","severity":"HIGH","status":"OPEN","timestamp":"2026-01-01T00:00:00Z","title":"Check, \"complete\"","type":"ordinary"}`
	legacyAlertReply     = `{"alerts":[` + legacyAlert + `],"total":1}`
	legacyEventReply     = `{"event_id":"fixture-e","status":"accepted"}`
	legacyRawEvents      = `[{"data":{"api_key":"` + legacyPayloadMarker + `"},"id":"fixture-e"}]`
	legacyRedactedEvents = `[{"data":{"api_key":"[REDACTED]"},"id":"fixture-e"}]`
	legacyAlertCSV       = "id,severity,status,module,type,title,timestamp\nfixture-a,HIGH,OPEN,test,ordinary,\"Check, \"\"complete\"\"\",2026-01-01T00:00:00Z\n"
	legacyExportCSV      = "id,severity,status,module,type,title,description,timestamp\nfixture-a,HIGH,OPEN,test,ordinary,\"Check, \"\"complete\"\"\",Checked locally,2026-01-01T00:00:00Z\n"
	legacyEventCSV       = "id,type,source,module,severity,summary,timestamp\nfixture-e,ordinary,fixture,test,INFO,Done,2026-01-01T00:00:00Z\n"
)

func legacyGoldenJSON(t *testing.T, data string) string {
	t.Helper()
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(data), "", "  "); err != nil {
		t.Fatal(err)
	}
	return out.String() + "\n"
}

func legacyStdout(t *testing.T, run func()) string {
	t.Helper()
	dir := t.TempDir()
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	func() {
		oldOut, oldErr := os.Stdout, os.Stderr
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		os.Stdout, os.Stderr = stdout, stderr
		run()
	}()
	if stdout.Close() != nil || stderr.Close() != nil {
		t.Fatal("could not close temporary output")
	}
	out, err := os.ReadFile(stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	errOut, err := os.ReadFile(stderr.Name())
	if err != nil || len(errOut) != 0 {
		t.Fatal("unexpected diagnostic output")
	}
	for _, marker := range []string{legacyAuthMarker, legacyProviderMarker, legacyPayloadMarker, "Effective model:", "gpt-6-luna", "gemini-4-hydrogen", "providers.status.read", "\x1b"} {
		if bytes.Contains(out, []byte(marker)) {
			t.Fatal("unexpected provider, credential or terminal data in legacy output")
		}
	}
	return string(out)
}

func TestLegacyAlertEventExportOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("ONESEC_API_KEY", legacyAuthMarker)
	for _, name := range []string{"ONESEC_PROFILE", "ONESEC_CLOUD_API_KEY", "AUTH0_CLIENT_SECRET", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		t.Setenv(name, "")
	}
	for _, name := range []string{"OPENROUTER_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
		t.Setenv(name, legacyProviderMarker)
	}
	// Exercise the private status renderer in the same process. No network is
	// used to produce this fixture or to send the legacy command requests.
	s, err := newConsoleWithProviderSnapshot(nil, true, &consoleProviderSnapshot{
		purpose:  consolePurposeTriage,
		admitted: map[consoleProviderRef]struct{}{consoleProviderRef(providerGemini): {}},
		rows: map[consoleProviderRef]consoleProviderStatus{
			consoleProviderRef(providerGemini): {state: consoleStatusConnected, evidence: consoleEvidenceInference, freshness: consoleFreshAtCapture, model: consoleModelGeminiHydrogen},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	consoleType(s, "/providers\rgemini\r")
	if !strings.Contains(s.doc, "Effective model: gemini-4-hydrogen") {
		t.Fatal("the private status control did not render")
	}

	dir := t.TempDir()
	input := filepath.Join(dir, "event.json")
	if err := os.WriteFile(input, []byte(legacyEvent), 0600); err != nil {
		t.Fatal(err)
	}
	// A request reaches an in-memory transport, never a listener. The numeric
	// loopback destination uses an invalid port as a fail-closed backup.
	flags := []string{"--config", filepath.Join(dir, "nonexistent.yaml"), "--host", "127.0.0.1", "--port", "65536"}
	sarif := fmt.Sprintf(`{"$schema":"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"1sec","version":%q}},"results":[{"ruleId":"test/ordinary","level":"error","message":{"text":"Check, \"complete\""}}]}]}`, version)
	event := strings.TrimSuffix(legacyEvent, "}") + `,"severity":"INFO","summary":"Done"}`
	eventWrapped := `{"events":[` + event + `],"total":1}`
	secretReply := strings.Replace(legacyAlertReply, legacyAlert, "{"+` "data":{"api_key":`+fmt.Sprintf("%q", legacyPayloadMarker)+"},"+legacyAlert[1:], 1)
	redacted := strings.Replace(legacyAlert, "{", "{"+`"data":{"api_key":"[REDACTED]"},`, 1)
	const stamp = "FIXTURE-EXPORT-TIME"
	for _, tc := range []struct {
		name, method, uri, reply, body, want string
		args                                 []string
		run                                  func([]string)
	}{
		{"alerts JSON shorthand wins", "GET", "/api/v1/alerts?limit=20", legacyAlertReply, "", legacyGoldenJSON(t, legacyAlertReply), []string{"--format", "csv", "--json"}, cmdAlerts},
		// The filter needs every alert. It used to look only at the newest ones.
		{"alerts JSON filtered", "GET", fmt.Sprintf("/api/v1/alerts?limit=%d&min_severity=HIGH", everyAlert), legacyAlertReply, "", legacyGoldenJSON(t, legacyAlertReply), []string{"--format", "json", "--severity", "high", "--limit", "1", "--module", "test", "--status", "open"}, cmdAlerts},
		{"alerts CSV", "GET", "/api/v1/alerts?limit=20", legacyAlertReply, "", legacyAlertCSV, []string{"--format", "csv"}, cmdAlerts},
		{"alerts SARIF", "GET", "/api/v1/alerts?limit=20", legacyAlertReply, "", legacyGoldenJSON(t, sarif), []string{"--format", "sarif"}, cmdAlerts},
		{"alerts get JSON", "GET", "/api/v1/alerts/fixture-a", legacyAlert, "", legacyAlert + "\n", []string{"--json", "fixture-a"}, func(args []string) { cmdAlerts(append([]string{"get"}, args...)) }},
		{"event submission JSON", "POST", "/api/v1/events", legacyEventReply, legacyEvent, legacyEventReply + "\n", []string{"--json", "--input", input}, cmdEvents},
		{"legacy bulk alert JSON", "GET", "/api/v1/alerts?limit=1000", secretReply, "", legacyGoldenJSON(t, `{"alerts":[`+redacted+`],"exported":"`+stamp+`","format":"1sec-export-v1","total":1}`), nil, cmdExport},
		{"legacy bulk alert CSV", "GET", "/api/v1/alerts?limit=1000", legacyAlertReply, "", legacyExportCSV, []string{"--format", "csv"}, cmdExport},
		{"legacy bulk alert SARIF", "GET", "/api/v1/alerts?limit=1000", legacyAlertReply, "", legacyGoldenJSON(t, sarif), []string{"--format", "sarif"}, cmdExport},
		// These use a fictional upstream, not the bundled POST-only server.
		{"legacy raw event JSON redaction", "GET", "/api/v1/events?limit=1000", legacyRawEvents, "", legacyGoldenJSON(t, legacyRedactedEvents), []string{"--type", "events", "--format", "json"}, cmdExport},
		{"legacy event CSV", "GET", "/api/v1/events?limit=1000", eventWrapped, "", legacyEventCSV, []string{"--type", "events", "--format", "csv"}, cmdExport},
		{"legacy wrapped event JSON", "GET", "/api/v1/events?limit=1000", eventWrapped, "", legacyGoldenJSON(t, `{"events":[{"id":"fixture-e","module":"test","severity":"INFO","source":"fixture","summary":"Done","timestamp":"2026-01-01T00:00:00Z","type":"ordinary"}],"exported":"`+stamp+`","format":"1sec-export-v1","total":1}`), []string{"--type", "events", "--format", "json"}, cmdExport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, calls := http.DefaultTransport, 0
			t.Cleanup(func() { http.DefaultTransport = old })
			http.DefaultTransport = releaseTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != tc.method || r.URL.Host != "127.0.0.1:65536" || r.URL.RequestURI() != tc.uri ||
					r.Header.Get("Authorization") != "Bearer "+legacyAuthMarker {
					return nil, fmt.Errorf("unexpected fixture request")
				}
				if r.Body != nil {
					defer r.Body.Close()
					body, err := io.ReadAll(r.Body)
					if err != nil || string(body) != tc.body || r.Header.Get("Content-Type") != "application/json" {
						return nil, fmt.Errorf("unexpected fixture body")
					}
				} else if tc.body != "" {
					return nil, fmt.Errorf("missing fixture body")
				}
				status := http.StatusOK
				if r.Method == http.MethodPost {
					status = http.StatusAccepted
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(tc.reply)), Header: make(http.Header)}, nil
			})
			args := append(append([]string{}, flags...), tc.args...)
			out := legacyStdout(t, func() { tc.run(args) })
			if strings.Contains(tc.want, stamp) {
				var meta struct {
					Exported string `json:"exported"`
				}
				if err := json.Unmarshal([]byte(out), &meta); err != nil {
					t.Fatal("invalid bulk JSON")
				}
				if _, err := time.Parse(time.RFC3339, meta.Exported); err != nil || !strings.HasSuffix(meta.Exported, "Z") {
					t.Fatal("export timestamp is not UTC RFC3339")
				}
				out = strings.Replace(out, `"exported": "`+meta.Exported+`"`, `"exported": "`+stamp+`"`, 1)
			}
			if calls != 1 || out != tc.want {
				t.Fatalf("legacy output differs: transport calls=%d, actual bytes=%d, expected bytes=%d", calls, len(out), len(tc.want))
			}
		})
	}
}

// Check the added protection and monitoring blocks independently, then
// compare the rest of each shell script with its original release digest.
func beforeMonitoringCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	patch, ok := map[string]struct{ entry, start, next, digest string }{
		"bash":       {" protect", "        dashboard)", "        correlator)", "65a2831523d147abbe413d8b6511be5d3823f0eda7a76f6b9225dd22eb7cd6cc"},
		"zsh":        {"        'protect:Plan local collection and gateway protection'\n", "                dashboard)", "                correlator)", "b92694c870ce7abfdbba33e9850b31e24d97f7df5778e9f7473087fd60e2061a"},
		"fish":       {"", "complete -c 1sec -n '__fish_use_subcommand' -a protect", "complete -c 1sec -n '__fish_use_subcommand' -a dashboard", "47a51f0c8d2f5137a443773149da27424858ee38ea2a88b8c78463821f8f0342"},
		"powershell": {"        'protect' = 'Plan local collection and gateway protection'\n", "            'dashboard' {", "            'correlator' {", "a56515bff2a5f8e9e4839eaa8f9c2d67786cde1750ae9d86103d916fae1e6dbe"},
	}[shell]
	if !ok {
		t.Fatal("missing completion control", shell)
	}
	before, rest, ok := strings.Cut(out, patch.start)
	block, after, found := strings.Cut(rest, patch.next)
	if !ok || !found || fmt.Sprintf("%x", sha256.Sum256([]byte(patch.start+block))) != patch.digest {
		t.Fatalf("%s: monitoring completion block differs from its control", shell)
	}
	out = before + patch.next + after
	if patch.entry != "" {
		if strings.Count(out, patch.entry) != 1 {
			t.Fatalf("%s: missing or duplicate protect command", shell)
		}
		out = strings.Replace(out, patch.entry, "", 1)
	}
	if shell == "zsh" {
		// Sourcing the generated script registers it. Autoloading executes it.
		const registration = `if (( $+compstate )); then
    _1sec "$@"
else
    compdef _1sec 1sec
fi`
		if strings.Count(out, registration) != 1 {
			t.Fatal("missing zsh completion registration")
		}
		out = strings.Replace(out, registration, `_1sec "$@"`, 1)
		out = strings.Replace(out, "# After compinit in ~/.zshrc:", "# Add to ~/.zshrc:", 1)
	}
	if shell == "powershell" {
		// A trailing space after a command should offer its flags.
		const condition = "if ($elements.Count -lt 2 -or ($elements.Count -eq 2 -and $wordToComplete)) {"
		if strings.Count(out, condition) != 1 {
			t.Fatal("missing PowerShell subcommand dispatch")
		}
		out = strings.Replace(out, condition, "if ($elements.Count -le 2) {", 1)
	}
	return out
}

// Six working commands were absent from every shell list. Each must be present
// exactly once; the remainder still has to match its original release digest.
func beforeCommandDiscovery(t *testing.T, shell, out string) string {
	t.Helper()
	entry := map[string]string{
		"bash":       " %[1]s",
		"zsh":        "        '%[1]s:%[2]s'\n",
		"fish":       "complete -c 1sec -n '__fish_use_subcommand' -a %[1]s -d '%[2]s'\n",
		"powershell": "        '%[1]s' = '%[2]s'\n",
	}[shell]
	if entry == "" {
		t.Fatal("missing command discovery control", shell)
	}
	// The assistant guide and "enforce undo" came with v0.6.8.
	out = withoutOnce(t, out, strings.ReplaceAll(strings.ReplaceAll(entry, "%[1]s", "agent"), "%[2]s", "Guide for an AI assistant"))
	out = withoutOnce(t, out, map[string]string{
		"bash":       " undo",
		"zsh":        " 'undo:Remove the block of an address'",
		"fish":       "complete -c 1sec -n '__fish_seen_subcommand_from enforce' -a undo -d 'Remove the block of an address'\n",
		"powershell": " 'undo',",
	}[shell])
	var added strings.Builder
	for _, command := range [][2]string{
		{"exposure", "Read reported inventory and advisory coverage"},
		{"enforce", "Manage automated threat response"},
		{"collect", "Start reference log collectors"},
		{"archive", "Manage the cold archive"},
		{"audit-collector", "Run a dedicated HTTPS audit receiver"},
		{"self-test", "Check module startup offline"},
	} {
		line := strings.ReplaceAll(entry, "%[1]s", command[0])
		added.WriteString(strings.ReplaceAll(line, "%[2]s", command[1]))
	}
	if strings.Count(out, added.String()) != 1 {
		t.Fatalf("%s: added commands differ from their control", shell)
	}
	out = strings.Replace(out, added.String(), "", 1)
	// The update command came with v0.6.8.
	return withoutOnce(t, out, strings.ReplaceAll(strings.ReplaceAll(entry, "%[1]s", "update"), "%[2]s", "See if a newer release is available"))
}

// withoutOnce removes one declared addition, which must appear exactly once.
func withoutOnce(t *testing.T, out, addition string) string {
	t.Helper()
	if strings.Count(out, addition) != 1 {
		t.Fatalf("declared addition must appear exactly once: %q", addition)
	}
	return strings.Replace(out, addition, "", 1)
}

func TestLegacyHelpAndCompletionOutput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	// Digests are from 133dc1d with NO_COLOR semantics except the clarified export help.
	// Allow only the declared command discovery, monitoring, console, setup, doctor and preset help changes.
	for _, tc := range []struct{ name, released, addition, oldPreset, newPreset string }{
		{"bash", "9509b4956a137b1f73f34e4b14d9d3614bb22c4357482fd9603c2d71224dd071", " console", "", ""},
		{"zsh", "bea6b402e4abc60eab536c15f670c5e338cc65ca28b9940fc2bf16264d03e66e", "        'console:Browse commands and themes offline'\n",
			"'preset:Apply preset'", "'preset:Preview or generate a new dry-run draft'"},
		{"fish", "9cfb1065abd02702dec65cabcedc4c80dba0c70d71d62e88ff5e642399e8064a", "complete -c 1sec -n '__fish_use_subcommand' -a console -d 'Offline command browser'\n",
			"-a preset -d 'Apply preset'\n", "-a preset -d 'Preview or generate a new dry-run draft'\n"},
		{"powershell", "6b3311e20ab34897c8455a54ade2ff0eca8e2f4bf45eaef108d9dcce146ab5fe", "        'console' = 'Offline command browser'\n", "", ""},
	} {
		out := legacyStdout(t, func() { cmdCompletions([]string{tc.name}) })
		out = beforeAICompletions(t, tc.name, out)
		out = beforeHostCompletions(t, tc.name, out)
		out = beforeOwnerCompletions(t, tc.name, out)
		out = beforeCheckReportCompletions(t, tc.name, out)
		out = beforeTechniqueCompletions(t, tc.name, out)
		out = beforeIdentityCompletions(t, tc.name, out)
		out = beforeAskCompletions(t, tc.name, out)
		out = beforeDeviceCompletions(t, tc.name, out)
		out = beforeDailyUseCompletions(t, tc.name, out)
		out = beforeReaderCompletions(t, tc.name, out)
		out = beforeAgentCompletions(t, tc.name, out)
		out = beforeV072Completions(t, tc.name, out)
		out = beforeV071Completions(t, tc.name, out)
		out = beforeCommandDiscovery(t, tc.name, out)
		out = beforeMonitoringCompletions(t, tc.name, out)
		if tc.name == "bash" {
			out = withoutOnce(t, out, "reviews ")
			out = withoutOnce(t, out, "--note ")
		}
		if strings.Count(out, tc.addition) != 1 {
			t.Errorf("%s completions must contain exactly one offline entry", tc.name)
			continue
		}
		out = strings.Replace(out, tc.addition, "", 1)
		var setupVerbs []string
		switch tc.name {
		case "bash":
			setupVerbs = []string{" setup doctor help"}
		case "zsh":
			setupVerbs = []string{"        'setup:Configure 1SEC'\n", "        'doctor:Check a local setup'\n"}
		case "fish":
			setupVerbs = []string{"complete -c 1sec -n '__fish_use_subcommand' -a setup -d 'Configure 1SEC'\n",
				"complete -c 1sec -n '__fish_use_subcommand' -a doctor -d 'Check a local setup'\n"}
		case "powershell":
			setupVerbs = []string{"        'setup' = 'Configure 1SEC'\n", "        'doctor' = 'Check a local setup'\n"}
		}
		for _, entry := range setupVerbs {
			if strings.Count(out, entry) != 1 {
				t.Errorf("%s completions must contain exactly one setup/doctor declaration: %q", tc.name, entry)
			}
			replacement := ""
			if tc.name == "bash" {
				replacement = " help"
			}
			out = strings.Replace(out, entry, replacement, 1)
		}
		if tc.oldPreset != "" {
			if strings.Count(out, tc.newPreset) != 1 || strings.Contains(out, tc.oldPreset) {
				t.Errorf("%s completions must contain exactly one updated preset hint and no obsolete hint", tc.name)
				continue
			}
			out = strings.Replace(out, tc.newPreset, tc.oldPreset, 1)
		}
		if fmt.Sprintf("%x", sha256.Sum256([]byte(out))) != tc.released {
			t.Errorf("%s completions changed beyond the declared exceptions", tc.name)
		}
	}
	for _, tc := range []struct{ name, released string }{
		{"alerts", "caab0d0b5cd206a7f9fc21e8832e053ed864e1e88d8bee07e0c8a09395d4524d"},
		{"events", "6875e330f9f15bcd986e0435f21de56847b5d65bcf63f501347b902d9b7f8199"},
		{"export", "9dca29cdf8d0876c7d9d2586a97d124b5ab455f827f448888ea1bd78db5edef6"},
		{"completions", "01f97a1eae538155ec9ba9c2a03e36e2cb5b4672f24299ce91cd7f5c77bdbad5"},
	} {
		out := legacyStdout(t, func() { cmdHelp(tc.name) })
		out = beforeDailyUseHelp(t, tc.name, out)
		if tc.name == "alerts" { // saved reviews
			out = withoutOnce(t, out, "  reviews               List saved reviews: verdict, reviewer, time and note\n")
			out = withoutOnce(t, out, "  --note <text>                 Reason saved with ack, resolve or false-positive (needs alerts.review_dir)\n")
			out = withoutOnce(t, out, "\nThe newest alerts of the last 30 days stay in the list after a restart.\n")
			out = withoutOnce(t, out, "  --no-clobber                  With --output: never replace an existing file\n")
			out = withoutOnce(t, out, "  people                Show who to look at first, from the open alerts of 7 days\n")
			out = withoutOnce(t, out, "  computers             Show which computer to look at first, in the same way\n")
			// Repeats as one row.
			out = withoutOnce(t, out, "  --group                       Show repeats as one alert with a count (the table always does)\n")
			out = withoutOnce(t, out, "  --same                        With ack, resolve or false-positive: also change the repeats of the alert\n")
			out = withoutOnce(t, out, "  1sec alerts resolve abc-123-def --same\n")
			// An opinion from the connected AI model.
			out = withoutOnce(t, out, "  explain <id>          Ask the AI model that you connected what an alert means (off by default)\n")
			out = withoutOnce(t, out, "  --show-prompt                 With explain: print exactly what would be sent, and send nothing\n")
			out = withoutOnce(t, out, "  1sec alerts explain abc-123-def --show-prompt\n")
			out = withoutOnce(t, out, "\nexplain needs modules.ai_analysis_engine.settings.alert_explain: a model and your consent.\n"+
				"The answer is an unchecked opinion. It changes no alert, blocks nothing and runs nothing.\n")
		}
		if tc.name == "export" { // the inventory and the plan
			out = withoutOnce(t, out, legacyStdout(t, func() { cryptoExportHelp(fmt.Printf, bold) }))
		}
		if fmt.Sprintf("%x", sha256.Sum256([]byte(out))) != tc.released {
			t.Errorf("%s help differs from its pinned control", tc.name)
		}
	}
}
