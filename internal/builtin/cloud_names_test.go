package builtin

import (
	"bufio"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/rs/zerolog"
)

// nameMark is put in front of the text in every field of the events below that is
// not in plain_fields.txt. If a request to a cloud model holds it anywhere, the
// name of a person, computer, account or resource was about to leave.
const nameMark = "zq7"

func markNames(value any) any {
	switch v := value.(type) {
	case string:
		if len(v) < 2 || strings.ContainsAny(v[:1], `/\`) || strings.Contains(v, "://") || strings.Contains(v, nameMark) {
			return v
		}
		if before, after, ok := strings.Cut(v, `\`); ok {
			return before + `\` + nameMark + after
		}
		return nameMark + v
	case []any:
		for i := range v {
			v[i] = markNames(v[i])
		}
	}
	return value
}

// nameStory makes alerts for the test below.
type nameStory struct {
	module   string
	settings fields
	files    map[string]string // for settings that name a file in {dir}
	keep     []string          // name fields that the check needs as they are
	steps    func(send func(core.SecurityEvent))
	kind     string // the alert that it must raise, or ""
}

func parsedEvent(t *testing.T, text string) (e core.SecurityEvent) {
	t.Helper()
	if err := json.Unmarshal([]byte(text), &e); err != nil {
		t.Fatal(err, text)
	}
	return e
}

func nameStories(t *testing.T) map[string]nameStory {
	stories := map[string]nameStory{}
	for i, tc := range alertCases {
		stories[fmt.Sprint("case ", i)] = nameStory{module: tc.module, settings: tc.settings, steps: func(send func(core.SecurityEvent)) {
			for round := range tc.n {
				for _, text := range tc.before {
					send(parsedEvent(t, strings.ReplaceAll(text, "#", fmt.Sprint(round))))
				}
				time.Sleep(tc.every)
			}
			time.Sleep(tc.wait)
			for round := range max(tc.times, 1) {
				send(parsedEvent(t, strings.ReplaceAll(tc.last, "#", fmt.Sprint(round))))
			}
		}}
	}
	for i, a := range attackDay {
		stories[fmt.Sprint("attack ", i)] = nameStory{steps: func(send func(core.SecurityEvent)) {
			for i := range max(1, a.n) {
				for _, e := range a.make(i) {
					send(e)
				}
				time.Sleep(a.gap)
			}
		}}
	}
	lines := func(file string, use func(n int, line []byte)) {
		f, err := os.Open("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		scan := bufio.NewScanner(f)
		scan.Buffer(nil, 1<<20)
		for n := 1; scan.Scan(); n++ {
			use(n, slices.Clone(scan.Bytes()))
		}
	}
	for _, file := range []string{"samples.jsonl", "samples2.jsonl", "samples3.jsonl", "samples4.jsonl", "samples5.jsonl"} {
		lines(file, func(n int, line []byte) {
			var item struct {
				Steps []struct {
					After  float64 `json:"after_s"`
					Repeat int
					Every  float64 `json:"every_s"`
					Event  json.RawMessage
				}
			}
			if err := json.Unmarshal(line, &item); err != nil {
				t.Fatal(err)
			}
			stories[fmt.Sprint(file, " ", n)] = nameStory{steps: func(send func(core.SecurityEvent)) {
				time.Sleep(25 * time.Hour)
				for _, s := range item.Steps {
					time.Sleep(time.Duration(s.After * float64(time.Second)))
					for i := range max(1, s.Repeat) {
						send(parsedEvent(t, strings.ReplaceAll(string(s.Event), "{i}", fmt.Sprint(i))))
						time.Sleep(time.Duration(s.Every * float64(time.Second)))
					}
				}
			}}
		})
	}
	lines("names.jsonl", func(n int, line []byte) {
		var item struct {
			Kind, Module string
			Settings     fields
			Files        map[string]string
			Keep         []string
			Times        int
			Every        float64 // seconds after each event, 1 if not given
			Events       []json.RawMessage
		}
		if err := json.Unmarshal(line, &item); err != nil {
			t.Fatal(err)
		}
		stories[fmt.Sprint("names.jsonl ", n, " ", item.Kind)] = nameStory{module: item.Module, settings: item.Settings, files: item.Files, keep: item.Keep, kind: item.Kind, steps: func(send func(core.SecurityEvent)) {
			for i := range max(1, item.Times) {
				for _, e := range item.Events {
					// A complete key in the file would stop every push of this repository.
					key := "sk-" + "proj-" + strings.Repeat("Ab3dEf6h", 5)
					send(parsedEvent(t, strings.NewReplacer("{i}", fmt.Sprint(i), "{key}", key).Replace(string(e))))
					time.Sleep(time.Duration(max(1, item.Every) * float64(time.Second)))
				}
			}
		}}
	})
	return stories
}

// play runs a story through the modules and gives its alerts.
func (s nameStory) play(t *testing.T, check func(*core.AlertPipeline, *core.Alert)) {
	dir := filepath.ToSlash(t.TempDir())
	for name, content := range s.files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 200)
		var mods []core.Module
		for _, m := range New() {
			if s.module != "" && m.Name() != s.module {
				continue
			}
			settings := fields{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}
			for k, v := range s.settings {
				if text, _ := json.Marshal(v); strings.Contains(string(text), "{dir}") {
					_ = json.Unmarshal([]byte(strings.ReplaceAll(string(text), "{dir}", dir)), &v)
				}
				settings[k] = v
			}
			cfg := &core.Config{Modules: map[string]core.ModuleConfig{m.Name(): {Enabled: true, Settings: settings}}}
			if err := m.Start(t.Context(), nil, pipeline, cfg); err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			mods = append(mods, m)
		}
		if len(mods) == 0 {
			t.Fatalf("no module is called %q", s.module)
		}
		n := 0
		s.steps(func(e core.SecurityEvent) {
			n++
			e.ID, e.Timestamp = fmt.Sprintf("e%d", n), time.Now()
			if e.Source == "" {
				e.Source = "collector"
			}
			for field, value := range e.Details {
				if (core.NameKind(field) != "" || !plainFields[field]) && !slices.Contains(s.keep, field) {
					e.Details[field] = markNames(value)
				}
			}
			for _, m := range mods {
				if types := m.EventTypes(); types == nil || slices.Contains(types, e.Type) {
					_ = m.HandleEvent(&e)
				}
			}
		})
		synctest.Wait()
		for _, a := range pipeline.GetAlerts(core.SeverityInfo, 200) {
			check(pipeline, a)
		}
	})
}

func cloudExplainer(t *testing.T) *aiengine.AlertExplainer {
	engine := aiengine.New()
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{"ai_analysis_engine": {Enabled: true, Settings: fields{"alert_explain": fields{
		"confirm_alert_details_shared_cloud": true, "direct": fields{"provider": "anthropic", "model": "claude-haiku-5-5", "approved_total_attempts": 5, "confirm_retention_and_price_reviewed": true}}}}}}
	if err := engine.Start(t.Context(), nil, core.NewAlertPipeline(zerolog.Nop(), 10), cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Stop() })
	return engine.Explainer()
}

// Names as they stood in requests before they were taken from the fields.
func TestCloudRequestHidesNamesInSentences(t *testing.T) {
	explainer := cloudExplainer(t)
	windows := func(kind string, details fields) core.SecurityEvent {
		details["reported_by"], details["windows_event_id"], details["host_id"] = "windows", "1", "PC1.example.test"
		return core.SecurityEvent{Type: kind, Source: "collector:windows", ObservationOnly: true, Details: details}
	}
	for kind, events := range map[string][]core.SecurityEvent{
		"windows_task":     {windows("scheduled_task", fields{"name": `\Payroll`, "action": "created", "command": `\\FILESRV7\jobs\a.exe`, "user": `CORP\kimlarsen`})},
		"accounts_locked":  {windows("account_change", fields{"account": "erikf", "action": "locked", "caller_computer": "RECEPTIONPC"})},
		"account_weakened": {windows("account_change", fields{"account": "erikf", "user": "kimlarsen", "weakened": "its password never expires"})},
	} {
		found := false
		nameStory{module: "runtime_watcher", keep: []string{"name", "user", "account", "caller_computer", "host_id"}, steps: func(send func(core.SecurityEvent)) {
			if kind == "accounts_locked" {
				for i := range 4 {
					send(windows("account_change", fields{"account": fmt.Sprint("other", i), "action": "locked"}))
				}
			}
			for _, e := range events {
				send(e)
			}
		}}.play(t, func(pipeline *core.AlertPipeline, a *core.Alert) {
			if a.Type != kind {
				return
			}
			found = true
			request := strings.ToLower(explainer.Explain(t.Context(), pipeline, a, true).Request)
			for _, name := range []string{"kimlarsen", "erikf", "receptionpc", "filesrv7"} {
				if strings.Contains(request, name) {
					t.Errorf("%s: %s would be sent: %s", kind, name, a.Description)
				}
			}
			if !strings.Contains(request, "user_1") {
				t.Errorf("%s: no placeholder stands for the name", kind)
			}
		})
		if !found {
			t.Errorf("no alert of the kind %s", kind)
		}
	}
}

func TestCloudRequestHoldsNoNames(t *testing.T) {
	explainer := cloudExplainer(t)
	var mu sync.Mutex
	raised, marked := map[string]bool{}, 0
	t.Run("stories", func(t *testing.T) {
		for name, story := range nameStories(t) {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				done := map[string]bool{}
				story.play(t, func(pipeline *core.AlertPipeline, a *core.Alert) {
					if done[a.Type] {
						return
					}
					done[a.Type] = true
					out := explainer.Explain(t.Context(), pipeline, a, true)
					if out.Request == "" {
						t.Errorf("%s: no request: %s", a.Type, out.Reason)
					}
					low := strings.ToLower(out.Request)
					if at := strings.Index(low, nameMark); at >= 0 {
						t.Errorf("a name in an alert of the kind %s would be sent: %q", a.Type, low[max(0, at-120):min(len(low), at+60)])
					}
					original, _ := json.Marshal(a)
					mu.Lock()
					defer mu.Unlock()
					raised[a.Type] = true
					if strings.Contains(strings.ToLower(string(original)), nameMark) {
						marked++
					}
				})
				if story.kind != "" && !done[story.kind] {
					t.Errorf("the events do not raise %s", story.kind)
				}
			})
		}
	})
	if marked < 300 {
		t.Errorf("only %d alerts held a marked name, so the stories test too little", marked)
	}
	var missing []string
	for kind, place := range kindsInCode(t) {
		if !raised[kind] && !slices.Contains(kindsWithoutStory, kind) {
			missing = append(missing, kind+" ("+place+")")
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		t.Errorf(howToAddKinds, len(missing), strings.Join(missing, "\n"))
	}
	for _, kind := range kindsWithoutStory {
		if raised[kind] {
			t.Errorf("a story raises %s, so take it off the list of those without one", kind)
		}
	}
	t.Logf("%d kinds of alert, %d alerts with a marked name", len(raised), marked)
}

const howToAddKinds = `no event here raises these %d kinds of alert, so nobody checked that their names stay out of a request to a cloud model:
%s

Add one line for each to internal/builtin/testdata/names.jsonl, with events that raise it and every name that its text can hold:
{"kind": "the_kind", "module": "name_of_the_module", "events": [{"type": "the_event_type", "source_ip": "203.0.113.9", "details": {"user": "ana", "host_id": "PC1"}}]}
Optional: "settings" of the module, "files" to write (their folder is {dir} in the settings), "times" to repeat the events ({i} is the round, {key} a made-up API key), "every" for the seconds after each event.
The test puts the mark zq7 in front of the text in every field that is not in plain_fields.txt. Write it yourself before a name in settings, files or a summary.
If this test then says that a name would be sent: add the field to nameKinds in internal/core/alert_names.go, or call event.WithNames where the module takes a name from its memory.
Only if no event can raise the kind here: add it to kindsWithoutStory in this file, after you checked its text by hand.`

// kindsWithoutStory are the kinds that no event in this test raises: those that
// need signed files, other settings, a request to the chat check or a sensor of
// this computer, and those whose text names nobody. Their names take the same way, through
// core.NewDerivedEvent and core.NewAlert.
var kindsWithoutStory = strings.Fields(`
	build_inventory_difference dataset_lineage_broken dataset_lineage_fork dataset_lineage_mismatch dataset_lineage_rollback
	dataset_lineage_signature_invalid dataset_lineage_unverifiable dataset_planned_revision dataset_signed_revision device_advisory_match
	k8s_system_certificate malicious_file_upload model_artifact_structure model_file_review provenance_policy_mismatch provenance_signature_invalid
	provenance_unverifiable ptr_spoofing threat_feed_match look_alike_registered mail_record_weaker

	container_cluster_access container_raw_network file_integrity_violation known_files_unread known_malicious_file path_climb process_attach realtime_fileless_lpe
	realtime_transient_exec removable_storage_connected sensitive_file_read service_account_shell watched_folder_away
	encrypted_with_tool files_erased hidden_process kernel_module_loaded kernel_program_loaded process_memory_write root_without_known_way watch_record_changed

	abnormal_payload_size account_lifecycle_state asi_markdown_poisoning cbom_certificates_expiring cbom_reload_failed cbom_summary
	device_list_problem llm_usage_limit_reached threat_feed_download_failed
	llm_harm_suspected llm_topic_suspected llm_answer_not_supported llm_personal_data_suspected
	content_credentials_malformed content_credentials_tampered content_credentials_trusted content_credentials_unsupported content_credentials_untrusted
	csaf_advisories_unusable service_account_memory_state deepfake_audio dynamic_ip_block error_rate_spike input_partly_checked jwt_algorithm_confusion jwt_claims_invalid
	jwt_signature_invalid lateral_movement lockout_violation protocol_flood response_size_anomaly threat_feed_reload_failed unknown_key_exchange`)

// kindsInCode finds the alert kinds in the code of the modules: what stands in
// the place of a parameter or field that is called alertType.
func kindsInCode(t *testing.T) map[string]string {
	kinds := map[string]string{}
	dirs, err := filepath.Glob("../modules/*")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		set := token.NewFileSet()
		var files []*ast.File
		names, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(set, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
		used := map[string]int{}
		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					used[lit.Value]++
				}
				return true
			})
		}
		text := func(e ast.Expr) {
			if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if kind, _ := strconv.Unquote(lit.Value); kind != "" {
					at := set.Position(lit.Pos())
					kinds[kind] = filepath.Base(at.Filename) + ":" + strconv.Itoa(at.Line)
				}
			}
		}
		advice := func(e ast.Expr) { // advice for a kind that is nowhere else belongs to no alert
			if lit, ok := e.(*ast.BasicLit); ok && used[lit.Value] > 1 {
				text(lit)
			}
		}
		place := map[string]int{"NewDerivedEvent": 2} // function -> which argument is the kind
		for _, file := range files {
			for _, d := range file.Decls {
				if f, ok := d.(*ast.FuncDecl); ok {
					n := 0
					for _, p := range f.Type.Params.List {
						for _, name := range p.Names {
							if name.Name == "alertType" {
								place[f.Name.Name] = n
							}
							n++
						}
					}
				}
			}
		}
		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					name := ""
					switch f := n.Fun.(type) {
					case *ast.Ident:
						name = f.Name
					case *ast.SelectorExpr:
						name = f.Sel.Name
					}
					if i, ok := place[name]; ok && i < len(n.Args) {
						text(n.Args[i])
					}
				case *ast.KeyValueExpr:
					if key, ok := n.Key.(*ast.Ident); ok && strings.EqualFold(key.Name, "alertType") {
						text(n.Value)
					}
				case *ast.ValueSpec:
					if len(n.Names) == 1 && n.Names[0].Name == "ownAdvice" && len(n.Values) == 1 {
						if table, ok := n.Values[0].(*ast.CompositeLit); ok {
							for _, e := range table.Elts {
								advice(e.(*ast.KeyValueExpr).Key)
							}
						}
					}
				case *ast.AssignStmt:
					for i, left := range n.Lhs {
						if name, ok := left.(*ast.Ident); ok && name.Name == "alertType" && len(n.Rhs) == len(n.Lhs) {
							text(n.Rhs[i])
						}
					}
				case *ast.SwitchStmt:
					if tag, ok := n.Tag.(*ast.Ident); ok && tag.Name == "alertType" {
						for _, c := range n.Body.List {
							for _, e := range c.(*ast.CaseClause).List {
								advice(e)
							}
						}
					}
				}
				return true
			})
		}
	}
	if len(kinds) < 400 {
		t.Fatalf("found only %d kinds of alert in the code", len(kinds))
	}
	return kinds
}
