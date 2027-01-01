package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func requireSaved(t *testing.T, doc string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	err := runModuleEvidence(args, strings.NewReader(doc), &out)
	if err == nil || out.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("expected a private error without output, got %v (%d bytes)", err, out.Len())
	}
	return err.Error()
}

func TestRequiredRoster(t *testing.T) {
	// Keep the length fixed even when a built-in is missing. Supply every
	// other module in reverse order, without assuming it has a mapping.
	makeReply := func(change, mode string) string {
		rows := []string{}
		for _, m := range allModules {
			name, on := m.Name, true
			if name == change {
				if mode == "Missing" {
					name = "PRIVATE"
				} else {
					on = false
				}
			}
			rows = append(rows, fmt.Sprintf(`{"name":%q,"enabled":%t}`, name, on))
		}
		for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
			rows[i], rows[j] = rows[j], rows[i]
		}
		return fmt.Sprintf(`{"modules":[%s],"total":%d}`, strings.Join(rows, ","), len(rows))
	}
	all := makeReply("", "")
	args := []string{"--require", "all-enabled"}
	if err := runModuleEvidence(args, strings.NewReader(all), io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, m := range allModules {
		for _, why := range []string{"Missing", "Disabled"} {
			doc := makeReply(m.Name, why)
			for _, a := range [][]string{args, {"--require=" + m.Name}, {"--require", m.Name, "--require", "all-enabled", "--require", m.Name}} {
				msg := requireSaved(t, doc, a...)
				if strings.Count(msg, "\n") != 1 || !strings.Contains(msg, m.Name+" ("+why+")") {
					t.Fatal(msg)
				}
			}
			if err := runModuleEvidence([]string{"--compare", "--require", "all-enabled"}, strings.NewReader(doc+all), io.Discard); err != nil {
				t.Fatal(err)
			}
			msg := requireSaved(t, all+doc, "--compare", "--require", "all-enabled")
			if !strings.Contains(msg, "candidate reply") || !strings.Contains(msg, m.Name+" ("+why+")") {
				t.Fatal(msg)
			}
		}
	}
}

func TestRequiredSections(t *testing.T) {
	total := 0
	for _, m := range allModules {
		for _, key := range evidenceSections[m.Name] {
			total++
			path := m.Name + "." + key
			doc := func(enabled bool, section string) string {
				return fmt.Sprintf(`{"total":1,"modules":[{"name":%q,"enabled":%t,"evidence":{%q:%s}}]}`, m.Name, enabled, key, section)
			}
			args := []string{"--require", path}
			ok := doc(true, `{"PRIVATE":0}`)
			if err := runModuleEvidence(args, strings.NewReader(ok), io.Discard); err != nil {
				t.Fatal(path, err)
			}
			for reason, bad := range map[string]string{"Missing": pairEmpty, "Disabled": doc(false, `{"PRIVATE":0}`), "null": doc(true, "null"), "empty": doc(true, "{}"), "invalid": doc(true, "[]")} {
				msg := requireSaved(t, bad, args...)
				if !strings.Contains(msg, path+" ("+reason+")") {
					t.Fatalf("%s / %s: %s", path, reason, msg)
				}
			}
		}
	}
	if total != sectionTotal() || total < 21 {
		t.Fatal("unexpected section count", total)
	}
	// Section names shared by multiple modules must stay local to each.
	msg := requireSaved(t, sampleModuleEvidence, "--require", "api_fortress.enforcement_outcomes", "--require", "llm_firewall.enforcement_outcomes", "--require", "data_poisoning.dataset_lineage")
	if strings.Contains(msg, "api_fortress") || !strings.Contains(msg, "llm_firewall.enforcement_outcomes (Missing)") || !strings.Contains(msg, "data_poisoning.dataset_lineage (Disabled)") {
		t.Fatal(msg)
	}
}

func TestRequiredNumbers(t *testing.T) {
	const monitor = "runtime_watcher.process_monitor."
	for _, name := range strings.Fields("interval_seconds tracked observed_starts dropped_starts failed_polls unreadable command_line_unknown baseline kernel_events.forks kernel_events.execs kernel_events.exits kernel_events.loss_signals kernel_events.extra_polls") {
		args := []string{"--require", monitor + name}
		if err := runModuleEvidence(args, strings.NewReader(sampleModuleEvidence), io.Discard); err != nil {
			t.Fatal(name, err)
		}
		msg := requireSaved(t, savedSourceReply(`{"PRIVATE":0}`), args...)
		if !strings.Contains(msg, monitor+name+" (absent or invalid)") {
			t.Fatal(msg)
		}
	}
	const key = monitor + "failed_polls"
	for _, value := range []string{"null", "-1", "1.5", "18446744073709551616", `"0"`, "true"} {
		msg := requireSaved(t, savedSourceReply(`{"failed_polls":`+value+`}`), "--require", key)
		if !strings.Contains(msg, key+" (absent or invalid)") {
			t.Fatal(msg)
		}
	}
	requireSaved(t, savedSourceReply(`{"interval_seconds":0}`), "--require", monitor+"interval_seconds")
	for _, value := range []string{"0", "18446744073709551615"} {
		if err := runModuleEvidence([]string{"--require", key}, strings.NewReader(savedSourceReply(`{"failed_polls":`+value+`}`)), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRequiredCandidate(t *testing.T) {
	const field = "runtime_watcher.process_monitor.failed_polls"
	for _, format := range []string{"json", "html", "table"} {
		for _, pair := range []bool{false, true} {
			doc := sampleModuleEvidence
			args := []string{"--format", format}
			if pair {
				doc = pairEmpty + doc
				args = append(args, "--compare", "--gap-counts")
			}
			var a, b bytes.Buffer
			if err := runModuleEvidence(args, strings.NewReader(doc), &a); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--require", field, "--require", "cloud_posture", "--require", "api_fortress.request_checks")
			if err := runModuleEvidence(args, strings.NewReader(doc), &b); err != nil || a.Len() == 0 || !bytes.Equal(a.Bytes(), b.Bytes()) {
				t.Fatalf("changed %s report: %v", format, err)
			}
			if err := runModuleEvidence(args, strings.NewReader(doc), brokenEvidenceWriter{}); err == nil {
				t.Fatal("lost writer error")
			}
		}
	}
	withZero := savedSourceReply(`{"failed_polls":0}`)
	noCount := savedSourceReply(`{"observed_starts":0}`)
	for _, pair := range []string{withZero + noCount, noCount + noCount} {
		msg := requireSaved(t, pair, "--compare", "--require", field)
		if !strings.Contains(msg, "candidate reply") || !strings.Contains(msg, field) {
			t.Fatal(msg)
		}
	}
	if msg := requireSaved(t, withZero+noCount+"{}", "--compare", "--require", field); !strings.Contains(msg, "exactly two") {
		t.Fatal("unchecked trailing input", msg)
	}
}

func TestRequiredEvidenceErrors(t *testing.T) {
	for _, key := range []string{"", "PRIVATE", "all", "ALL-ENABLED", " api_fortress", "API_FORTRESS", "runtime_watcher.", "cloud_posture.process_monitor", "runtime_watcher.process_monitor.PRIVATE", "runtime_watcher.process_monitor.state", "runtime_watcher.process_monitor.loss_signals", "api_fortress.*"} {
		src := strings.NewReader(sampleModuleEvidence)
		var out bytes.Buffer
		err := runModuleEvidence([]string{"--require", key}, src, &out)
		if err == nil || strings.Contains(err.Error(), "PRIVATE") || src.Len() != len(sampleModuleEvidence) || out.Len() != 0 {
			t.Fatal("invalid requirement consumed input or disclosed a key", err)
		}
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "result.json")
	args := []string{"--compare", "--require", "cloud_posture", "--output", dst, "--json"}
	requireSaved(t, pairFirst+pairSecond, args...)
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed check created a file", err)
	}
	if err := runModuleEvidence(args, strings.NewReader(pairSecond+pairFirst), io.Discard); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(dst)
	if err != nil || len(before) == 0 {
		t.Fatal("missing output", err)
	}
	requireSaved(t, pairFirst+pairSecond, args...)
	after, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatal("existing file changed", err)
	}
}

func TestSavedMetricOwnership(t *testing.T) {
	// Parse alternating replies concurrently, then check the first reply
	// again. A missing field must never inherit an earlier number.
	for _, name := range []string{"first", "second", "third"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			read := func(doc string) moduleEvidenceReport {
				r, err := readModuleEvidence(strings.NewReader(doc))
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			full := read(sampleModuleEvidence)
			empty := read(pairEmpty)
			other := read(sampleModuleEvidence)
			for _, group := range [][3]evidenceSource{{full.Monitor, empty.Monitor, other.Monitor}, {full.Kernel, empty.Kernel, other.Kernel}} {
				for i, m := range group[0].Metrics {
					next := group[2].Metrics[i]
					if m.Value == nil || group[1].Metrics[i].Value != nil || next.Value == nil || m.Value == next.Value || *m.Value != *next.Value {
						t.Fatalf("shared or missing value for %s", m.Key)
					}
				}
			}
		})
	}
}

func TestRequiredKeysRespectModuleState(t *testing.T) {
	const field = "runtime_watcher.process_monitor.failed_polls"
	disabled := strings.Replace(sampleModuleEvidence, `"name":"runtime_watcher","enabled":true`, `"name":"runtime_watcher","enabled":false`, 1)
	for _, doc := range []string{pairEmpty, disabled, savedSourceReply("null")} {
		msg := requireSaved(t, doc, "--require", field)
		if !strings.Contains(msg, field) {
			t.Fatal(msg)
		}
	}
	// Multiple missing requirements are reported in catalog order.
	a, b := "network_guardian.segment_coverage", "api_fortress.request_checks"
	x := requireSaved(t, pairEmpty, "--require", a, "--require", b)
	y := requireSaved(t, pairEmpty, "--require", b, "--require", a, "--require", a)
	if x != y || !strings.Contains(x, a) || !strings.Contains(x, b) {
		t.Fatal(x, y)
	}
}

func TestRequiredAllSections(t *testing.T) {
	// A section can be absent from both saved replies. A check for losses
	// alone cannot tell that a required section was never there.
	reply := func(omit string, includeUnmapped bool) string {
		var rows []string
		for _, m := range allModules {
			keys := evidenceSections[m.Name]
			if !includeUnmapped && len(keys) == 0 {
				continue
			}
			var fields []string
			for _, key := range keys {
				if m.Name+"."+key != omit {
					fields = append(fields, fmt.Sprintf(`%q:{"PRIVATE":0}`, key))
				}
			}
			rows = append(rows, fmt.Sprintf(`{"name":%q,"enabled":true,"evidence":{%s}}`, m.Name, strings.Join(fields, ",")))
		}
		return fmt.Sprintf(`{"total":%d,"modules":[%s]}`, len(rows), strings.Join(rows, ","))
	}
	check := func(doc string, args ...string) {
		t.Helper()
		if err := runModuleEvidence(args, strings.NewReader(doc), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	full, mapped := reply("", true), reply("", false)
	both := []string{"--require", "all-enabled", "--require", "all-sections"}
	check(full, both...)
	check(mapped, "--require=all-sections")
	msg := requireSaved(t, mapped, both...)
	for _, id := range []string{"cloud_posture", "ai_analysis_engine"} {
		if !strings.Contains(msg, id+" (Missing)") {
			t.Fatal(msg)
		}
	}
	if strings.Count(msg, "\n") != 2 {
		t.Fatal(msg)
	}
	if len(evidenceSections) != 14 {
		t.Fatal("update mapped module count in help")
	}
	for id, keys := range evidenceSections {
		for _, key := range keys {
			path := id + "." + key
			gap := reply(path, true)
			on := fmt.Sprintf(`"name":%q,"enabled":true`, id)
			disabled := strings.Replace(full, on, strings.Replace(on, "true", "false", 1), 1)
			if msg := requireSaved(t, disabled, "--require", "all-sections"); !strings.Contains(msg, path+" (Disabled)") {
				t.Fatal(path, msg)
			}
			check(gap+gap, "--compare", "--require", "keep-baseline", "--require", "all-enabled")
			check(gap+full, "--compare", "--require", "all-sections")
			for _, msg := range []string{
				requireSaved(t, gap, both...),
				requireSaved(t, gap+gap, "--compare", "--require", "keep-baseline", "--require", "all-sections", "--require", path),
				requireSaved(t, full+gap, "--compare", "--require=all-sections", "--require=all-sections"),
			} {
				if strings.Count(msg, "\n") != 1 || !strings.Contains(msg, path+" (absent)") {
					t.Fatal(path, msg)
				}
			}
		}
	}
	msg = requireSaved(t, full, "--require", "all-sections", "--require", "runtime_watcher.process_monitor.failed_polls")
	if !strings.Contains(msg, "failed_polls (absent or invalid)") {
		t.Fatal(msg)
	}
}
