package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeepBaselineRoster(t *testing.T) {
	args := []string{"--compare", "--require", "keep-baseline"}
	reply := func(name string, enabled bool) string {
		return fmt.Sprintf(`{"total":1,"modules":[{"name":%q,"enabled":%t}]}`, name, enabled)
	}
	for i, m := range allModules {
		old := reply(m.Name, true)
		other := reply(allModules[(i+1)%len(allModules)].Name, true)
		if err := runModuleEvidence(args, strings.NewReader(old+old), io.Discard); err != nil {
			t.Fatal(m.Name, err)
		}
		for state, doc := range map[string]string{"Disabled": reply(m.Name, false), "Missing": other} {
			if msg := requireSaved(t, old+doc, args...); !strings.Contains(msg, m.Name+" ("+state+")") {
				t.Fatal(msg)
			}
		}
	}
	for _, old := range []string{pairEmpty, reply("PRIVATE", true), reply("cloud_posture", false)} {
		if msg := requireSaved(t, old+sampleModuleEvidence, args...); !strings.Contains(msg, "at least one enabled built-in") {
			t.Fatal(msg)
		}
	}
}

func TestKeepBaselineSections(t *testing.T) {
	const before = `{"total":1,"modules":[{"name":"api_fortress","enabled":true,"evidence":{"request_checks":{"PRIVATE":1}}}]}`
	const after = `{"total":1,"modules":[{"name":"api_fortress","enabled":true,"evidence":{"response_header_inputs":{"PRIVATE":1}}}]}`
	// Both replies contain one enabled module and one readable section.
	if err := runModuleEvidence([]string{"--compare"}, strings.NewReader(before+after), io.Discard); err != nil {
		t.Fatal(err)
	}
	const key = "api_fortress.request_checks"
	for _, args := range [][]string{
		{"--compare", "--require=keep-baseline", "--require", key},
		{"--require", key, "--require", "keep-baseline", "--compare", "--require", "keep-baseline"},
	} {
		msg := requireSaved(t, before+after, args...)
		if strings.Count(msg, key) != 1 || strings.Contains(msg, "response_header_inputs") {
			t.Fatal(msg)
		}
	}
	for id, keys := range evidenceSections {
		for _, key := range keys {
			doc := func(section string) string {
				return fmt.Sprintf(`{"total":1,"modules":[{"name":%q,"enabled":true,"evidence":{%q:%s}}]}`, id, key, section)
			}
			full, empty := doc(`{"PRIVATE":1}`), doc("{}")
			args := []string{"--compare", "--require", "keep-baseline"}
			if err := runModuleEvidence(args, strings.NewReader(empty+full), io.Discard); err != nil {
				t.Fatal(err)
			}
			if msg := requireSaved(t, full+empty, args...); !strings.Contains(msg, id+"."+key+" (empty)") {
				t.Fatal(msg)
			}
		}
	}
}

func TestKeepBaselineNumbers(t *testing.T) {
	args := []string{"--compare", "--gap-counts", "--require", "keep-baseline"}
	for _, kernel := range []bool{false, true} {
		fields, prefix := savedMonitorFields, savedMonitorPath
		if kernel {
			fields, prefix = savedKernelFields, savedKernelPath
		}
		for _, f := range fields {
			doc := func(value string) string {
				obj := fmt.Sprintf(`{%q:%s}`, f.Key, value)
				if kernel {
					obj = `{"kernel_events":` + obj + `}`
				}
				return savedSourceReply(obj)
			}
			start := "0"
			invalid := []string{"null", "-1", `"PRIVATE"`}
			if f.Key == "interval_seconds" {
				start = "1"
				invalid = append(invalid, "0", "61")
			}
			if err := runModuleEvidence(args, strings.NewReader(doc(start)+doc("60")), io.Discard); err != nil {
				t.Fatal(f.Key, err)
			}
			for _, value := range invalid {
				if msg := requireSaved(t, doc(start)+doc(value), args...); !strings.Contains(msg, prefix+f.Key+" (absent or invalid)") {
					t.Fatal(msg)
				}
			}
		}
	}
}

func TestKeepBaselineBoundaries(t *testing.T) {
	src := strings.NewReader(pairFirst)
	if err := runModuleEvidence([]string{"--require", "keep-baseline"}, src, io.Discard); err == nil || !strings.Contains(err.Error(), "requires --compare") || src.Len() != len(pairFirst) {
		t.Fatal("single reply should fail before reading", err)
	}
	args := []string{"--compare", "--require", "keep-baseline"}
	if msg := requireSaved(t, pairEmpty+pairFirst+"{}", args...); !strings.Contains(msg, "exactly two") {
		t.Fatal(msg)
	}
	if msg := requireSaved(t, pairFirst+pairFirst, append(args, "--require", "identity_monitor")...); !strings.Contains(msg, "identity_monitor (Missing)") {
		t.Fatal(msg)
	}
	path := filepath.Join(t.TempDir(), "never-written.html")
	msg := requireSaved(t, pairFirst+pairSecond, append(args, "--format", "html", "--output", path)...)
	for _, want := range []string{"api_fortress.request_checks (null)", "runtime_watcher (Missing)", "cloud_posture (Disabled)"} {
		if !strings.Contains(msg, want) {
			t.Fatal(msg)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed check wrote a file", err)
	}
	for _, format := range []string{"json", "html", "table"} {
		var plain, checked bytes.Buffer
		for _, output := range []struct {
			args []string
			dst  *bytes.Buffer
		}{{[]string{"--compare"}, &plain}, {args, &checked}} {
			if err := runModuleEvidence(append(output.args, "--format", format), strings.NewReader(pairFirst+pairFirst), output.dst); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(plain.Bytes(), checked.Bytes()) {
			t.Fatalf("successful check changed %s output", format)
		}
	}
}
