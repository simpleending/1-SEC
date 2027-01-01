package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func renderSavedSections(t *testing.T, doc, format string) string {
	t.Helper()
	r, err := readModuleEvidence(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.write(&out, format); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "PRIVATE") {
		t.Fatalf("unrecognized input reached %s", format)
	}
	return out.String()
}

func TestModuleEvidenceSectionHelp(t *testing.T) {
	var text strings.Builder
	plain := func(s string) string { return s }
	if !renderCommandHelp("modules", func(format string, args ...any) (int, error) {
		return fmt.Fprintf(&text, format, args...)
	}, plain, plain) {
		t.Fatal("no module help")
	}
	for _, want := range []string{"1sec modules evidence", "/api/v1/modules", "filter to modules with gaps", "1sec modules evidence --compare", "baseline first", "compare reported states", "field availability", "--gap-counts", "--require <key>", "all-enabled", "all-sections", "--require keep-baseline", "api_fortress.request_checks", "reply or candidate"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("missing help for %q", want)
		}
	}
}

func TestModuleEvidenceNoProcessSection(t *testing.T) {
	const saved = `{"total":1,"modules":[{"name":"runtime_watcher","enabled":true,"evidence":{"file_integrity":{"PRIVATE":1}}}]}`
	for _, mode := range []string{"html", "table"} {
		out := renderSavedSections(t, saved, mode)
		if !strings.Contains(out, "No readable process monitor section.") || !strings.Contains(out, "1 of 2 mapped sections readable") || strings.Contains(out, "Observed starts") {
			t.Errorf("misleading process breakdown in %s", mode)
		}
	}
}

func TestModuleEvidenceSectionShapes(t *testing.T) {
	for _, tc := range []struct{ name, field, reason string }{
		{"omitted", "", "absent"},
		{"null parent", `,"evidence":null`, "absent"},
		{"empty parent", `,"evidence":{}`, "absent"},
		{"invalid parent", `,"evidence":"PRIVATE"`, "invalid_parent"},
		{"null", `,"evidence":{"canaries":null}`, "null"},
		{"empty", `,"evidence":{"canaries":{}}`, "empty"},
		{"array", `,"evidence":{"canaries":["PRIVATE"]}`, "invalid"},
		{"number", `,"evidence":{"canaries":0}`, "invalid"},
		{"unrecognized", `,"evidence":{"PRIVATE":true}`, "absent"},
		{"nonempty", `,"evidence":{"canaries":{"PRIVATE":0}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"total":1,"modules":[{"name":"ransomware","enabled":true` + tc.field + `}]}`
			var r moduleEvidenceReport
			if err := json.Unmarshal([]byte(renderSavedSections(t, doc, "json")), &r); err != nil {
				t.Fatal(err)
			}
			for _, row := range r.Modules {
				if row.Gaps == nil || row.Sections == nil {
					t.Fatal("expected lists", row)
				}
				if row.Name != "ransomware" {
					if len(row.Gaps) > 0 || len(row.Sections) > 0 {
						t.Fatal(row)
					}
					continue
				}
				if tc.reason == "" {
					if r.Summary != (evidenceSummary{1, 1, 0}) || len(row.Gaps) != 0 || !slices.Equal(row.Sections, []string{"canaries"}) || row.DisplayStatus() != "Present" {
						t.Fatal(r.Summary, row)
					}
				} else if r.Summary != (evidenceSummary{0, 1, 1}) || !slices.Equal(row.Gaps, []evidenceGap{{"canaries", tc.reason}}) || row.DisplayStatus() != "No details" {
					t.Fatal(r.Summary, row)
				}
			}
		})
	}
}

func sectionTotal() (n int) {
	for _, keys := range evidenceSections {
		n += len(keys)
	}
	return n
}

// Remove each of the mappings in turn. Shared section names on other
// modules should remain readable, regardless of the input order.
func TestModuleEvidenceSectionRoster(t *testing.T) {
	type entry struct {
		Name     string         `json:"name"`
		Enabled  bool           `json:"enabled"`
		Evidence map[string]any `json:"evidence"`
	}
	var modules []entry
	for _, m := range allModules {
		e := entry{m.Name, true, map[string]any{}}
		for _, k := range evidenceSections[m.Name] {
			e.Evidence[k] = map[string]any{"PRIVATE": 0}
		}
		modules = append(modules, e)
	}
	slices.Reverse(modules)
	read := func(t *testing.T) moduleEvidenceReport {
		t.Helper()
		data, err := json.Marshal(map[string]any{"total": len(modules), "modules": modules})
		if err != nil {
			t.Fatal(err)
		}
		r, err := readModuleEvidence(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	full := read(t)
	if full.Received != 16 || full.WithDetails != 14 || full.Summary != (evidenceSummary{sectionTotal(), sectionTotal(), 0}) {
		t.Fatal(full.Summary)
	}
	for _, m := range modules {
		for _, key := range evidenceSections[m.Name] {
			t.Run(m.Name+"/"+key, func(t *testing.T) {
				saved := m.Evidence[key]
				delete(m.Evidence, key)
				defer func() { m.Evidence[key] = saved }()
				r := read(t)
				if r.Summary != (evidenceSummary{sectionTotal() - 1, sectionTotal(), 1}) {
					t.Fatal(r.Summary)
				}
				for i, row := range r.Modules {
					if row.Name != m.Name {
						if len(row.Gaps) > 0 || !slices.Equal(row.Sections, full.Modules[i].Sections) {
							t.Fatal(row)
						}
						continue
					}
					want := "No details"
					if len(full.Modules[i].Sections) > 1 {
						want = "Partial"
					}
					if row.DisplayStatus() != want || !slices.Equal(row.Gaps, []evidenceGap{{key, "absent"}}) {
						t.Fatal(row)
					}
				}
			})
		}
	}
}

func TestModuleEvidencePartialReply(t *testing.T) {
	for _, tc := range []struct {
		format string
		want   []string
	}{
		{"table", []string{"4 of 7 mapped sections readable", "Partial", "response_header_inputs (empty)", "threat_intelligence (invalid)", "segment_coverage (absent)"}},
		{"html", []string{"4 of 7 mapped sections readable", "Partial", "response header inputs (empty)", "threat intelligence (invalid)", "segment coverage (absent)", "Gaps only (2)"}},
		{"json", []string{`"section_summary":{"readable":4,"total":7,"modules_with_gaps":2}`, `"section_gaps":[{"key":"response_header_inputs","reason":"empty"}]`, `"sections":["request_checks","enforcement_outcomes"]`}},
	} {
		out := renderSavedSections(t, sampleModuleEvidence, tc.format)
		for _, part := range tc.want {
			if !strings.Contains(out, part) {
				t.Errorf("%s missing %q", tc.format, part)
			}
		}
		for _, part := range []string{"dataset_lineage", "dataset lineage", "session_state", "session state"} {
			if strings.Contains(out, part) {
				t.Errorf("%s counted disabled or missing section %q", tc.format, part)
			}
		}
	}
}

func TestModuleEvidenceMissingAndDisabled(t *testing.T) {
	for _, tc := range []struct{ doc, want string }{
		{`{"total":0,"modules":[]}`, "Runtime Watcher is missing from this reply."},
		{`{"total":1,"modules":[{"name":"runtime_watcher","enabled":false,"evidence":{"process_monitor":{"state":"observed","tracked":98765}}}]}`,
			"Runtime Watcher is disabled in this reply."},
		{`{"total":1,"modules":[{"name":"cloud_posture","enabled":true,"evidence":{"PRIVATE":{}}}]}`,
			"Runtime Watcher is missing from this reply."},
	} {
		for _, format := range []string{"table", "html"} {
			out := renderSavedSections(t, tc.doc, format)
			if !strings.Contains(out, tc.want) || !strings.Contains(out, "No enabled built-ins with mapped sections.") {
				t.Errorf("%s missing context for %s", format, tc.want)
			}
			for _, part := range []string{"98765", "0 of 0 mapped", "Gaps only", "<dd", "Loss signals", "Observed starts"} {
				if strings.Contains(out, part) {
					t.Errorf("%s unexpectedly showed %q for %s", format, part, tc.want)
				}
			}
		}
	}
}
