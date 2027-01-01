package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const pairEmpty = `{"total":0,"modules":[]}`
const pairFirst = `{"total":5,"modules":[
 {"name":"api_fortress","enabled":true,"evidence":{"request_checks":{"PRIVATE":1},"response_header_inputs":null,"enforcement_outcomes":{}}},
 {"name":"runtime_watcher","enabled":true,"evidence":{"file_integrity":{"PRIVATE":0}}},
 {"name":"cloud_posture","enabled":true},
 {"name":"network_guardian","enabled":false},
 {"name":"PRIVATE_MODULE","enabled":true}
]}`
const pairSecond = `{"total":4,"modules":[
 {"name":"network_guardian","enabled":true,"evidence":{"segment_coverage":{"PRIVATE":0}}},
 {"name":"api_fortress","enabled":true,"evidence":{"request_checks":null,"response_header_inputs":{"PRIVATE":1},"enforcement_outcomes":[]}},
 {"name":"cloud_posture","enabled":false},
 {"name":"identity_monitor","enabled":true}
]}`

func savedPair(t *testing.T, doc string) moduleComparison {
	t.Helper()
	v, err := readModuleComparison(strings.NewReader(doc), false, nil)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSavedPairSwappedSections(t *testing.T) {
	c := savedPair(t, pairFirst+"\n"+pairSecond)
	if c.ComparedModules() != 1 || !c.HasDifferences() || len(c.Modules) != 16 || c.Changed != 5 || c.Compared != 3 || c.Lost == nil || *c.Lost != 1 || c.Gained == nil || *c.Gained != 1 || c.Baseline != (moduleRoster{4, 1, 1}) || c.Candidate != (moduleRoster{4, 1, 0}) {
		t.Fatalf("%+v", c)
	}
	for i, row := range c.Modules {
		if row.Name != allModules[i].Name {
			t.Fatal(row)
		}
		switch row.Name {
		case "api_fortress":
			want := []sectionDifference{{"response_header_inputs", "null", "readable"}, {"request_checks", "readable", "null"}, {"enforcement_outcomes", "empty", "invalid"}}
			if !row.Changed || row.Baseline != "Partial" || row.Candidate != "Partial" || !slices.Equal(row.Differences, want) {
				t.Fatal(row)
			}
		case "runtime_watcher", "cloud_posture", "network_guardian", "identity_monitor":
			if !row.Changed || len(row.Differences) != 0 || row.Baseline == row.Candidate {
				t.Fatal(row)
			}
		default:
			if row.Changed {
				t.Fatal(row)
			}
		}
	}
	noPair := savedPair(t, pairEmpty+pairSecond)
	if noPair.ComparedModules() != 0 || noPair.HasDifferences() || noPair.Compared != 0 || noPair.Lost != nil || noPair.Gained != nil || noPair.Changed != 4 {
		t.Fatal(noPair)
	}
	same := savedPair(t, pairFirst+strings.ReplaceAll(pairFirst, "PRIVATE", "INVENTED"))
	if same.ComparedModules() != 2 || same.HasDifferences() || same.Changed != 0 || same.Compared != 5 || same.Lost == nil || *same.Lost != 0 || *same.Gained != 0 {
		t.Fatal(same)
	}
}

func TestSavedPairFormats(t *testing.T) {
	for _, tc := range []struct {
		body                string
		changes, comparable bool
	}{
		{pairFirst + pairSecond, true, true}, {pairEmpty + pairEmpty, false, false}, {pairFirst + pairFirst, false, true}, {pairEmpty + pairSecond, true, false},
		{`{"total":1,"modules":[{"name":"cloud_posture","enabled":true}]}` + `{"total":1,"modules":[{"name":"cloud_posture","enabled":true}]}`, false, false},
	} {
		c := savedPair(t, tc.body)
		for _, f := range []string{"json", "table", "html"} {
			var out bytes.Buffer
			if err := runModuleEvidence([]string{"--compare", "--format", f}, strings.NewReader(tc.body), &out); err != nil {
				t.Fatal(err)
			}
			s := out.String()
			if strings.Contains(s, "PRIVATE") || strings.Contains(s, "INVENTED") {
				t.Fatal("echoed input", f)
			}
			for _, m := range allModules {
				if !strings.Contains(s, m.Name) {
					t.Fatal(f, m.Name)
				}
			}
			switch f {
			case "json":
				b, err := json.Marshal(c)
				if err != nil || !bytes.Equal(b, bytes.TrimSpace(out.Bytes())) {
					t.Fatal("JSON drift", err)
				}
				if strings.Contains(s, `"lost":null`) == tc.comparable || strings.Contains(s, `"gained":null`) == tc.comparable {
					t.Fatal(s)
				}
			case "table":
				for _, line := range strings.Split(s, "\n") {
					if len(line) > 79 {
						t.Fatalf("overlong row %q", line)
					}
				}
			case "html":
				checkSavedBrand(t, s)
				if c.Baseline.Listed == 0 && c.Candidate.Listed == 0 {
					before, _, found := strings.Cut(s, `id="rows"`)
					if !found || !strings.Contains(before, "Missing means the reply omitted a module.") || !strings.Contains(before, "protection remain unverified.") || strings.Contains(s, "built-ins changed") {
						t.Fatal("empty comparison requires guidance before the catalog")
					}
				}
				if strings.Contains(s, `role="img" aria-label="Changed catalog positions.`) != tc.changes || strings.Contains(s, "Section totals include only modules enabled in both replies.") != tc.comparable {
					t.Fatal("comparison scope", tc)
				}
				if strings.Contains(s, "Readable means a nonempty object.") != tc.comparable || strings.Contains(s, "Values inside sections can still differ.") != (!tc.changes && tc.comparable) || strings.Contains(s, "Indented rows") != c.HasDifferences() {
					t.Fatal("misleading availability summary", tc)
				}
				for i, m := range c.Modules {
					if !strings.Contains(s, fmt.Sprintf(`<b class="position" aria-hidden="true">%d</b><code class="module-id">%s</code>`, i+1, m.Name)) || strings.Contains(s, fmt.Sprintf(`<i class="change"><b>%d</b></i>`, i+1)) != m.Changed {
						t.Fatal("catalog index", m.Name)
					}
				}
				if strings.Contains(s, "Section labels") != c.HasDifferences() || (c.Changed > 0 && !strings.Contains(s, "full catalog order")) {
					t.Fatal("section guidance", f)
				}
				if strings.Contains(s, `id="changes"`) != tc.changes || strings.Count(s, `class="module-id"`) != 16 || strings.Contains(s, "<script") || strings.Contains(s, "https:") || strings.Contains(s, "ZgotmplZ") {
					t.Fatal("offline HTML contract")
				}
			}
			if f != "json" && strings.Contains(s, "Neither reply lists any built-in modules.") != (c.Baseline.Listed == 0 && c.Candidate.Listed == 0) {
				t.Fatal("empty state", f)
			}
			if f != "json" && strings.Contains(s, "No comparable sections") == tc.comparable {
				t.Fatal("comparison denominator", f)
			}
			if err := c.write(brokenEvidenceWriter{}, f); err == nil {
				t.Fatal("lost write error", f)
			}
		}
	}
}

func TestSavedPairInvalid(t *testing.T) {
	big := `{"total":0,"modules":[],"ignored":"` + strings.Repeat("x", operatorStatusLimit) + `"}`
	for _, s := range []string{"", pairFirst, pairEmpty + "null", pairEmpty + pairEmpty + pairEmpty, pairEmpty + pairEmpty + "PRIVATE", "[" + pairFirst + "," + pairSecond + "]", pairFirst + `{"total":0,"modules":[],"MODULES":[]}`, strings.Replace(pairFirst, "api_fortress", "API_FORTRESS", 1) + pairSecond, pairEmpty + strings.Replace(pairFirst, "PRIVATE", "\xff", 1), pairFirst + `{"total":2,"modules":[]}`, pairFirst + big, big + pairFirst, pairEmpty + strings.Repeat(" ", modulePairLimit) + pairFirst} {
		dst := filepath.Join(t.TempDir(), "report.html")
		var out bytes.Buffer
		if err := runModuleEvidence([]string{"--compare", "--output", dst}, strings.NewReader(s), &out); err == nil || strings.Contains(err.Error(), "PRIVATE") || out.Len() != 0 {
			t.Fatalf("invalid pair accepted or echoed, length %d", len(s))
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatal("failed comparison created output")
		}
	}
	var out bytes.Buffer
	if err := runModuleEvidence(nil, strings.NewReader(pairFirst+pairSecond), &out); err == nil || out.Len() != 0 {
		t.Fatal("comparison without opt-in")
	}
	if _, err := readModuleComparison(io.MultiReader(strings.NewReader(pairEmpty+pairEmpty), pairReadFailure{}), false, nil); err == nil {
		t.Fatal("read error ignored")
	}
	pad := operatorStatusLimit - len(pairEmpty)
	full := strings.Replace(pairEmpty, "[]", "["+strings.Repeat(" ", pad)+"]", 1)
	savedPair(t, full+"\r\n"+full+"\n")
}

type pairReadFailure struct{}

func (pairReadFailure) Read([]byte) (int, error) { return 0, fmt.Errorf("PRIVATE") }

func TestSavedPairAllMappings(t *testing.T) {
	type listEntry struct {
		Name     string         `json:"name"`
		Enabled  bool           `json:"enabled"`
		Evidence map[string]any `json:"evidence"`
	}
	var rows []listEntry
	for _, m := range allModules {
		v := listEntry{m.Name, true, map[string]any{}}
		for _, k := range evidenceSections[m.Name] {
			v.Evidence[k] = map[string]any{"PRIVATE": 1}
		}
		rows = append(rows, v)
	}
	doc := func() string {
		v, err := json.Marshal(map[string]any{"total": len(rows), "modules": rows})
		if err != nil {
			t.Fatal(err)
		}
		return string(v)
	}
	full := doc()
	slices.Reverse(rows)
	if r := savedPair(t, full+doc()); r.Compared != sectionTotal() || r.Changed != 0 {
		t.Fatal(r)
	}
	for i := range rows {
		m := &rows[i]
		t.Run(m.Name, func(t *testing.T) {
			m.Enabled = false
			disabled := savedPair(t, full+doc())
			if disabled.Compared != sectionTotal()-len(evidenceSections[m.Name]) || disabled.Changed != 1 || *disabled.Lost != 0 || *disabled.Gained != 0 {
				t.Fatal(disabled)
			}
			m.Enabled = true
			for _, key := range evidenceSections[m.Name] {
				t.Run(key, func(t *testing.T) {
					save := m.Evidence[key]
					delete(m.Evidence, key)
					partial := doc()
					m.Evidence[key] = save
					for _, rev := range []bool{false, true} {
						s, lost, gained := full+partial, 1, 0
						if rev {
							s, lost, gained = partial+full, 0, 1
						}
						c := savedPair(t, s)
						if c.Changed != 1 || c.Compared != sectionTotal() || *c.Lost != lost || *c.Gained != gained {
							t.Fatal(c)
						}
						for _, r := range c.Modules {
							if r.Changed && (r.Name != m.Name || len(r.Differences) != 1 || r.Differences[0].Key != key) {
								t.Fatal(r)
							}
						}
					}
				})
			}
		})
	}
}

func TestSavedPairGapReasons(t *testing.T) {
	const shell = `{"total":1,"modules":[{"name":"iot_shield","enabled":true,"evidence":%s}]}`
	cases := []struct{ value, reason string }{
		{`{}`, "absent"}, {`{"device_inventory":null}`, "null"}, {`{"device_inventory":{}}`, "empty"},
		{`{"device_inventory":"PRIVATE"}`, "invalid"}, {`false`, "invalid_parent"}, {`{"device_inventory":{"example":1}}`, "readable"},
	}
	for _, a := range cases {
		for _, b := range cases {
			c := savedPair(t, fmt.Sprintf(shell, a.value)+fmt.Sprintf(shell, b.value))
			if c.Compared != 1 || c.Lost == nil || c.Gained == nil || (*c.Lost == 1) != (a.reason == "readable" && a.reason != b.reason) || (*c.Gained == 1) != (b.reason == "readable" && a.reason != b.reason) {
				t.Fatal(a, b, c)
			}
			if a.reason == b.reason {
				if c.Changed != 0 {
					t.Fatal(c)
				}
				continue
			}
			if c.Changed != 1 {
				t.Fatal(c)
			}
			for _, row := range c.Modules {
				if row.Changed && (row.Name != "iot_shield" || !slices.Equal(row.Differences, []sectionDifference{{"device_inventory", a.reason, b.reason}})) {
					t.Fatal(row)
				}
			}
		}
	}
	// Changing counter values or extra fields inside readable sections must
	// never be presented as a change in availability.
	first := fmt.Sprintf(shell, `{"device_inventory":{"example":0}}`)
	if c := savedPair(t, first+fmt.Sprintf(shell, `{"device_inventory":{"example":999,"private":true}}`)); c.Changed != 0 {
		t.Fatal(c)
	}
}

func TestSavedPairFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "example.json")
	args := []string{"--compare", "--json", "--output", name}
	if err := runModuleEvidence(args, strings.NewReader(pairFirst+pairSecond), io.Discard); err != nil {
		t.Fatal(err)
	}
	orig, err := os.ReadFile(name)
	if err != nil || !json.Valid(orig) || !bytes.Contains(orig, []byte(`"changed_modules":5`)) {
		t.Fatal(err)
	}
	if err := runModuleEvidence(args, strings.NewReader(pairEmpty+pairEmpty), io.Discard); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	got, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(orig, got) {
		t.Fatal("existing file changed", err)
	}
}
