package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const reportedOutcomes = `{"enabled":true,"flagged":17,"blocked":5,"allowed":2,"pending":3,"contradictory":1,"unconfirmed":6,"untracked":4,"evicted":2,"rejected":8,"evidence":"example-private"}`

func outcomeReply(name, raw string) string {
	return fmt.Sprintf(`{"total":1,"modules":[{"name":%q,"enabled":true,"evidence":{"enforcement_outcomes":%s}}]}`, name, raw)
}

func TestApplicationOutcomeBalance(t *testing.T) {
	for _, tc := range []struct {
		name, raw, state string
		readable         bool
	}{
		{"complete", reportedOutcomes, "Reported", true},
		{"off", `{"enabled":false,"flagged":0}`, "Off", false},
		{"off conflict", `{"enabled":false,"blocked":5}`, "Inconsistent", false},
		{"no switch", `{"flagged":0}`, "Unknown", false},
		{"not boolean", `{"enabled":"yes","flagged":0}`, "Unknown", false},
		{"missing", `{"enabled":true,"flagged":0}`, "Partial", false},
		{"unbalanced", strings.Replace(reportedOutcomes, `"flagged":17`, `"flagged":18`, 1), "Inconsistent", false},
		{"over budget", strings.Replace(reportedOutcomes, `"blocked":5`, `"blocked":18`, 1), "Inconsistent", false},
		{"bad type", strings.Replace(reportedOutcomes, `"blocked":5`, `"blocked":"5"`, 1), "Partial", false},
		{"diagnostic absent", strings.Replace(reportedOutcomes, `"evicted":2`, `"evicted":null`, 1), "Partial", true},
		{"zero", `{"enabled":true,"flagged":0,"blocked":0,"allowed":0,"pending":0,"contradictory":0,"unconfirmed":0}`, "Partial", true},
		{"exact maximum", `{"enabled":true,"flagged":18446744073709551615,"blocked":18446744073709551614,"allowed":1,"pending":0,"contradictory":0,"unconfirmed":0}`, "Partial", true},
		{"wrap", `{"enabled":true,"flagged":0,"blocked":18446744073709551615,"allowed":1,"pending":0,"contradictory":0,"unconfirmed":0}`, "Inconsistent", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := strings.NewReader(outcomeReply("api_fortress", tc.raw))
			r, err := readModuleEvidence(reader)
			if err != nil || len(r.ApplicationRows()) != 1 {
				t.Fatal(err, r)
			}
			a := r.ApplicationRows()[0].Outcomes
			if a.State != tc.state || len(a.Metrics) != 9 {
				t.Fatalf("%+v", a)
			}
			for _, m := range a.Metrics[:requestFields] {
				if (m.Value != nil) != tc.readable {
					t.Errorf("%s: unexpected value %v", m.Key, m.Value)
				}
			}
		})
	}
}

func TestApplicationOutcomeRequirements(t *testing.T) {
	for _, name := range []string{"api_fortress", "injection_shield", "llm_firewall"} {
		before := outcomeReply(name, reportedOutcomes)
		prefix := name + ".enforcement_outcomes."
		for _, field := range savedOutcomeFields {
			key := prefix + field.Key
			var obj map[string]json.RawMessage
			if err := json.Unmarshal([]byte(reportedOutcomes), &obj); err != nil {
				t.Fatal(err)
			}
			delete(obj, field.Key)
			raw, err := json.Marshal(obj)
			if err != nil {
				t.Fatal(err)
			}
			after := outcomeReply(name, string(raw))
			var out strings.Builder
			check := func(doc string, args ...string) error {
				out.Reset()
				return runModuleEvidence(args, strings.NewReader(doc), &out)
			}
			if err := check(before, "--require", key); err != nil {
				t.Fatal(key, err)
			}
			if err := check(after, "--require", key); err == nil || out.Len() != 0 || !strings.Contains(err.Error(), key) {
				t.Errorf("missing field %s accepted or hidden: %v", key, err)
			}
			if err := check(before+"\n"+after, "--compare", "--require", "keep-baseline"); err == nil || out.Len() != 0 || !strings.Contains(err.Error(), key) {
				t.Errorf("lost field %s undetected: %v", key, err)
			}
			if err := check(after+"\n"+before, "--compare", "--require", "keep-baseline"); err != nil {
				t.Errorf("recovered field %s rejected: %v", key, err)
			}
		}
	}
	for _, invalid := range []string{"api_fortress.enforcement_outcomes.enabled", "cloud_posture.enforcement_outcomes.pending", "api_fortress.enforcement_outcomes.blocked.extra"} {
		if knownEvidencePath(invalid) {
			t.Errorf("unexpected requirement %q", invalid)
		}
	}
}

func TestApplicationOutcomeDisplayAndComparison(t *testing.T) {
	before := outcomeReply("injection_shield", reportedOutcomes)
	after := strings.Replace(before, `"blocked":5`, `"blocked":6`, 1)
	moved := strings.Replace(after, `"allowed":2`, `"allowed":1`, 1)
	for _, mode := range []string{"table", "json", "html"} {
		var dst strings.Builder
		if err := runModuleEvidence([]string{"--format", mode}, strings.NewReader(before), &dst); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Reported blocked", "Reported allowed", "Conflicting reports", "Unconfirmed", "Rejected reports"} {
			if !strings.Contains(dst.String(), want) {
				t.Errorf("missing %s in %s", want, mode)
			}
		}
		if strings.Contains(dst.String(), "example-private") {
			t.Errorf("arbitrary content escaped into %s", mode)
		}
		dst.Reset()
		if err := runModuleEvidence([]string{"--compare", "--format", mode}, strings.NewReader(before+"\n"+after), &dst); err != nil {
			t.Fatal(err)
		}
		got := dst.String()
		if !strings.Contains(got, "Inconsistent") || !strings.Contains(got, "blocked") ||
			strings.Contains(got, "example-private") || strings.Contains(got, "Runtime Watcher sources") {
			t.Fatalf("misleading outcome change in %s", mode)
		}
	}
	c, err := readModuleComparison(strings.NewReader(before+"\n"+moved), false, nil)
	if err != nil || c.Changed != 0 || c.HasOutcomeChanges() {
		t.Fatal("a counter moved without a change in reporting", err, c)
	}
}

func TestApplicationOutcomeScope(t *testing.T) {
	base := outcomeReply("llm_firewall", reportedOutcomes)
	for _, doc := range []string{
		outcomeReply("cloud_posture", reportedOutcomes),
		strings.Replace(base, `"enabled":true`, `"enabled":false`, 1),
		outcomeReply("llm_firewall", `null`),
		`{"total":0,"modules":[]}`,
	} {
		r, err := readModuleEvidence(strings.NewReader(doc))
		if err != nil || len(r.ApplicationRows()) != 0 {
			t.Fatal("unexpected receipt", err)
		}
		q := evidenceRequirements{"llm_firewall.enforcement_outcomes.flagged": true}
		if err := q.check(&r, "saved reply"); err == nil {
			t.Error("missing, disabled or unrelated module satisfied a count")
		}
	}
	duplicate := strings.Replace(base, `"flagged":17`, `"flagged":17,"FLAGGED":1`, 1)
	if _, err := readModuleEvidence(strings.NewReader(duplicate)); err == nil {
		t.Error("ambiguous count accepted")
	}
}
