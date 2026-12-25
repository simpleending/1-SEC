package exposure

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestTextDocumentRequiresJSONText(t *testing.T) {
	const message = "this format needs its text in a JSON string"
	cases := []struct {
		name, input, want string
		accepted          bool
	}{
		{"explicit-empty", `""`, "", true},
		{"normal-text", `"widget==1.2.3\n"`, "widget==1.2.3\n", true},
		{"wrapped-whitespace", `  "text"  `, "text", true},
		{"omitted", "", "", false},
		{"null-is-absence", `null`, "", false},
		{"padded-null", "\r\n null \t", "", false},
		{"object", `{"example":"private-fictional"}`, "", false},
		{"array", `[]`, "", false},
		{"number", `12`, "", false},
		{"boolean", `true`, "", false},
		{"bad-json", `"`, "", false},
		{"multiple-values", `"one" "two"`, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := textDocument(json.RawMessage(c.input))
			if c.accepted {
				if err != nil || got != c.want {
					t.Fatal("known text rejected or changed")
				}
			} else if err == nil || err.Error() != message || got != "" {
				t.Fatal("non-text must produce the generic value-free input error")
			}
		})
	}
}

func TestTextReportAbsencePreservesInventoryEvidence(t *testing.T) {
	dir := t.TempDir()
	now := instant
	cfg := fakeConfig("one")
	m, err := Open(cfg, dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	report := Import{Tenant: "one", Asset: "node", Format: FormatPip, Label: "fictional", Complete: true, ObservedAt: now, Document: json.RawMessage(`null`)}
	if _, err := m.ImportInventory(report); !errors.Is(err, ErrInput) {
		t.Fatal("absent text report must be rejected")
	}
	if s := m.Summary(); s.Coverage.NotReported != 2 {
		t.Fatal("absence became a reported observation")
	}
	report.Document = fixture(t, "widget==1.2.3\n")
	if r, err := m.ImportInventory(report); err != nil || !r.Complete || r.Records != 1 {
		t.Fatal("ordinary text inventory no longer accepted")
	}
	now = now.Add(time.Hour)
	report.ObservedAt = now
	report.Document = json.RawMessage(`null`)
	if _, err := m.ImportInventory(report); !errors.Is(err, ErrInput) {
		t.Fatal("missing text must not replace a prior report")
	}
	checkPrior := func(m *Manager) {
		t.Helper()
		s := m.Summary()
		for _, a := range s.Assets {
			if a.ID == "node" {
				if a.Components != 1 || a.ObservedAt == nil || !a.ObservedAt.Equal(instant) {
					t.Fatal("prior report evidence changed on absent text")
				}
				return
			}
		}
		t.Fatal("enrolled fixture asset missing")
	}
	checkPrior(m)
	m.Close()
	m, err = Open(cfg, dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	checkPrior(m)
	report.Document = fixture(t, "")
	if r, err := m.ImportInventory(report); err != nil || !r.Complete || r.Records != 0 || !r.ObservedAt.Equal(now) {
		t.Fatal("explicit valid empty string should preserve known-empty report semantics")
	}
}
