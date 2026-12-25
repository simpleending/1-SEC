package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSourceLedgerDashboard(t *testing.T) {
	var b bytes.Buffer
	for _, tc := range []struct {
		name string
		raw  json.RawMessage
	}{
		{"omitted", nil},
		{"null", json.RawMessage(`null`)},
		{"padded-null", json.RawMessage(` null `)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			renderSourceLedger(&output, tc.raw)
			if !strings.Contains(output.String(), "File-source coverage: unknown (this engine did not report the per-source ledger)") {
				t.Fatal("missing ledger must be visible as unknown, not inferred off or zero", output.String())
			}
			if strings.Contains(output.String(), "no sources declared") || strings.Contains(output.String(), "readers: off") {
				t.Fatal("absent ledger misrepresented as a reported configuration", output.String())
			}
		})
	}
	data := json.RawMessage(fmt.Sprintf(`{"schema":1,"configuration":"declared","declared":2,"omitted":0,"reader_ttl_seconds":15,"rows":[{"slot":1,"kind":"auth","reader_state":"fresh","reason":"readable_quiet","last_reader_check":%q,"lines":0,"unconfirmed_lines":0},{"slot":2,"kind":"private-name","reader_state":"fresh","reason":"made-up"}]}`, time.Now().UTC().Format(time.RFC3339Nano)))
	renderSourceLedger(&b, data)
	s := b.String()
	b.Reset()
	renderSourceLedger(&b, bytes.Replace(data, []byte(`"lines":0`), []byte(`"lines":2`), 1))
	if strings.Contains(b.String(), "readable, no lines") {
		t.Fatal("contradictory fresh row displayed")
	}
	for _, v := range []string{"readable, no lines", "unknown", "delivery not verified"} {
		if !strings.Contains(s, v) {
			t.Fatal(s)
		}
	}
	if strings.Contains(s, "private-name") || strings.Contains(s, "made-up") {
		t.Fatal("remote text displayed", s)
	}
}

func TestIndependentReaderSemantics(t *testing.T) {
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	cases := []struct{ name, input, forbid string }{
		{"non-file reader", fmt.Sprintf(`{"schema":1,"configuration":"declared","declared":1,"omitted":0,"reader_ttl_seconds":15,"rows":[{"slot":1,"kind":"github","reader_state":"fresh","reason":"readable_quiet","last_reader_check":%q,"lines":0,"unconfirmed_lines":0}]}`, stamp), "readable, no lines"},
		{"unknown reader kind", fmt.Sprintf(`{"schema":1,"configuration":"declared","declared":1,"omitted":0,"reader_ttl_seconds":15,"rows":[{"slot":1,"kind":"future","reader_state":"fresh","reason":"readable_quiet","last_reader_check":%q,"lines":0,"unconfirmed_lines":0}]}`, stamp), "readable, no lines"},
		{"disabled with counters", `{"schema":1,"configuration":"off","declared":4,"omitted":2,"rows":[]}`, "readers: off"},
		{"missing denominator", `{"schema":1,"configuration":"no_denominator","declared":4,"omitted":0,"rows":[]}`, "no sources declared"},
		{"no successful line", fmt.Sprintf(`{"schema":1,"configuration":"declared","declared":1,"omitted":0,"reader_ttl_seconds":15,"rows":[{"slot":1,"kind":"json","reader_state":"fresh","reason":"readable","last_reader_check":%q,"last_line_at":%q,"lines":2,"unconfirmed_lines":2}]}`, stamp, stamp), "readable, recent reader check"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			renderSourceLedger(&b, json.RawMessage(c.input))
			if strings.Contains(b.String(), c.forbid) || !strings.Contains(b.String(), "unknown") {
				t.Errorf("inconsistent snapshot received affirmative label %q", c.forbid)
			}
		})
	}
}

func TestSourceLedgerExplicitConfigurationIsDistinct(t *testing.T) {
	for _, tc := range []struct{ name, raw, label string }{
		{"off", `{"schema":1,"configuration":"off","declared":3,"omitted":0,"rows":[]}`, "Configured file readers: off"},
		{"not-declared", `{"schema":1,"configuration":"no_denominator","declared":0,"omitted":0,"rows":[]}`, "Configured file readers: no sources declared"},
		{"unsupported-schema", `{"schema":2,"configuration":"off","declared":0,"omitted":0,"rows":[]}`, "File-source coverage: unknown"},
		{"invalid-response", `{}`, "File-source coverage: unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			renderSourceLedger(&b, json.RawMessage(tc.raw))
			if strings.TrimSpace(b.String()) != tc.label {
				t.Fatalf("actual %q want %q", b.String(), tc.label)
			}
		})
	}
}
