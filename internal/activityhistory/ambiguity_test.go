//go:build linux

package activityhistory

import (
	"strings"
	"testing"
)

func TestHistoryRejectsAmbiguousProjectedKeys(t *testing.T) {
	base := sample(t0)
	for _, tc := range []struct{ name, old, replacement string }{
		{"status_twice", `{"activity":`, `{"status":"running","status":"running","activity":`},
		{"activity_twice", `{"activity":`, `{"activity":{},"activity":`},
		{"retained_twice", `"retained":3`, `"retained":4,"retained":3`},
		{"conflicts_twice", `"retained_relationship_conflicts":1`, `"retained_relationship_conflicts":0,"retained_relationship_conflicts":1`},
		{"total_twice", `"total_groups":1`, `"total_groups":1,"total_groups":1`},
		{"groups_twice", `"groups":[`, `"groups":[],"groups":[`},
		{"relationship_case_alias", `"relationship":"request"`, `"RELATIONSHIP":"request","relationship":"request"`},
		{"provenance_escaped_alias", `"provenance":"reported"`, `"pr\u006fvenance":"reported","provenance":"reported"`},
		{"samples_unicode_case_alias", `"samples":2`, `"\u017famples":2,"samples":2`},
		{"samples_twice", `"samples":2`, `"samples":3,"samples":2`},
		{"kinds_twice", `"kinds":[`, `"kinds":["file"],"kinds":[`},
		{"first_receipt_twice", `"first_receipt":`, `"first_receipt":null,"first_receipt":`},
		{"last_receipt_twice", `"last_receipt":`, `"last_receipt":null,"last_receipt":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := private(t)
			if _, e := run(t, d, "save", base, t0); e != nil {
				t.Fatal(e)
			}
			before, e := run(t, d, "show", "", t0)
			if e != nil {
				t.Fatal(e)
			}
			in := strings.Replace(base, tc.old, tc.replacement, 1)
			if in == base {
				t.Fatal("test did not vary input")
			}
			if out, e := run(t, d, "save", in, t0); e != errInvalid || out != "" {
				t.Fatal("ambiguous field did not return the value-free validation error")
			}
			after, e := run(t, d, "show", "", t0)
			if e != nil || after != before {
				t.Fatal("last-good history changed")
			}
		})
	}
}

func TestHistoryUniqueAliasesAndUnrelatedFieldsRemainCompatible(t *testing.T) {
	base := sample(t0)
	in := strings.Replace(base, `"retained":3`, `"RETAINED":3,"unrelated":{"retained":0,"retained":1},"unrelated":null`, 1)
	in = strings.Replace(in, `"provenance":"reported"`, `"pr\u006fvenance":"reported","custom":{"provenance":"other"}`, 1)
	in = strings.Replace(in, `"samples":2`, `"\u017famples":2`, 1)
	want, e := project([]byte(base), t0)
	if e != nil {
		t.Fatal(e)
	}
	got, e := project([]byte(in), t0)
	if e != nil {
		t.Fatal(e)
	}
	if got.Retained != want.Retained || got.Conflicts != want.Conflicts || got.Total != want.Total || len(got.Groups) != len(want.Groups) || got.Groups[0].Provenance != want.Groups[0].Provenance {
		t.Fatal("recognized projection changed when unrelated fields present")
	}
}

func TestHistoryOpaqueUnknownValuesStillRequireValidJSON(t *testing.T) {
	base := sample(t0)
	for _, unknown := range []string{`null`, `true`, `123`, `"text"`, `[1, null, {"nested": "value"}]`, `{"retained":1,"retained":2}`} {
		in := strings.Replace(base, `{"activity":`, `{"unknown":`+unknown+`,"activity":`, 1)
		if _, e := project([]byte(in), t0); e != nil {
			t.Fatal("valid opaque field rejected")
		}
	}
	for _, unknown := range []string{`[1,]`, `{"broken":}`, `"\x"`} {
		in := strings.Replace(base, `{"activity":`, `{"unknown":`+unknown+`,"activity":`, 1)
		if _, e := project([]byte(in), t0); e != errInvalid {
			t.Fatal("malformed opaque field was not rejected")
		}
	}
}

func TestHistoryOpaqueFieldAtInputCapRemainsUnrecorded(t *testing.T) {
	d := private(t)
	base := sample(t0)
	const prefix = `{"opaque":"`
	const suffix = `",`
	count := inputLimit - len(prefix) - len(suffix) - len(base) + 1
	in := prefix + strings.Repeat("x", count) + suffix + base[1:]
	if len(in) != inputLimit {
		t.Fatal("test must cover exact input cap")
	}
	if _, e := run(t, d, "save", in, t0); e != nil {
		t.Fatal(e)
	}
	out, e := run(t, d, "show", "", t0)
	if e != nil || strings.Contains(out, "opaque") || strings.Contains(out, strings.Repeat("x", 64)) {
		t.Fatal("opaque input unexpectedly retained")
	}
	if _, e := run(t, d, "save", in+" ", t0); e != errInvalid {
		t.Fatal("input cap was not enforced before trimming")
	}
}
