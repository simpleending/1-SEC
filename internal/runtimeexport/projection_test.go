package runtimeexport

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const falco = `{"source":"syscall","priority":"Notice","time":"2026-04-01T09:00:00+02:00"}`
const execEvent = `{"process_exec":{},"time":"2026-04-01T07:00:00.123Z"}`
const exitEvent = `{"time":"2026-04-01T07:00:00.124Z","process_exit":{ }}`

func TestSupported(t *testing.T) {
	for _, v := range []struct {
		p                           Profile
		text, kind, stamp, priority string
	}{
		{FalcoV1, falco, "rule_match", "2026-04-01T07:00:00Z", "notice"},
		{TetragonV1, execEvent, "process_started", "2026-04-01T07:00:00.123Z", ""},
		{TetragonV1, exitEvent, "process_exited", "2026-04-01T07:00:00.124Z", ""},
	} {
		t.Run(v.kind, func(t *testing.T) {
			got := Parse(v.p, []byte(v.text))
			if got.State != Accepted || got.Profile != v.p || got.EventKind != v.kind || got.UpstreamPriority != v.priority || got.ObservedAt == nil || got.ObservedAt.Format(time.RFC3339Nano) != v.stamp {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestNonObservations(t *testing.T) {
	for _, v := range []struct {
		label string
		p     Profile
		text  string
		state State
	}{
		{"disabled", "", falco, Disabled}, {"unsupported version", "private_unknown", falco, UnsupportedProfile},
		{"missing", FalcoV1, "", Missing}, {"whitespace", FalcoV1, " \t\r\n", Missing},
		{"too long", FalcoV1, strings.Repeat("x", MaxRecordBytes+1), TooLarge},
		{"bad utf8", FalcoV1, string([]byte{255}), Invalid}, {"malformed", FalcoV1, "{", Invalid},
		{"array", TetragonV1, "[]", Invalid}, {"null", TetragonV1, "null", Invalid},
		{"trailing", FalcoV1, falco + "{}", Invalid}, {"case alias", FalcoV1, strings.Replace(falco, "priority", "Priority", 1), Invalid},
		{"duplicate", FalcoV1, strings.Replace(falco, "{", `{"source":"syscall",`, 1), Invalid},
		{"escaped duplicate", FalcoV1, strings.Replace(falco, "{", `{"s\u006furce":"syscall",`, 1), Invalid},
		{"null time", TetragonV1, `{"process_exec":{},"time":null}`, Invalid},
		{"missing time", TetragonV1, `{"process_exec":{}}`, Invalid},
		{"no source", FalcoV1, `{"priority":"Notice","time":"2026-04-01T07:00:00Z"}`, Invalid},
		{"other source", FalcoV1, strings.Replace(falco, "syscall", "k8s_audit", 1), UnsupportedEvent},
		{"wrong priority", FalcoV1, strings.Replace(falco, "Notice", "private_unknown", 1), Invalid},
		{"untrusted tenant", FalcoV1, strings.Replace(falco, "{", `{"tenant_id":"private_unknown",`, 1), Invalid},
		{"raw output", FalcoV1, strings.Replace(falco, "{", `{"output":"private_unknown",`, 1), Invalid},
		{"competing events", TetragonV1, strings.Replace(execEvent, "{", `{"process_exit":{},`, 1), Invalid},
		{"raw process", TetragonV1, strings.Replace(execEvent, "{}", `{"arguments":"private_unknown"}`, 1), Invalid},
		{"invalid clock", TetragonV1, strings.Replace(execEvent, "07:00", "25:00", 1), Invalid},
		{"invalid timezone", FalcoV1, strings.Replace(falco, "+02:00", "+24:99", 1), Invalid},
		{"wrong profile", TetragonV1, falco, Invalid},
		{"unknown event", TetragonV1, strings.Replace(execEvent, "process_exec", "unmodeled_event", 1), Invalid},
	} {
		t.Run(v.label, func(t *testing.T) {
			got := Parse(v.p, []byte(v.text))
			if got.State != v.state || got.EventKind != "" || got.UpstreamPriority != "" || got.ObservedAt != nil {
				t.Fatalf("%+v", got)
			}
			b, e := json.Marshal(got)
			if e != nil || bytes.Contains(b, []byte("private_unknown")) {
				t.Fatalf("result leaked free text: %s %v", b, e)
			}
		})
	}
}

func TestBoundary(t *testing.T) {
	if got := Parse(FalcoV1, append([]byte(falco), bytes.Repeat([]byte(" "), MaxRecordBytes-len(falco))...)); got.State != Accepted {
		t.Fatalf("%+v", got)
	}
	if got := Parse(FalcoV1, bytes.Repeat([]byte(" "), MaxRecordBytes+1)); got.State != TooLarge {
		t.Fatalf("%+v", got)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{falco, execEvent, exitEvent, "", `{"x":[]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, p := range []Profile{"", FalcoV1, TetragonV1} {
			v := Parse(p, b)
			if v.State == Accepted && (v.ObservedAt == nil || v.EventKind == "") {
				t.Fatalf("%+v", v)
			}
			if v.State != Accepted && (v.ObservedAt != nil || v.EventKind != "") {
				t.Fatalf("%+v", v)
			}
		}
	})
}

func TestUnsupportedTetragonFamilyNotAMalformedLifecycle(t *testing.T) {
	in := []byte(`{"time":"2026-01-02T03:04:05Z","process_kprobe":{}}`)
	r := Parse(TetragonV1, in)
	if r.State != UnsupportedEvent || r.ObservedAt != nil || r.EventKind != "" {
		t.Fatalf("%+v", r)
	}
}

func TestWireReceiptHasNoOperationalClaims(t *testing.T) {
	r := Parse(TetragonV1, []byte(execEvent))
	b, e := json.Marshal(r)
	const want = `{"profile":"tetragon-lifecycle-min/v1","state":"parsed_export","event_kind":"process_started","supplied_observed_at":"2026-04-01T07:00:00.123Z"}`
	if e != nil || string(b) != want {
		t.Fatalf("got %s (%v)", b, e)
	}
}

func TestCannotPassTimeOrBorrowSourceAuthority(t *testing.T) {
	for _, in := range []string{
		strings.Replace(falco, "2026-04-01T09:00:00+02:00", "9999-12-31T23:59:59-23:00", 1),
		strings.Replace(falco, "2026-04-01T09:00:00+02:00", "0000-01-01T00:00:00Z", 1),
		strings.Replace(falco, "{", `{"sensor_id":"real-grant",`, 1),
		strings.Replace(execEvent, "{}", `{"pid":9,"node_name":"other-host"}`, 1),
	} {
		if Parse(FalcoV1, []byte(in)).State == Accepted || Parse(TetragonV1, []byte(in)).State == Accepted {
			t.Fatal("unexpected acceptance")
		}
	}
}

func BenchmarkParseSupplied(b *testing.B) {
	record := []byte(execEvent)
	b.ReportAllocs()
	for b.Loop() {
		if Parse(TetragonV1, record).State != Accepted {
			b.Fatal("not accepted")
		}
	}
}
