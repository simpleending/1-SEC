//go:build linux

package activityhistory

import (
	"bytes"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryExpiryDoesNotReviveAfterClockCorrection(t *testing.T) {
	d := private(t)
	if _, e := run(t, d, "save", sample(t0), t0); e != nil {
		t.Fatal(e)
	}
	if _, e := run(t, d, "show", "", t0.Add(24*time.Hour)); e == nil {
		t.Fatal("expired payload remained visible")
	}
	// The wall clock can be corrected backwards to a date still after capture.
	// Expiry already observed in this private directory must remain terminal.
	if out, e := run(t, d, "show", "", t0.Add(23*time.Hour)); e == nil || out != "" {
		t.Fatal("already expired capture became visible after clock correction")
	}
	b, e := os.ReadFile(filepath.Join(d, finalName))
	if e != nil || string(b) != `{"schema":1,"status":"expired"}` {
		t.Fatal("recognized expired payload was not replaced by a content-free marker", e)
	}
	if _, e := run(t, d, "save", sample(t0), t0.Add(24*time.Hour)); e == nil {
		t.Fatal("expired receipt was accepted as fresh evidence")
	}
	if _, e := run(t, d, "save", sample(t0.Add(25*time.Hour)), t0.Add(25*time.Hour)); e != nil {
		t.Fatal("could not explicitly save a new valid report after expiry", e)
	}
	if out, e := run(t, d, "show", "", t0.Add(25*time.Hour)); e != nil || !strings.Contains(out, t0.Add(25*time.Hour).Format(time.RFC3339)) {
		t.Fatal("new valid checkpoint unavailable", e)
	}
}
func TestHistoryExactBoundsAndPrivacy(t *testing.T) {
	d := private(t)
	s := sample(t0)
	atBound := s + strings.Repeat(" ", inputLimit-len(s))
	if _, e := run(t, d, "save", atBound, t0); e != nil {
		t.Fatal("at input limit", e)
	}
	if _, e := run(t, d, "save", atBound+" ", t0); e == nil {
		t.Fatal("accepted > input cap")
	}
	var envelope map[string]any
	if e := json.Unmarshal([]byte(s), &envelope); e != nil {
		t.Fatal(e)
	}
	a := envelope["activity"].(map[string]any)
	g := a["groups"].([]any)[0].(map[string]any)
	a["retained"] = 4096
	a["total_groups"] = 64
	gs := make([]map[string]any, 32)
	for i := range gs {
		gs[i] = g
	}
	a["groups"] = gs
	packet, _ := json.Marshal(envelope)
	if _, e := run(t, d, "save", string(packet), t0); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(d, finalName))
	if e != nil || len(b) > diskLimit {
		t.Fatal(e, len(b))
	}
	if bytes.Contains(b, []byte("private-")) || bytes.Contains(b, []byte("777")) {
		t.Fatal("private detail escaped capped projection")
	}
	a["groups"] = append(gs, g)
	packet, _ = json.Marshal(envelope)
	if _, e := run(t, d, "save", string(packet), t0); e == nil {
		t.Fatal("accepted 33rd displayed group")
	}
	if e := os.WriteFile(filepath.Join(d, finalName), bytes.Repeat([]byte(" "), diskLimit+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := run(t, d, "show", "", t0); e == nil {
		t.Fatal("accepted oversize disk state")
	}
}
func TestHistoryOccupiedStoreAndFailedWritePreservePrior(t *testing.T) {
	d := private(t)
	set := func(at time.Time) error { _, e := run(t, d, "save", sample(at), at); return e }
	if e := set(t0); e != nil {
		t.Fatal(e)
	}
	fd, e := unix.Open(d, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	if e = set(t0.Add(time.Second)); e == nil {
		t.Fatal("concurrent writer ignored directory lock")
	}
	if e = unix.Flock(fd, unix.LOCK_UN); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(d, stageName), 0700); e != nil {
		t.Fatal(e)
	}
	if e = set(t0.Add(time.Second)); e == nil {
		t.Fatal("writer modified unrelated staging object")
	}
	out, e := run(t, d, "show", "", t0)
	if e != nil || !strings.Contains(out, t0.Format(time.RFC3339)) {
		t.Fatal("prior record lost", e)
	}
}

func TestHistoryExpiryMarkerFailurePreservesUnrelatedEntries(t *testing.T) {
	d := private(t)
	if _, e := run(t, d, "save", sample(t0), t0); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(filepath.Join(d, finalName))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(d, stageName), 0700); e != nil {
		t.Fatal(e)
	}
	if out, e := run(t, d, "show", "", t0.Add(24*time.Hour)); e == nil || out != "" {
		t.Fatal("expiry write failure exposed a historical report")
	}
	after, e := os.ReadFile(filepath.Join(d, finalName))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("failed expiry write changed the prior checkpoint")
	}
	st, e := os.Stat(filepath.Join(d, stageName))
	if e != nil || !st.IsDir() {
		t.Fatal("expiry write changed unrelated staging directory")
	}
}

func TestHistoryNoncanonicalExpiryMarkerNotOverwritten(t *testing.T) {
	d := private(t)
	p := filepath.Join(d, finalName)
	b := []byte(`{"schema":1,"status":"expired","payload":"unknown"}`)
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	for _, op := range []string{"show", "save"} {
		if out, e := run(t, d, op, sample(t0), t0); e == nil || out != "" {
			t.Fatalf("noncanonical marker accepted during %s", op)
		}
	}
	after, e := os.ReadFile(p)
	if e != nil || !bytes.Equal(after, b) {
		t.Fatal("unknown disk content overwritten")
	}
}

// Measure the local parser/allowlist only with an explicitly fictional fixture.
// This is not CLI IPC, filesystem durability or competitor throughput.
func BenchmarkHistoryProjection(b *testing.B) {
	var envelope map[string]any
	if e := json.Unmarshal([]byte(sample(t0)), &envelope); e != nil {
		b.Fatal(e)
	}
	a := envelope["activity"].(map[string]any)
	g := a["groups"].([]any)[0]
	a["retained"] = 4096
	a["total_groups"] = 64
	groups := make([]any, 32)
	for i := range groups {
		groups[i] = g
	}
	a["groups"] = groups
	wide, e := json.Marshal(envelope)
	if e != nil {
		b.Fatal(e)
	}
	padded := append(append([]byte(nil), wide...), bytes.Repeat([]byte(" "), inputLimit-len(wide))...)
	for _, tc := range []struct {
		name string
		data []byte
	}{{"one_group", []byte(sample(t0))}, {"32_groups", wide}, {"2MiB_input_cap", padded}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.data)))
			for i := 0; i < b.N; i++ {
				if _, e := project(tc.data, t0); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
