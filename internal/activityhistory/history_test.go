//go:build linux

package activityhistory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func sample(at time.Time) string {
	s := at.Format(time.RFC3339Nano)
	return fmt.Sprintf(`{"activity":{"retained":3,"retained_relationship_conflicts":1,"total_groups":1,"groups":[{"relationship":"request","provenance":"reported","samples":2,"kinds":["request","network"],"first_receipt":%q,"last_receipt":%q,"alert_ids":["private-uuid"],"recent_sequences":[777]}],"files":{"path":"private-file"}},"sources":[{"ip":"private-address"}]}`, s, s)
}
func run(t *testing.T, dir, cmd, in string, at time.Time) (string, error) {
	t.Helper()
	var b bytes.Buffer
	e := Run([]string{cmd, dir}, strings.NewReader(in), &b, func() time.Time { return at })
	return b.String(), e
}
func private(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}
func TestHistorySaveRestartAndRedaction(t *testing.T) {
	d := private(t)
	raw := sample(t0)
	if _, err := run(t, d, "save", raw, t0); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(d)
	if len(entries) != 1 {
		t.Fatal(entries)
	}
	blob, e := os.ReadFile(filepath.Join(d, entries[0].Name()))
	if e != nil {
		t.Fatal(e)
	}
	out, e := run(t, d, "show", "", t0.Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	for _, txt := range []string{out, string(blob)} {
		if !json.Valid([]byte(txt)) || !strings.Contains(txt, "historical_advisory_only") || !strings.Contains(txt, "unverified_relationship") || !strings.Contains(txt, "reported") || !strings.Contains(txt, "retained_conflicts") {
			t.Fatal(txt)
		}
		for _, key := range []string{"private-", "alert_ids", "recent_sequences", "tenant", "777"} {
			if strings.Contains(txt, key) {
				t.Fatalf("%s escaped", key)
			}
		}
	}
	if _, err := run(t, d, "save", raw, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	blob2, _ := os.ReadFile(filepath.Join(d, entries[0].Name()))
	if !bytes.Equal(blob, blob2) {
		t.Fatal("identical checkpoint refreshed")
	}
	if _, err := run(t, d, "show", "", t0.Add(-time.Second)); err == nil {
		t.Fatal("clock rollback trusted")
	}
	if _, err := run(t, d, "show", "", t0.Add(24*time.Hour)); err == nil {
		t.Fatal("expired checkpoint exposed")
	}
}
func TestHistoryRejectsBadInputWithoutReplacing(t *testing.T) {
	d := private(t)
	s := sample(t0)
	if _, e := run(t, d, "save", s, t0); e != nil {
		t.Fatal(e)
	}
	before, _ := run(t, d, "show", "", t0)
	for _, bad := range []string{`{}`, `{"status":"not_started"}`, s + `{}`, strings.Repeat(" ", 2097153), strings.Replace(s, `"reported"`, `"unknown payload"`, 1), strings.Replace(s, `"samples":2`, `"samples":4`, 1), strings.Replace(s, `"total_groups":1`, `"total_groups":2`, 1), strings.Replace(s, `"retained_relationship_conflicts":1`, `"retained_relationship_conflicts":null`, 1), sample(t0.Add(time.Hour))} {
		if _, e := run(t, d, "save", bad, t0); e == nil {
			t.Fatal("accepted malformed, future or incomplete input")
		}
	}
	after, _ := run(t, d, "show", "", t0)
	if before != after {
		t.Fatal("lost last known good checkpoint")
	}
}
func TestHistoryStoreBoundsAndFileIdentity(t *testing.T) {
	d := private(t)
	next := private(t)
	s := sample(t0)
	if _, e := run(t, d, "save", s, t0); e != nil {
		t.Fatal(e)
	}
	a, _ := os.ReadDir(d)
	p := filepath.Join(d, a[0].Name())
	old, _ := os.ReadFile(p)
	if e := os.WriteFile(filepath.Join(next, "untouched"), []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(next, "untouched"), p); e != nil {
		t.Fatal(e)
	}
	for _, op := range []string{"save", "show"} {
		if _, e := run(t, d, op, s, t0); e == nil {
			t.Fatal("accepted symlink", op)
		}
	}
	u, _ := os.ReadFile(filepath.Join(next, "untouched"))
	if string(u) != "untouched" {
		t.Fatal("changed external file")
	}
	os.Remove(p)
	os.WriteFile(p, old, 0600)
	if e := os.Link(p, filepath.Join(next, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e := run(t, d, "show", "", t0); e == nil {
		t.Fatal("accepted multiply-linked file")
	}
	os.Remove(filepath.Join(next, "alias"))
	os.Chmod(d, 0755)
	if _, e := run(t, d, "show", "", t0); e == nil {
		t.Fatal("accepted public directory")
	}
}

func TestHistoryStaleEvidenceEmptyAndReordered(t *testing.T) {
	d := private(t)
	empty := `{"activity":{"retained":0,"retained_relationship_conflicts":0,"total_groups":0,"groups":[]}}`
	if _, e := run(t, d, "save", empty, t0); e != nil {
		t.Fatal(e)
	}
	if _, e := run(t, d, "save", sample(t0), t0.Add(15*time.Minute)); e == nil {
		t.Fatal("stale source considered current")
	}
	if _, e := run(t, d, "save", sample(t0), t0); e != nil {
		t.Fatal(e)
	}
	before, e := run(t, d, "show", "", t0)
	if e != nil {
		t.Fatal(e)
	}
	swapped := strings.Replace(sample(t0), `"request","network"`, `"network","request"`, 1)
	msg, e := run(t, d, "save", swapped, t0.Add(time.Second))
	if e != nil || !strings.Contains(msg, "Unchanged") {
		t.Fatal(msg, e)
	}
	after, _ := run(t, d, "show", "", t0)
	if before != after {
		t.Fatal("reordered content restamped")
	}
	wrong := strings.Replace(sample(t0), `"retained_relationship_conflicts":1`, `"retained_relationship_conflicts":2`, 1)
	if _, e := run(t, d, "save", wrong, t0); e == nil {
		t.Fatal("contradictory row counted as link")
	}
}
func TestHistoryInterruptedStageAndMalformedDisk(t *testing.T) {
	d := private(t)
	s := sample(t0)
	if _, e := run(t, d, "save", s, t0); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, stageName), []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := run(t, d, "show", "", t0); e != nil {
		t.Fatal("prior checkpoint lost on interrupted staging", e)
	}
	if _, e := run(t, d, "save", sample(t0.Add(time.Minute)), t0.Add(time.Minute)); e != nil {
		t.Fatal("did not recover staged write", e)
	}
	ent, e := os.ReadDir(d)
	if e != nil || len(ent) != 1 {
		t.Fatal(ent, e)
	}
	file := filepath.Join(d, finalName)
	raw, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"schema":1`, `"schema":0`, 1), strings.Replace(string(raw), `"retained_conflicts":1,`, "", 1), string(raw) + "{}"} {
		if e = os.WriteFile(file, []byte(bad), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := run(t, d, "show", "", t0.Add(time.Minute)); e == nil {
			t.Fatal("unrecognized stored content served")
		}
		if _, e := run(t, d, "save", s, t0.Add(time.Minute)); e == nil {
			t.Fatal("unrecognized file overwritten")
		}
	}
}
