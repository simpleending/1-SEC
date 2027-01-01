package ransomware

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type backupFixture struct {
	t     *testing.T
	dir   string
	w     *backupWatch
	found []backupFinding
	clock time.Time
}

func newBackupFixture(t *testing.T, entry map[string]any) *backupFixture {
	t.Helper()
	b := &backupFixture{t: t, dir: t.TempDir(), clock: time.Now()}
	entry["name"] = "office"
	if name, ok := entry["path"].(string); ok {
		entry["path"] = filepath.Join(b.dir, name)
	}
	if name, ok := entry["restore_test_file"].(string); ok {
		entry["restore_test_file"] = filepath.Join(b.dir, name)
	}
	plans, err := backupSettings(map[string]any{"backups": []any{entry}})
	if err != nil {
		t.Fatal(err)
	}
	b.w = newBackupWatch(plans, filepath.Join(b.dir, "state.json"), func(f backupFinding) { b.found = append(b.found, f) })
	b.w.now = func() time.Time { return b.clock }
	return b
}

func (b *backupFixture) file(name, data string, age time.Duration) {
	b.t.Helper()
	path := filepath.Join(b.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		b.t.Fatal(err)
	}
	at := b.clock.Add(-age)
	if err := os.Chtimes(path, at, at); err != nil {
		b.t.Fatal(err)
	}
}

func (b *backupFixture) check() (kinds string) {
	b.found = nil
	b.w.check(context.Background())
	for _, f := range b.found {
		kinds += f.kind + " "
	}
	return strings.TrimSpace(kinds)
}

func stamp(age time.Duration) string { return time.Now().Add(-age).Format(time.RFC3339Nano) }

func TestBackupStates(t *testing.T) {
	const day = 24 * time.Hour
	restic := func(ages ...time.Duration) string {
		var list []string
		for n, age := range ages {
			list = append(list, fmt.Sprintf(`{"time":%q,"hostname":"pc%d","paths":["/home"],"id":"%d"}`, stamp(age), n+1, n))
		}
		return "[" + strings.Join(list, ",") + "]"
	}
	borg := func(name string, age time.Duration) string {
		return fmt.Sprintf(`{"archives":[{"name":"old","start":%q},{"name":%q,"start":%q}],"repository":{}}`,
			time.Now().Add(-90*day).Format("2006-01-02T15:04:05.000000"), name, time.Now().Add(-age).Format("2006-01-02T15:04:05.000000"))
	}
	for name, c := range map[string]struct {
		from, file, data string
		age              time.Duration
		more             map[string]any
		state, alert     string
	}{
		"new file":                {from: "folder", file: "b/x.tar", data: "x", age: time.Hour, state: "current"},
		"old file":                {from: "folder", file: "b/x.tar", data: "x", age: 9 * day, state: "old", alert: "backup_old"},
		"old file, longer plan":   {from: "folder", file: "b/x.tar", data: "x", age: 9 * day, more: map[string]any{"max_age_hours": 24 * 10}, state: "current"},
		"only an empty file":      {from: "folder", file: "b/x.tar", data: "", state: "missing", alert: "backup_missing"},
		"file from the future":    {from: "folder", file: "b/x.tar", data: "x", age: -30 * day, state: "unknown", alert: "backup_unknown"},
		"no folder":               {from: "folder", file: "c", data: "x", state: "unknown", alert: "backup_unknown"},
		"restic, new":             {from: "restic", file: "b", data: restic(2 * time.Hour), state: "current"},
		"restic, old":             {from: "restic", file: "b", data: restic(5 * day), state: "old", alert: "backup_old"},
		"restic, one host is old": {from: "restic", file: "b", data: restic(time.Hour, 5*day), state: "old", alert: "backup_old"},
		"restic, only this host":  {from: "restic", file: "b", data: restic(time.Hour, 5*day), more: map[string]any{"match": "PC1"}, state: "current"},
		"restic, empty list":      {from: "restic", file: "b", data: "[]", state: "missing", alert: "backup_missing"},
		"restic, null":            {from: "restic", file: "b", data: "null", state: "missing", alert: "backup_missing"},
		"restic, cut off":         {from: "restic", file: "b", data: `[{"time":"2026-`, state: "unknown", alert: "backup_unknown"},
		"restic, other content":   {from: "restic", file: "b", data: `{"message":"wrong password"}`, state: "unknown", alert: "backup_unknown"},
		"restic, no record":       {from: "restic", file: "other", data: "", state: "unknown", alert: "backup_unknown"},
		"borg, new":               {from: "borg", file: "b", data: borg("pc-1", 3*time.Hour), state: "current"},
		"borg, old":               {from: "borg", file: "b", data: borg("pc-1", 5*day), state: "old", alert: "backup_old"},
		"borg, interrupted":       {from: "borg", file: "b", data: borg("pc-1.checkpoint", time.Hour), state: "old", alert: "backup_old"},
		"borg, other name":        {from: "borg", file: "b", data: borg("pc-1", time.Hour), more: map[string]any{"match": "nas-"}, state: "missing", alert: "backup_missing"},
		"borg, not a list":        {from: "borg", file: "b", data: `{"repository":{}}`, state: "unknown", alert: "backup_unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			entry := map[string]any{"from": c.from, "path": "b", "restore_test_days": 0.0}
			for k, v := range c.more {
				entry[k] = v
			}
			b := newBackupFixture(t, entry)
			b.file(c.file, c.data, c.age)
			if got := b.check(); got != c.alert {
				t.Errorf("alert %q, want %q: %+v", got, c.alert, b.found)
			}
			if got := b.w.snapshot()[0]; got.State != c.state {
				t.Errorf("status %+v, want %s", got, c.state)
			}
		})
	}
}

func TestBackupAlertsOnceADay(t *testing.T) {
	b := newBackupFixture(t, map[string]any{"from": "folder", "path": "b", "restore_test_days": 0})
	b.file("b/x.tar", "x", 9*24*time.Hour)
	if got := b.check(); got != "backup_old" {
		t.Fatal(got)
	}
	again := newBackupWatch(b.w.plans, b.w.stateFile, b.w.report) // the engine starts again
	again.load()
	again.now = b.w.now
	b.w = again
	for range 23 {
		b.clock = b.clock.Add(time.Hour)
		if got := b.check(); got != "" {
			t.Fatalf("a second alert on the same day: %s", got)
		}
	}
	b.clock = b.clock.Add(time.Hour)
	if got := b.check(); got != "backup_old" {
		t.Fatalf("the next day: %q", got)
	}
}

func TestABackupThatDisappears(t *testing.T) {
	b := newBackupFixture(t, map[string]any{"from": "folder", "path": "b", "restore_test_days": 0})
	b.file("b/new.tar", "x", time.Hour)
	b.file("b/old.tar", "x", 20*time.Hour)
	if got := b.check(); got != "" {
		t.Fatal(got)
	}
	_ = os.Remove(filepath.Join(b.dir, "b", "new.tar"))
	if got := b.check(); got != "backup_gone" {
		t.Fatalf("the newest is gone: %q", got)
	}
	_ = os.Remove(filepath.Join(b.dir, "b", "old.tar"))
	if got := b.check(); got != "" {
		t.Fatalf("the same story told twice: %q", got)
	}
	// A disk that is not connected says nothing about the backups on it.
	b = newBackupFixture(t, map[string]any{"from": "folder", "path": "b", "restore_test_days": 0})
	b.file("b/new.tar", "x", time.Hour)
	b.check()
	_ = os.Rename(filepath.Join(b.dir, "b"), filepath.Join(b.dir, "away"))
	if got, s := b.check(), b.w.snapshot()[0]; got != "" || s.State != "current" || s.Problem == "" {
		t.Fatalf("an absent disk: %q, %+v", got, s)
	}
	b.clock = b.clock.Add(72 * time.Hour)
	if got := b.check(); got != "backup_old" || !strings.Contains(b.found[0].text, "A newer one could exist") {
		t.Fatalf("three days later: %q, %+v", got, b.found)
	}
}

func TestRestoreTests(t *testing.T) {
	b := newBackupFixture(t, map[string]any{"from": "folder", "path": "b", "restore_test_file": "tested", "restore_test_days": 30})
	b.file("b/x.tar", "x", time.Hour)
	if got := b.check(); got != "backup_untested" || b.found[0].severity != core.SeverityLow {
		t.Fatalf("never tested: %q", got)
	}
	b.clock = b.clock.Add(30 * time.Hour)
	b.file("b/x.tar", "x", time.Hour)
	if got := b.check(); got != "" {
		t.Fatalf("the same hint on the next day: %q", got)
	}
	b.clock = b.clock.Add(8 * 24 * time.Hour)
	b.file("b/x.tar", "x", time.Hour)
	b.file("tested", "", 2*24*time.Hour)
	if got := b.check(); got != "" {
		t.Fatalf("tested two days ago: %q", got)
	}
	b.clock = b.clock.Add(40 * 24 * time.Hour)
	b.file("b/x.tar", "x", time.Hour)
	if got := b.check(); got != "backup_untested" || !strings.Contains(b.found[0].text, "is 42 days old") {
		t.Fatalf("tested long ago: %q, %+v", got, b.found)
	}
}

func TestBackupReports(t *testing.T) {
	b := newBackupFixture(t, map[string]any{"from": "report"})
	if got := b.check(); got != "backup_unknown" {
		t.Fatalf("no report yet: %q", got)
	}
	send := func(asset string, backup, test time.Duration, result string) {
		e := core.NewSecurityEvent("api", "backup_status", core.SeverityInfo, "")
		e.Details["asset_id"], e.Details["backup_at"], e.Details["restore_test_at"], e.Details["restore_test_result"] = asset, stamp(backup), stamp(test), result
		b.w.reported(e)
	}
	send("other", time.Hour, time.Hour, "passed")
	send("office", -48*time.Hour, -time.Hour*48, "passed") // times in the future prove nothing
	if s := b.w.snapshot()[0]; b.check() != "" || s.Last != nil {
		t.Fatalf("status %+v", s)
	}
	send("office", time.Hour, time.Hour, "failed")
	if b.check(); b.w.snapshot()[0].State != "current" || b.w.snapshot()[0].Restored != nil {
		t.Fatalf("status %+v", b.w.snapshot()[0])
	}
	send("office", 30*time.Hour, 2*time.Hour, "passed")
	if b.check(); b.w.snapshot()[0].Restored == nil || time.Since(*b.w.snapshot()[0].Last) > 2*time.Hour {
		t.Fatalf("an older report changed the last backup: %+v", b.w.snapshot()[0])
	}
}

func TestWindowsBackupLog(t *testing.T) {
	at, _, err := readWindowsBackup([]byte(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Backup'/><EventID>4</EventID><TimeCreated SystemTime='2026-12-30T01:02:03.1234567Z'/></System></Event>`))
	if err != nil || at.Format("2006-01-02 15:04") != "2026-12-30 01:02" {
		t.Fatal(at, err)
	}
	if _, _, err := readWindowsBackup(nil); err != errNoBackup {
		t.Fatal(err)
	}
	for _, bad := range []string{"x", "<Event>", "<Event><System><EventID>5</EventID><TimeCreated SystemTime='2026-12-30T01:02:03Z'/></System></Event>"} {
		if _, _, err := readWindowsBackup([]byte(bad)); err == nil || err == errNoBackup {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if runtime.GOOS == "windows" { // only reads
		at, _, err := newestWindowsBackup(t.Context())
		t.Log("this computer:", at, err)
	}
}

func TestBackupSettingsAreChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b")
	ok := map[string]any{"name": "a", "from": "folder", "path": path}
	with := func(key string, value any) []any {
		entry := map[string]any{}
		for k, v := range ok {
			entry[k] = v
		}
		entry[key] = value
		return []any{entry}
	}
	if plans, err := backupSettings(map[string]any{"backups": []any{ok}}); err != nil || plans[0].maxAge != 48*time.Hour || plans[0].restoreAge != 180*24*time.Hour {
		t.Fatal(plans, err)
	}
	for name, bad := range map[string]any{
		"not a list": "x", "empty": []any{}, "no entry": []any{"x"}, "twice": []any{ok, ok}, "no name": with("name", ""), "unknown from": with("from", "veeam"),
		"relative": with("path", "b"), "unknown key": with("max_age", 3), "age zero": with("max_age_hours", 0), "age text": with("max_age_hours", "24"),
		"days below zero": with("restore_test_days", -1), "match on a folder": with("match", "x"), "path without use": with("from", "report"), "relative test file": with("restore_test_file", "x"),
	} {
		if _, err := backupSettings(map[string]any{"backups": bad}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
