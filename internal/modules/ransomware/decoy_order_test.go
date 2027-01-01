package ransomware

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// A decoy is often the first file that an attack meets. Its alert must never
// hide the encryption that follows, or keep it from being stopped.
func TestMassEncryptionAfterADecoyIsToldAndStopped(t *testing.T) {
	locker := &core.ProcessRun{PID: 4711, Start: 5, Name: "locker", Path: "/tmp/locker"}
	other := &core.ProcessRun{PID: 4712, Start: 6, Name: "cleaner", Path: "/tmp/cleaner"}
	encrypt := func(path string) error { return os.WriteFile(path, noise(3000), 0o600) }
	rename := func(path string) error { return os.Rename(path, filepath.Join(filepath.Dir(path), "moved.csv")) }
	type touch struct {
		by *core.ProcessRun
		do func(string) error
	}
	for _, c := range []struct {
		name           string
		before         []touch
		during         []touch // after five lost files
		alerts         int
		locker, others int // kill records in dry run
	}{
		{"no decoy", nil, nil, 1, 1, 0},
		{"encrypted first", []touch{{locker, encrypt}}, nil, 1, 1, 0},
		{"renamed first", []touch{{locker, rename}}, nil, 2, 1, 0},
		{"deleted first", []touch{{locker, os.Remove}}, nil, 2, 1, 0},
		{"deleted by another program", []touch{{other, os.Remove}}, nil, 2, 1, 0},
		{"renamed by another program", []touch{{other, rename}}, nil, 2, 1, 0},
		{"deleted by an unknown program", []touch{{nil, os.Remove}}, nil, 2, 1, 0},
		{"encrypted by an unknown program", []touch{{nil, encrypt}}, nil, 2, 1, 0},
		{"encrypted by another program", []touch{{other, encrypt}}, nil, 2, 1, 1},
		{"one deleted, one encrypted", []touch{{locker, os.Remove}, {locker, encrypt}}, nil, 2, 1, 0},
		{"deleted by another program during the attack", nil, []touch{{other, os.Remove}}, 2, 1, 0},
		{"deleted by the program during the attack", nil, []touch{{locker, os.Remove}}, 1, 1, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDocFixture(t, false)
			files := d.documents(40)
			cfg := core.DefaultConfig()
			cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
				"watch_documents": []any{d.dir}, "canary_dirs": []any{d.path("letters")}, "stop_program": true, "encryption_threshold": 10,
				"canary_state_file": filepath.Join(t.TempDir(), "s.json"), "canary_check_seconds": 3600}}
			cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: true, Policies: map[string]core.ResponsePolicyYAML{
				ModuleName: {Enabled: true, MinSeverity: "HIGH", MaxActionsPerMin: 50, Actions: []core.ResponseRuleYAML{{Action: "kill_process", MinSeverity: "CRITICAL"}}}}}
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
			response := core.NewResponseEngine(zerolog.Nop(), nil, pipeline, cfg)
			var alerts []string
			pipeline.AddHandler(func(a *core.Alert) {
				alerts = append(alerts, a.Type+": "+a.Description)
				response.HandleAlertForTest(a)
			})
			module := New()
			if err := module.Start(context.Background(), nil, pipeline, cfg); err != nil {
				t.Fatal(err)
			}
			_ = module.Stop() // this test speaks for the system
			d.w = module.documents
			d.w.still, d.w.settle, d.w.search = 0, 0, nil
			d.learn()
			m := module.canaries
			m.hold = 0
			clear(m.seen)
			play := func(list []touch) {
				for n, a := range list {
					file := m.files[n]
					if a.by != nil {
						m.seen[filepath.Base(file.Path)] = a.by
					}
					if err := a.do(file.Path); err != nil {
						t.Fatal(err)
					}
					m.scan()
				}
			}
			play(c.before)
			d.run = locker
			for n, f := range files {
				if n == 5 {
					play(c.during)
				}
				d.write(f, noise(5000))
			}
			time.Sleep(50 * time.Millisecond)
			got := map[string]int{}
			for _, r := range response.GetRecords(100, ModuleName) {
				got[r.Target]++
			}
			if len(alerts) != c.alerts || got["4711"] != c.locker || got["4712"] != c.others {
				t.Errorf("%d alerts, kill records %v: %q", len(alerts), got, alerts)
			}
		})
	}
}

// lateSearch finds the program only with a later search.
type lateSearch struct {
	calls atomic.Int32
	after int32
	run   core.ProcessRun
}

func (s *lateSearch) glance() {}

func (s *lateSearch) find(context.Context, string, time.Time, func(string) bool) (core.ProcessRun, bool) {
	return s.run, s.calls.Add(1) >= s.after
}

func TestTheSearchForTheProgramGoesOnWithTheAttack(t *testing.T) {
	for _, c := range []struct {
		after    int32
		alerts   int
		searches int32
	}{{1, 1, 1}, {3, 2, 3}, {1000, 1, maxSearches}} {
		d := newDocFixture(t, false)
		files := d.documents(200)
		d.learn()
		d.run = nil // Windows does not say it
		s := &lateSearch{after: c.after, run: core.ProcessRun{PID: 4711, Start: 5, Name: "locker"}}
		d.w.search, d.w.run = s, func(f func()) { d.later = append(d.later, f) }
		for _, f := range files {
			d.write(f, noise(3000))
			for _, f := range d.later {
				f()
			}
			d.later = nil
			d.clock = d.clock.Add(500 * time.Millisecond)
		}
		if got := s.calls.Load(); len(d.found) != c.alerts || got != c.searches {
			t.Fatalf("name after %d searches: %d alerts and %d searches, want %d and %d: %+v", c.after, len(d.found), got, c.alerts, c.searches, d.found)
		}
		if last := d.found[len(d.found)-1]; (last.run != nil) != (c.after < 1000) || last.severity != core.SeverityCritical {
			t.Fatalf("the last alert: %+v", last)
		}
	}
}
