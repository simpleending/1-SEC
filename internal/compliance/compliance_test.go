package compliance

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/builtin"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

// unknownNames returns what a mapping names that does not exist.
func unknownNames(f Framework, modules, checks []string) []string {
	var bad []string
	for _, q := range f.Requirements {
		for _, name := range q.Modules {
			if !slices.Contains(modules, name) {
				bad = append(bad, f.Key+" "+q.ID+": module "+name)
			}
		}
		for _, id := range q.Checks {
			if !slices.Contains(checks, id) {
				bad = append(bad, f.Key+" "+q.ID+": host check "+id)
			}
		}
	}
	return bad
}

func TestMappingNamesOnlyWhatExists(t *testing.T) {
	var modules []string
	for _, m := range builtin.New() {
		modules = append(modules, m.Name())
	}
	checks := hostcheck.IDs()
	for _, f := range Frameworks {
		for _, bad := range unknownNames(f, modules, checks) {
			t.Error(bad)
		}
		seen := map[string]bool{}
		for _, q := range f.Requirements {
			if seen[q.ID] || q.ID == "" || q.About == "" || len(q.Modules)+len(q.Checks) == 0 {
				t.Errorf("%s: bad requirement %q", f.Key, q.ID)
			}
			seen[q.ID] = true
		}
		if len(f.Requirements) == 0 || len(f.NotCovered) == 0 {
			t.Errorf("%s: no requirements or no gaps", f.Key)
		}
	}
	for _, key := range []string{"pci", "hipaa", "soc2", "nist", "iso27001"} {
		if _, ok := ByKey(key); !ok {
			t.Error("missing", key)
		}
	}
	// The check above can fail.
	wrong := Framework{Key: "x", Requirements: []Requirement{{ID: "1", Modules: []string{"no_such_module"}, Checks: []string{"no-such-check"}}}}
	if got := unknownNames(wrong, modules, checks); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestBuild(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	since := now.AddDate(0, 0, -7)
	f := Framework{Key: "t", Requirements: []Requirement{
		{ID: "1", Modules: []string{"a", "b", "c", "d", "gone"}, Checks: []string{"firewall", "other-system"}},
		{ID: "2", Checks: []string{"aslr"}},
	}}
	e := Evidence{
		Modules: map[string]Module{
			"a": {Enabled: true, Activity: "quiet", Events: 3},
			"b": {Enabled: true, Activity: "quiet"},
			"c": {Enabled: false, Activity: "not_running"},
			"d": {Enabled: true, Activity: "failing", Events: 2},
		},
		Alerts: []Alert{
			{Module: "a", At: now.Add(-time.Hour)},
			{Module: "a", At: since.Add(-time.Second)}, // before the period
			{Module: "z", At: now},                     // another module
			{Module: "host_check", At: now, Checks: []string{"aslr"}},
		},
		Host: []hostcheck.Result{{ID: "firewall", Status: "fail"}, {ID: "aslr", Status: "pass"}},
	}
	r := Build(f, e, since, now)
	var states []string
	for _, m := range r.Requirements[0].Modules {
		states = append(states, m.State)
	}
	if got := strings.Join(states, " "); got != "receiving_data no_data_yet disabled failing unknown" {
		t.Error(got)
	}
	first, second := r.Requirements[0], r.Requirements[1]
	if *first.Alerts != 1 || *second.Alerts != 1 || len(first.Checks) != 1 || first.Checks[0].Status != "fail" {
		t.Errorf("%+v %+v", first, second)
	}
	// A zero that says nothing is left out.
	r = Build(f, Evidence{Alerts: []Alert{}, Host: e.Host}, since, now)
	if r.Requirements[0].Alerts == nil || r.Requirements[1].Alerts != nil {
		t.Errorf("%+v", r.Requirements)
	}
	// Without the engine nothing is zero: it is unknown.
	r = Build(f, Evidence{}, since, now)
	if r.Requirements[0].Alerts != nil || r.Requirements[0].Modules[0].State != "unknown" || r.Notice == "" {
		t.Errorf("%+v", r.Requirements[0])
	}
}
