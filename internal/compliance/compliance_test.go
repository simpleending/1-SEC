package compliance

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/awsfindings"
	"github.com/1sec-project/1sec/internal/builtin"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/githubcheck"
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
	// Every check of settings belongs to exactly one topic.
	places := map[string]int{}
	for topic, names := range topics {
		for _, name := range names {
			places[name]++
		}
		if !slices.ContainsFunc(Frameworks, func(f Framework) bool {
			return slices.ContainsFunc(f.Requirements, func(q Requirement) bool { return slices.Contains(q.Topics, topic) })
		}) {
			t.Errorf("no requirement is about %s", topic)
		}
	}
	all := slices.Concat(awsfindings.IDs(), filecheck.IDs())
	for _, r := range githubcheck.Rules() {
		all = append(all, r.ID)
	}
	for _, id := range all {
		if places[id] != 1 {
			t.Errorf("%s is in %d topics, want 1", id, places[id])
		}
		delete(places, id)
	}
	for name := range places {
		t.Errorf("the check %s does not exist", name)
	}
	for _, f := range Frameworks {
		for _, q := range f.Requirements {
			for _, topic := range q.Topics {
				if topics[topic] == nil {
					t.Errorf("%s %s: no topic %q", f.Key, q.ID, topic)
				}
			}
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

func TestSettings(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	report := &filecheck.Report{Cluster: true, Made: now.Add(-time.Hour), Checks: map[string]filecheck.Counts{
		"k8s-service-open": {Pass: 3}, "k8s-host-port": {Fail: 1, Pass: 2}, "k8s-host-network": {Fail: 1}, "k8s-network-policy-open": {Pass: 1, Unknown: 1}, "k8s-service-external-ips": {Pass: 1, Skipped: 1}},
		Findings: []filecheck.Finding{{Check: "k8s-host-port", Status: filecheck.Fail}, {Check: "k8s-host-network", Status: filecheck.Fail, System: true}, {Check: "k8s-network-policy-open", Status: filecheck.Unknown}}}
	f := Framework{Key: "t", Requirements: []Requirement{{ID: "1", Topics: []string{topicNetwork}}, {ID: "2", Topics: []string{topicLogging}}, {ID: "3"}}}
	look := func(s ...Settings) []Line {
		return Build(f, Evidence{Settings: s}, now.AddDate(0, 0, -7), now).Requirements
	}
	lines := look(FromReport(report, "read.json"))
	if len(lines[0].Settings) != 1 || len(lines[1].Settings) != 0 || lines[1].Settings == nil || len(lines[2].Topics) != 0 {
		t.Fatalf("%+v", lines)
	}
	got := lines[0].Settings[0]
	if got.Source != "cluster (read.json)" || got.Pass != 2 || got.Fail != 1 || got.Unknown != 1 || got.Accepted != 1 || !slices.Equal(got.Failed, []string{"k8s-host-port"}) || !got.At.Equal(report.Made) {
		t.Errorf("%+v", got)
	}
	// A pass never counts when its result is old, has no date or is not complete.
	for what, change := range map[string]func(*filecheck.Report){
		"old":     func(r *filecheck.Report) { r.Made = now.AddDate(0, 0, -8) },
		"no date": func(r *filecheck.Report) { r.Made = time.Time{} },
		"part":    func(r *filecheck.Report) { r.Dropped = 1 },
	} {
		changed := *report
		change(&changed)
		if got := look(FromReport(&changed, "x"))[0].Settings[0]; got.Pass != 0 || got.Fail != 1 || got.Unknown != 3 || got.Stale == "" {
			t.Errorf("%s: %+v", what, got)
		}
	}
}
