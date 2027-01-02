package collect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/clustercheck"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
	"github.com/rs/zerolog"
)

// look is what one run of the cluster check gives: "check severity resource" in each line.
func look(lines ...string) *filecheck.Report {
	r := &filecheck.Report{Cluster: true, Checks: map[string]filecheck.Counts{"k8s-run-as-root": {Pass: 1}}}
	for _, line := range lines {
		part := strings.SplitN(line, " ", 3)
		f := filecheck.Finding{Check: part[0], Severity: part[1], Resource: part[2], Status: filecheck.Fail, Detail: "detail of " + part[0]}
		counts := r.Checks[f.Check]
		switch part[1] {
		case "unknown":
			f.Status, f.Severity = filecheck.Unknown, "medium"
			counts.Unknown++
			r.Summary.Unknown++
		case "system":
			f.System, f.Severity = true, "high"
			r.System.Fail++
		default:
			counts.Fail++
			r.Summary.Fail++
		}
		r.Checks[f.Check] = counts
		r.Findings = append(r.Findings, f)
	}
	return r
}

func TestClusterPosture(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	folder := t.TempDir()
	var next *filecheck.Report
	var broken error
	name := "shop"
	open := func() *ClusterPostureCollector {
		c := NewClusterPostureCollector("/read.conf", "")
		c.useStateDir(folder)
		c.now = func() time.Time { return now }
		c.accepted = []core.AcceptedFinding{{Finding: "k8s-privileged", Resource: "DaemonSet net/agent", Reason: "the network needs it", Until: "2027-03-01"}}
		c.run = func(_ context.Context, o clustercheck.Options) (*filecheck.Report, string, error) {
			if o.Kubeconfig != "/read.conf" || o.Pod {
				t.Errorf("asked with %+v", o)
			}
			return next, name, broken
		}
		if err := c.load(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := open()
	want := func(what, state string, alerts []string, lines ...string) *ClusterPostureReport {
		t.Helper()
		next = look(lines...)
		manager := cloudposture.New()
		pipeline := startModule(t, manager, map[string]interface{}{})
		if got := c.poll(t.Context(), manager.HandleEvent, zerolog.Nop()); got != state {
			t.Errorf("%s: %s, want %s", what, got, state)
		}
		got := []string{}
		for _, a := range pipeline.GetAlerts(core.SeverityInfo, 100) {
			got = append(got, a.Type+" "+a.Severity.String()+" "+a.Description)
		}
		slices.Sort(got)
		if len(got) != len(alerts) {
			t.Errorf("%s: %d alerts %q", what, len(got), got)
			return c.postureReport(now)
		}
		for i := range alerts {
			for _, word := range strings.Split(alerts[i], "|") {
				if !strings.Contains(got[i], word) {
					t.Errorf("%s: %q is missing in %s", what, word, got[i])
				}
			}
		}
		return c.postureReport(now)
	}
	const agent, old, low = "k8s-privileged high DaemonSet net/agent, container a", "k8s-host-pid high Deployment shop/old", "k8s-service-open low Service shop/web"
	r := want("the first look", "current", []string{"cluster_first_look HIGH|cluster shop|1 settings with high and 1 with medium|Deployment shop/old (k8s-host-pid)"},
		agent, old, low, "k8s-rbac-everyone medium ClusterRoleBinding x", "k8s-privileged system Pod kube-system/proxy")
	if r.OpenTotal != 3 || r.OpenHigh != 1 || r.OpenMedium != 1 || r.AcceptedTotal != 1 || r.OfTheCluster != 1 {
		t.Errorf("%+v", r)
	}
	for _, check := range r.Checks {
		if want := map[string]string{"k8s-run-as-root": "pass", "k8s-host-pid": "fail", "k8s-service-open": "fail", "k8s-rbac-everyone": "fail", "k8s-privileged": "pass"}[check.Check]; check.Result != want {
			t.Errorf("%+v, want %s", check, want)
		}
	}
	want("nothing new, and a low one", "current", nil, agent, old, low, "k8s-rbac-everyone medium ClusterRoleBinding x", "k8s-service-open low Service shop/b")

	c = open() // the memory survives a restart
	bad := []string{"k8s-privileged high Pod shop/miner, container c", "k8s-run-as-root medium Pod shop/miner, container c", "k8s-privileged high Pod shop/miner, container d"}
	r = want("one object with several faults gives one alert", "current", []string{"cluster_setting HIGH|Pod shop/miner|k8s-privileged|k8s-run-as-root|detail of k8s-privileged"}, append(bad, agent, old)...)
	if len(r.Resolved) != 3 || r.OpenTotal != 4 {
		t.Errorf("%+v", r)
	}
	r = want("what is not seen is not gone when something is unknown", "partial", nil, "k8s-privileged unknown Pod", agent, old)
	if r.OpenTotal != 3 || r.Open[0].Seen && r.Open[1].Seen || len(r.Resolved) != 4 {
		t.Errorf("%+v", r)
	}
	want("gone", "current", nil, agent, old)
	now = now.Add(24 * time.Hour)
	want("back after a day", "current", nil, append(bad, agent, old)...)
	want("gone again", "current", nil, agent, old)
	now = now.Add(8 * 24 * time.Hour)
	want("back after a week", "current", []string{"cluster_setting HIGH|Pod shop/miner"}, append(bad, agent, old)...)

	want("pods with made-up names are one family", "current", []string{"cluster_setting HIGH|build-x7k2m"}, old, "k8s-privileged high Pod ci/build-x7k2m, container c", "k8s-privileged high Pod ci/build-zzzzz, container c")
	want("the next one of the family", "current", nil, old, "k8s-privileged high Pod ci/build-29847300-bbbbb, container c")

	var many []string
	for i := range 30 {
		many = append(many, fmt.Sprintf("k8s-privileged high Deployment big/app-%d, container c", i))
	}
	next = look(many...)
	c.memory.Gone = nil
	sent := 0
	fail := func(*core.SecurityEvent) error {
		if sent++; sent > 2 {
			return errors.New("full")
		}
		return nil
	}
	if state := c.poll(t.Context(), fail, zerolog.Nop()); state != "publish_failed" || sent != 3 {
		t.Errorf("%s after %d", state, sent)
	}
	sent = 0
	count := func(e *core.SecurityEvent) error {
		if sent++; sent == 20 && !strings.Contains(e.Summary, "app-9") {
			t.Error(e.Summary)
		}
		return nil
	}
	if state := c.poll(t.Context(), count, zerolog.Nop()); state != "current" || sent != 20 {
		t.Errorf("the rest came with %d events, %s", sent, state)
	}

	now = now.AddDate(0, 3, 0)
	want("the end of an accepted finding", "current", []string{"cluster_setting HIGH|DaemonSet net/agent"}, agent)
	name = "other"
	want("another cluster begins again", "current", []string{"cluster_first_look HIGH|cluster other"}, old)
	broken = errors.New("no answer")
	before := c.memory
	if state := c.poll(t.Context(), count, zerolog.Nop()); state != "fetch_failed" || len(c.memory.Open) != len(before.Open) {
		t.Error("a cluster that does not answer changed the findings:", state)
	}
}

func TestClusterFindingThatGetsWorseIsToldAgain(t *testing.T) {
	level := ""
	c := NewClusterPostureCollector("/read.conf", "")
	c.run = func(context.Context, clustercheck.Options) (*filecheck.Report, string, error) {
		return look("k8s-service-open " + level + " Service shop/web"), "shop", nil
	}
	sent := 0
	for i, step := range []struct {
		level string
		sent  int
	}{{"low", 0}, {"low", 0}, {"high", 1}, {"high", 1}, {"medium", 1}} {
		level = step.level
		state := c.poll(t.Context(), func(*core.SecurityEvent) error { sent++; return nil }, zerolog.Nop())
		if state != "current" || sent != step.sent {
			t.Errorf("look %d, %s: %d events, %s", i+1, level, sent, state)
		}
	}
}

func TestClusterPostureSettings(t *testing.T) {
	check := func(kind, finding string) error {
		return core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: kind, LogPath: "pod"}},
			AcceptedFindings: []core.AcceptedFinding{{Finding: finding, Resource: "x", Reason: "on purpose", Until: "2027-03-01"}}}.Validate()
	}
	if err := check("cluster_posture", "k8s-privileged"); err != nil {
		t.Error(err)
	}
	for kind, finding := range map[string]string{"aws_posture": "k8s-privileged", "cluster_posture": "open_ingress", "json": "k8s-privileged"} {
		if check(kind, finding) == nil {
			t.Errorf("%s with %s was taken", kind, finding)
		}
	}
	if check("cluster_posture", "docker-root-user") == nil {
		t.Error("a check of files was taken")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBECONFIG", "/somewhere")
	c := NewClusterPostureCollector("pod", "")
	if _, _, err := clustercheck.Run(t.Context(), c.options()); err == nil || !strings.Contains(err.Error(), "does not run in a pod") {
		t.Error(err)
	}
}
