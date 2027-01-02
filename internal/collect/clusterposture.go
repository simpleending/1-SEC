package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/clustercheck"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/rs/zerolog"
)

// ClusterPostureCollector repeats `1sec check --cluster` while the engine runs. It
// only reads. The first look gives one alert with the sum, and later looks one alert
// for each object that got a new high or medium finding.
//
// Config:
//
//	type: cluster_posture
//	log_path: /etc/1sec/read.conf   (a kubeconfig, or "pod" for the account of this pod)
type ClusterPostureCollector struct {
	pollLoop
	target, tag string
	accepted    []core.AcceptedFinding
	file        string
	memory      clusterMemory
	report      atomic.Pointer[ClusterPostureReport]
	now         func() time.Time
	run         func(context.Context, clustercheck.Options) (*filecheck.Report, string, error)
}

// ClusterAccount is the log_path that stands for the service account of this pod.
const ClusterAccount = "pod"

const (
	clusterInterval  = 6 * time.Hour
	clusterMaxOpen   = 20000
	clusterMaxAlerts = 20                 // in one look; the rest shares the last one
	clusterQuiet     = 7 * 24 * time.Hour // a finding that comes back in this time is no new one
	clusterMaxGone   = 2000
	clusterMaxState  = 16 << 20
)

// clusterRecord is one finding of an object.
type clusterRecord struct {
	Check    string    `json:"check"`
	Severity string    `json:"severity"`
	Resource string    `json:"resource"`
	Detail   string    `json:"detail,omitempty"`
	Since    time.Time `json:"since"`
	Seen     bool      `json:"confirmed"` // in the last look; false when the cluster did not answer everything
	Gone     time.Time `json:"gone,omitzero"`
	Untold   bool      `json:"untold,omitempty"` // its alert did not get out yet
}

// clusterMemory stays between two looks and, with a state folder, over a restart.
type clusterMemory struct {
	Version int             `json:"version"`
	Cluster string          `json:"cluster"`
	Open    []clusterRecord `json:"open"`
	Gone    []clusterRecord `json:"gone"` // newest first
}

// ClusterPostureReport is the part of the status that tells about one cluster.
type ClusterPostureReport struct {
	State         string          `json:"state"`
	Cluster       string          `json:"cluster"`
	LastLook      time.Time       `json:"last_look"`
	Pass          int             `json:"pass"` // objects and checks that are right
	Checks        []ClusterCheck  `json:"checks"`
	Open          []clusterRecord `json:"open"` // the first ones; open_total counts all
	OpenTotal     int             `json:"open_total"`
	OpenHigh      int             `json:"open_high"`
	OpenMedium    int             `json:"open_medium"`
	AcceptedTotal int             `json:"accepted_total"`
	OfTheCluster  int             `json:"findings_of_the_cluster_itself"` // no alert, see 1sec check --cluster
	Resolved      []clusterRecord `json:"resolved"`
	NotKept       int             `json:"findings_not_kept"`
}

// ClusterCheck is pass, fail or unknown. Unknown is never a pass.
type ClusterCheck struct {
	Check    string `json:"check"`
	Result   string `json:"result"`
	Open     int    `json:"open"`
	Accepted int    `json:"accepted"`
}

func NewClusterPostureCollector(target, tag string) *ClusterPostureCollector {
	return &ClusterPostureCollector{pollLoop: pollLoop{interval: clusterInterval, pause: oktaCatchUpPause}, target: strings.TrimSpace(target),
		tag: cmp.Or(tag, "cluster_posture"), now: time.Now, run: clustercheck.Run}
}

func (c *ClusterPostureCollector) Name() string { return "cluster_posture:" + c.target }

func (c *ClusterPostureCollector) options() clustercheck.Options {
	if c.target == ClusterAccount {
		return clustercheck.Options{Pod: true}
	}
	return clustercheck.Options{Kubeconfig: c.target}
}

func (c *ClusterPostureCollector) useStateDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.target + "\x00" + c.tag))
		c.file = filepath.Join(dir, fmt.Sprintf("cluster-posture-%x.json", hash[:16]))
	}
}

func (c *ClusterPostureCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.load(); err != nil {
		return err
	}
	c.pollLoop.start(ctx, func(ctx context.Context) string { return c.poll(ctx, bus.PublishEvent, logger) })
	return nil
}

func (c *ClusterPostureCollector) load() error {
	c.memory = clusterMemory{}
	if err := loadPollState(c.file, &c.memory); err != nil {
		return fmt.Errorf("the saved cluster findings: %w", err)
	}
	if c.memory.Version > 1 || len(c.memory.Open) > clusterMaxOpen {
		return errors.New("the saved cluster findings cannot be used; move the file away to start without them")
	}
	return nil
}

func (c *ClusterPostureCollector) save() error {
	if c.file == "" {
		return nil
	}
	data, err := json.Marshal(c.memory)
	if err != nil {
		return err
	}
	if len(data) > clusterMaxState {
		return fmt.Errorf("the findings need more than %d bytes", clusterMaxState)
	}
	return core.WritePrivateFile(c.file, data)
}

// poll looks once. Its answer is the state of the source.
func (c *ClusterPostureCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) string {
	publish = shortened(publish, logger)
	report, name, err := c.run(ctx, c.options())
	if err != nil {
		if ctx.Err() == nil {
			logger.Error().Err(err).Msg("the cluster could not be checked; nothing is known about it now")
		}
		return "fetch_failed"
	}
	if ctx.Err() != nil {
		return "stopped"
	}
	now := c.now().UTC()
	first := c.memory.Version == 0 || c.memory.Cluster != name
	if first {
		c.memory = clusterMemory{Version: 1, Cluster: name}
	}
	shown, fresh := c.judge(report, now)

	state := "current"
	if report.Incomplete() || report.Summary.Unknown > 0 || shown.NotKept > 0 {
		state = "partial"
	}
	var events []clusterNotice
	if first {
		if shown.OpenHigh+shown.OpenMedium > 0 {
			events = []clusterNotice{{c.firstLook(shown), fresh}}
		}
	} else {
		events = c.changes(fresh)
	}
	for _, e := range events {
		if err := publish(e.event); err != nil {
			logger.Error().Err(err).Msg("a finding about the cluster could not be published; the next look sends it again")
			state = "publish_failed"
			if first {
				c.memory = clusterMemory{} // so the next look is the first again
				return state
			}
			break
		}
		for _, r := range e.records {
			r.Untold = false
		}
	}
	for i := range shown.Resolved {
		if r := &shown.Resolved[i]; r.Gone.Equal(now) {
			logger.Info().Str("check", r.Check).Str("resource", r.Resource).Msg("a finding about the cluster is resolved")
		}
	}
	if err := c.save(); err != nil {
		logger.Error().Err(err).Msg("the cluster findings could not be stored; a restart begins with a first look again")
	}
	shown.Open = slices.Clone(c.memory.Open[:min(len(c.memory.Open), awsMaxShown)])
	c.report.Store(shown)
	return state
}

// podSuffix is what Kubernetes puts behind the names of pods and jobs that something
// makes again and again. Such a family is one thing.
var podSuffix = regexp.MustCompile(`(-[bcdfghjklmnpqrstvwxz2456789]{5}|-[0-9]{6,12})+$`)

// key tells findings apart. The number of a container stays in it.
func (r *clusterRecord) key() string {
	object, rest, _ := strings.Cut(r.Resource, ",")
	if strings.HasPrefix(object, "Pod ") || strings.HasPrefix(object, "Job ") {
		object = podSuffix.ReplaceAllString(object, "")
	}
	return strings.Join([]string{r.Check, object, rest}, "\x00")
}

func (r *clusterRecord) object() string {
	object, _, _ := strings.Cut(r.Resource, ",")
	return object
}

func (c *ClusterPostureCollector) accepts(check, resource string, now time.Time) bool {
	object, _, _ := strings.Cut(resource, ",")
	return slices.ContainsFunc(c.accepted, func(a core.AcceptedFinding) bool {
		return a.Finding == check && (a.Resource == resource || a.Resource == object) && !a.Expired(now)
	})
}

// judge compares a look with the one before and updates the memory. fresh are the new
// findings that need an alert.
func (c *ClusterPostureCollector) judge(report *filecheck.Report, now time.Time) (shown *ClusterPostureReport, fresh []*clusterRecord) {
	shown = &ClusterPostureReport{Cluster: c.memory.Cluster, LastLook: now, Pass: report.Summary.Pass, Checks: []ClusterCheck{}, OfTheCluster: report.System.Fail, NotKept: report.Dropped}
	before, gone := map[string]clusterRecord{}, map[string]clusterRecord{}
	for _, r := range c.memory.Open {
		before[r.key()] = r
	}
	for _, r := range slices.Backward(c.memory.Gone) { // the newest one counts
		if now.Sub(r.Gone) < clusterQuiet {
			gone[r.key()] = r
		}
	}
	worse := func(r, old clusterRecord) bool { // the alert for the lower level said too little
		return slices.Index(filecheck.Severities, r.Severity) < slices.Index(filecheck.Severities, old.Severity)
	}
	open, unknown, seen, accepted := []clusterRecord{}, map[string]bool{}, map[string]bool{}, map[string]int{}
	for _, f := range report.Findings {
		if f.Status == filecheck.Unknown {
			unknown[f.Check] = true
		}
		if f.Status != filecheck.Fail || f.System {
			continue
		}
		if c.accepts(f.Check, f.Resource, now) {
			shown.AcceptedTotal++
			accepted[f.Check]++
			continue
		}
		r := clusterRecord{Check: f.Check, Severity: f.Severity, Resource: f.Resource, Detail: f.Detail, Since: now, Seen: true}
		key := r.key()
		if seen[key] {
			continue // another pod of the same family
		}
		seen[key] = true
		if old, known := before[key]; known {
			r.Since, r.Untold = old.Since, old.Untold || worse(r, old)
		} else if old, back := gone[key]; !back || worse(r, old) {
			r.Untold = r.Severity != "low"
		}
		open = append(open, r)
	}
	var resolved []clusterRecord
	for key, r := range before {
		switch {
		case seen[key]:
		case c.accepts(r.Check, r.Resource, now):
		case report.Incomplete() || unknown[r.Check]: // not seeing it now does not show that it is gone
			r.Seen = false
			open = append(open, r)
		default:
			r.Gone, r.Untold = now, false
			resolved = append(resolved, r)
		}
	}
	order := func(a, b clusterRecord) int {
		return cmp.Or(cmp.Compare(slices.Index(filecheck.Severities, a.Severity), slices.Index(filecheck.Severities, b.Severity)), cmp.Compare(a.Resource, b.Resource), cmp.Compare(a.Check, b.Check))
	}
	slices.SortFunc(open, order)
	slices.SortFunc(resolved, order)
	if more := len(open) - clusterMaxOpen; more > 0 {
		shown.NotKept += more
		open = open[:clusterMaxOpen]
	}
	c.memory.Open = open
	c.memory.Gone = slices.Concat(resolved, c.memory.Gone)
	c.memory.Gone = c.memory.Gone[:min(len(c.memory.Gone), clusterMaxGone)]

	count := map[string]int{}
	for i := range c.memory.Open {
		r := &c.memory.Open[i]
		count[r.Check]++
		switch r.Severity {
		case "high":
			shown.OpenHigh++
		case "medium":
			shown.OpenMedium++
		}
		if r.Untold {
			fresh = append(fresh, r)
		}
	}
	shown.OpenTotal = len(c.memory.Open)
	shown.Resolved = slices.Clone(c.memory.Gone[:min(len(c.memory.Gone), awsMaxShown)])
	for _, check := range slices.Sorted(maps.Keys(report.Checks)) {
		result, counts := "pass", report.Checks[check]
		switch {
		case count[check] > 0:
			result = "fail"
		case unknown[check] || counts.Unknown > 0 || counts.Pass+counts.Fail == 0 || report.Incomplete():
			result = "unknown"
		}
		shown.Checks = append(shown.Checks, ClusterCheck{check, result, count[check], accepted[check]})
	}
	return shown, fresh
}

// clusterNotice is an event with the findings that it tells about.
type clusterNotice struct {
	event   *core.SecurityEvent
	records []*clusterRecord
}

func (c *ClusterPostureCollector) newEvent(severity, summary string) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, "posture_check", core.ParseSeverity(strings.ToUpper(severity)), summary)
	event.Source = "collector:" + c.tag
	event.ObservationOnly = true
	event.Details["provider"] = "kubernetes"
	event.Details["scope_id"] = c.memory.Cluster
	event.Details["resource_finding"] = true
	return event
}

func (c *ClusterPostureCollector) firstLook(shown *ClusterPostureReport) *core.SecurityEvent {
	severity := "medium"
	if shown.OpenHigh > 0 {
		severity = "high"
	}
	event := c.newEvent(severity, fmt.Sprintf("The first look at the cluster found %d high and %d medium settings", shown.OpenHigh, shown.OpenMedium))
	var worst []string
	for _, r := range c.memory.Open[:min(len(c.memory.Open), 5)] {
		worst = append(worst, r.Resource+" ("+r.Check+")")
	}
	event.Details["first_look"] = true
	event.Details["high_count"], event.Details["medium_count"] = shown.OpenHigh, shown.OpenMedium
	event.Details["resource"] = strings.Join(worst, "; ")
	return event
}

// changes makes one event for each object with new findings, the worst first.
func (c *ClusterPostureCollector) changes(fresh []*clusterRecord) []clusterNotice {
	var groups [][]*clusterRecord
	at := map[string]int{}
	for _, r := range fresh { // in the order of their severity
		i, known := at[r.object()]
		if !known {
			i = len(groups)
			at[r.object()] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], r)
	}
	if len(groups) > clusterMaxAlerts {
		groups[clusterMaxAlerts-1] = slices.Concat(groups[clusterMaxAlerts-1:]...)
		groups = groups[:clusterMaxAlerts]
	}
	var out []clusterNotice
	for _, group := range groups {
		var objects, checks, details []string
		for _, r := range group {
			if !slices.Contains(objects, r.object()) {
				objects = append(objects, r.object())
			}
			if !slices.Contains(checks, r.Check) {
				checks = append(checks, r.Check)
			}
			if r.Detail != "" && len(details) < 5 && !slices.Contains(details, r.Detail) {
				details = append(details, r.Detail)
			}
		}
		named := strings.Join(objects[:min(len(objects), awsMaxNamed)], "; ")
		if more := len(objects) - awsMaxNamed; more > 0 {
			named += fmt.Sprintf(" and %d more", more)
		}
		event := c.newEvent(group[0].Severity, "New risky settings in the cluster: "+named)
		event.Details["resource"], event.Details["finding_count"] = named, len(group)
		event.Details["findings"] = strings.Join(checks, ",")
		event.Details["detail"] = strings.Join(details, "; ")
		out = append(out, clusterNotice{event, group})
	}
	return out
}

func (c *ClusterPostureCollector) postureReport(now time.Time) *ClusterPostureReport {
	shown := c.report.Load()
	if shown == nil {
		return nil
	}
	copied := *shown
	copied.State = c.pollState(now)
	return &copied
}

// ClusterPosture reports each cluster that was read at least once.
func (m *Manager) ClusterPosture() []ClusterPostureReport {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ClusterPostureReport
	for _, c := range m.collectors {
		if cluster, ok := c.(*ClusterPostureCollector); ok {
			if report := cluster.postureReport(time.Now()); report != nil {
				out = append(out, *report)
			}
		}
	}
	return out
}
