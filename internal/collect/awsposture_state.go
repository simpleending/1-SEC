package collect

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/awsfindings"
	"github.com/1sec-project/1sec/internal/core"
)

const (
	awsMaxOpen     = 10000 // findings kept in all
	awsMaxAlerts   = 20    // single alerts of one kind in one round; the rest share one
	awsMaxNamed    = 20    // resources named in one alert
	awsMaxShown    = 100   // entries of one list in the status; counts stay exact
	awsMaxStateLen = 16 << 20
)

// awsRecord is one finding that was reported.
type awsRecord struct {
	Finding   string        `json:"finding"`
	Region    string        `json:"region"`
	Resource  string        `json:"resource"`
	Severity  core.Severity `json:"severity"`
	Told      core.Severity `json:"told"` // the highest severity that an alert had; INFO when a stronger finding spoke for it
	Detail    string        `json:"detail,omitempty"`
	Name      string        `json:"name,omitempty"`
	Part      string        `json:"part,omitempty"`
	Since     time.Time     `json:"since"`
	Confirmed bool          `json:"confirmed"` // seen in the last round; false when a call failed
	Gone      time.Time     `json:"gone,omitzero"`
}

func (r awsRecord) key() string { return awsKey3(r.Finding, r.Region, r.Resource) }

func awsKey3(finding, region, resource string) string {
	return strings.Join([]string{finding, region, resource}, "\x00")
}

// awsMemory is what stays between two rounds and, with a state folder, a restart.
type awsMemory struct {
	Version  int         `json:"version"`
	Account  string      `json:"account"`
	Open     []awsRecord `json:"open"`
	Resolved []awsRecord `json:"resolved"` // newest first
}

func (c *AWSPostureCollector) useStateDir(dir string) {
	if dir != "" {
		name := c.target + "\x00" + c.tag
		if c.role.ARN != "" {
			name += "\x00" + c.role.Account()
		}
		hash := sha256.Sum256([]byte(name))
		c.file = filepath.Join(dir, fmt.Sprintf("aws-posture-%x.json", hash[:16]))
	}
}

func (c *AWSPostureCollector) load() error {
	c.memory = awsMemory{}
	if c.file == "" {
		return nil
	}
	dir := filepath.Dir(c.file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the AWS posture state folder: %w", err)
	}
	if err := core.RestrictPrivatePath(dir, true); err != nil {
		return fmt.Errorf("securing the AWS posture state folder: %w", err)
	}
	f, err := os.Open(c.file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening the AWS posture state: %w", err)
	}
	defer f.Close()
	data, err := core.ReadBoundedResponse(f, awsMaxStateLen)
	if err != nil {
		return fmt.Errorf("reading the AWS posture state: %w", err)
	}
	var saved awsMemory
	if json.Unmarshal(data, &saved) != nil || saved.Version != 1 || len(saved.Open) > awsMaxOpen {
		return errors.New("invalid AWS posture state; move the file away to start without it")
	}
	c.memory = saved
	return nil
}

func (c *AWSPostureCollector) save() error {
	if c.file == "" {
		return nil
	}
	data, err := json.Marshal(c.memory)
	if err != nil {
		return err
	}
	if len(data) > awsMaxStateLen { // a later start could not read it, so the last good file stays
		return fmt.Errorf("the findings need more than %d bytes", awsMaxStateLen)
	}
	return core.WritePrivateFile(c.file, data)
}

// awsRound is the judgement of one round of reading.
type awsRound struct {
	now      time.Time
	found    []awsFinding // open ones, without the accepted ones
	accepted map[int][]awsFinding
	fresh    []awsFinding
	resolved []awsRecord
	memory   awsMemory
	cut      int // findings over the limit
	index    map[string]int
}

func (c *AWSPostureCollector) judge(f *awsFacts) *awsRound {
	old := c.memory
	if old.Account != f.account { // findings of another account say nothing about this one
		old = awsMemory{}
	}
	before := map[string]awsRecord{}
	for _, record := range old.Open {
		before[record.key()] = record
	}
	r := &awsRound{now: f.now, accepted: map[int][]awsFinding{}, index: map[string]int{}}
	r.memory = awsMemory{Version: 1, Account: f.account}
	seen := map[string]bool{}
	var all []awsFinding
	known := 0
	for _, check := range f.checks() {
		for _, finding := range check.find(f) {
			finding.finding = check.finding
			key := awsKey3(finding.finding, finding.region, finding.resource)
			if seen[key] { // two rules of one resource can say the same
				continue
			}
			seen[key] = true
			if i := slices.IndexFunc(c.accepted, func(a core.AcceptedFinding) bool {
				return a.Finding == finding.finding && a.Resource == finding.resource && ofThisAccount(a, f.account) && !a.Expired(f.now)
			}); i >= 0 {
				r.accepted[i] = append(r.accepted[i], finding)
				continue
			}
			all = append(all, finding)
			if _, ok := before[key]; ok {
				known++
			}
		}
	}
	var unconfirmed []awsRecord
	for _, record := range old.Open {
		if record.Finding == awsUnusedRights && !f.unusedRights {
			continue // no longer asked for, which does not say that it was fixed
		}
		i := slices.IndexFunc(awsChecks, func(c awsCheck) bool { return c.finding == record.Finding })
		if seen[record.key()] || i < 0 || !awsChecks[i].global && !slices.Contains(f.regions, record.Region) {
			continue
		}
		if len(f.unknown(awsChecks[i], record.Region)) > 0 { // not seeing it now does not show that it was fixed
			record.Confirmed = false
			unconfirmed = append(unconfirmed, record)
			continue
		}
		record.Gone = f.now
		r.resolved = append(r.resolved, record)
	}
	// Findings that were reported before keep their place, or they would alert
	// again later. New ones share what is left, so the whole stays in the limit.
	room := awsMaxOpen - known - len(unconfirmed)
	for _, finding := range all {
		record, known := before[awsKey3(finding.finding, finding.region, finding.resource)]
		if !known {
			if room <= 0 {
				r.cut++
				continue
			}
			room--
		}
		if known && finding.unsure {
			finding.severity = min(finding.severity, max(record.Severity, record.Told))
		}
		r.found = append(r.found, finding)
		switch {
		case finding.quiet:
			told := core.SeverityInfo
			if known {
				told = record.Told
			}
			r.keep(finding, told, record.Since)
		case !known || finding.severity > record.Told:
			r.fresh = append(r.fresh, finding)
			if known { // stays open with its old state until the alert is out
				r.keep(finding, record.Told, record.Since)
			}
		default:
			r.keep(finding, record.Told, record.Since)
		}
	}
	r.memory.Open = append(r.memory.Open, unconfirmed...)
	r.memory.Resolved = slices.Concat(r.resolved, old.Resolved)
	r.memory.Resolved = r.memory.Resolved[:min(len(r.memory.Resolved), awsMaxShown)]
	return r
}

// checks leaves out the one that was not asked for.
func (f *awsFacts) checks() []awsCheck {
	if f.unusedRights {
		return awsChecks
	}
	return slices.DeleteFunc(slices.Clone(awsChecks), func(c awsCheck) bool { return c.finding == awsUnusedRights })
}

// unknown names the calls that are missing for a judgement. A check of the whole
// account needs every region.
func (f *awsFacts) unknown(check awsCheck, region string) []string {
	places := []string{region, awsGlobal}
	if check.global {
		places = append([]string{awsGlobal}, f.regions...)
	}
	denied, failed := f.trouble(check.needs, places...)
	for _, call := range failed {
		if !slices.Contains(denied, call) {
			denied = append(denied, call)
		}
	}
	return denied
}

func (r *awsRound) keep(f awsFinding, told core.Severity, since time.Time) {
	if since.IsZero() {
		since = r.now
	}
	record := awsRecord{f.finding, f.region, f.resource, f.severity, told, f.detail, f.name, f.part, since, true, time.Time{}}
	if at, known := r.index[record.key()]; known {
		r.memory.Open[at] = record
		return
	}
	r.index[record.key()] = len(r.memory.Open)
	r.memory.Open = append(r.memory.Open, record)
}

// told keeps a finding whose alert is out.
func (r *awsRound) told(f awsFinding) {
	since := time.Time{}
	if at, known := r.index[awsKey3(f.finding, f.region, f.resource)]; known {
		since = r.memory.Open[at].Since
	}
	r.keep(f, f.severity, since)
}

// at lists the findings of one snapshot.
func (r *awsRound) at(s awsSnapshot) []awsFinding {
	var found []awsFinding
	for _, f := range r.found {
		if f.region == s.region && awsKindOf(f.finding) == s.kind {
			found = append(found, f)
		}
	}
	return found
}

// alerts groups the new findings: one alert for each, except where several have
// one cause. When one kind has very many, the worst stand alone and the rest
// share the last alert.
func (r *awsRound) alerts() [][]awsFinding {
	var all [][]awsFinding
	for _, check := range awsChecks {
		var groups [][]awsFinding
		index := map[string]int{}
		for _, f := range r.fresh {
			if f.finding != check.finding {
				continue
			}
			group := cmp.Or(f.group, f.region+"\x00"+f.resource)
			at, known := index[group]
			if !known {
				at = len(groups)
				index[group] = at
				groups = append(groups, nil)
			}
			groups[at] = append(groups[at], f)
		}
		worst := func(group []awsFinding) core.Severity {
			return slices.MaxFunc(group, func(a, b awsFinding) int { return cmp.Compare(a.severity, b.severity) }).severity
		}
		slices.SortStableFunc(groups, func(a, b []awsFinding) int { return cmp.Compare(worst(b), worst(a)) })
		if len(groups) > awsMaxAlerts {
			groups[awsMaxAlerts-1] = slices.Concat(groups[awsMaxAlerts-1:]...)
			groups = groups[:awsMaxAlerts]
		}
		all = append(all, groups...)
	}
	return all
}

// AWSPostureReport is the part of the status that tells about one AWS account.
type AWSPostureReport struct {
	State            string             `json:"state"`
	Account          string             `json:"account_id"`
	SignIn           string             `json:"sign_in,omitempty"` // the way, never the key
	Regions          []string           `json:"regions"`
	LastScan         time.Time          `json:"last_scan,omitzero"` // absent while an account was never read
	Checks           []AWSCheckReport   `json:"checks"`
	Open             []AWSFindingReport `json:"open"`
	OpenTotal        int                `json:"open_total"`
	Accepted         []AWSFindingReport `json:"accepted"`
	AcceptedTotal    int                `json:"accepted_total"`
	Resolved         []AWSFindingReport `json:"resolved"` // the last ones
	ExpiredAccepted  []string           `json:"accepted_expired"`
	UnusedAccepted   []string           `json:"accepted_without_finding"`
	FindingsNotKept  int                `json:"findings_not_kept"`
	AlertsNotSentYet int                `json:"alerts_not_sent_yet"`
}

// AWSCheckReport is pass, fail or unknown. An unknown or failed check can have
// calls that were refused or did not work.
type AWSCheckReport struct {
	Finding  string   `json:"finding"`
	Title    string   `json:"title"`
	Result   string   `json:"result"`
	Open     int      `json:"open"`
	Accepted int      `json:"accepted"`
	Refused  []string `json:"refused_calls,omitempty"`
	Failed   []string `json:"failed_calls,omitempty"`
}

type AWSFindingReport struct {
	Finding   string     `json:"finding"`
	Severity  string     `json:"severity"`
	Region    string     `json:"region"`
	Resource  string     `json:"resource"`
	Detail    string     `json:"detail,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
	Confirmed *bool      `json:"confirmed,omitempty"`
	Resolved  *time.Time `json:"resolved_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Until     string     `json:"until,omitempty"`
	Fix       []string   `json:"fix_commands,omitempty"`
}

func (c *AWSPostureCollector) makeReport(f *awsFacts, r *awsRound) *AWSPostureReport {
	report := &AWSPostureReport{
		Account: f.account, SignIn: c.signIn.used(), Regions: f.regions, LastScan: f.now, FindingsNotKept: r.cut,
		Open: []AWSFindingReport{}, Accepted: []AWSFindingReport{}, Resolved: []AWSFindingReport{},
		ExpiredAccepted: []string{}, UnusedAccepted: []string{},
	}
	open, accepted := map[string]int{}, map[string]int{}
	records := slices.Clone(r.memory.Open)
	for _, finding := range r.fresh {
		if _, told := r.index[awsKey3(finding.finding, finding.region, finding.resource)]; !told {
			records = append(records, awsRecord{Finding: finding.finding, Region: finding.region, Resource: finding.resource, Severity: finding.severity,
				Detail: finding.detail, Name: finding.name, Part: finding.part, Since: f.now, Confirmed: true})
			report.AlertsNotSentYet++
		}
	}
	slices.SortStableFunc(records, func(a, b awsRecord) int { return cmp.Compare(b.Severity, a.Severity) })
	report.OpenTotal = len(records)
	for i, record := range records {
		open[record.Finding]++
		if i >= awsMaxShown {
			continue
		}
		entry := AWSFindingReport{Finding: record.Finding, Severity: record.Severity.String(), Region: record.Region, Resource: record.Resource,
			Detail: record.Detail, Since: &record.Since, Confirmed: &record.Confirmed}
		if about, ok := awsfindings.Lookup(record.Finding); ok {
			entry.Fix = about.Commands(awsfindings.Place{Account: f.account, Region: record.Region, Name: record.Name, Part: record.Part})
		}
		report.Open = append(report.Open, entry)
	}
	for i, a := range c.accepted {
		for _, finding := range r.accepted[i] {
			accepted[finding.finding]++
			if report.AcceptedTotal++; report.AcceptedTotal <= awsMaxShown {
				report.Accepted = append(report.Accepted, AWSFindingReport{Finding: a.Finding, Severity: finding.severity.String(), Region: finding.region,
					Resource: a.Resource, Detail: finding.detail, Reason: a.Reason, Until: a.Until})
			}
		}
		if !ofThisAccount(a, f.account) {
			continue
		}
		switch name := a.Finding + " " + a.Resource; {
		case a.Expired(f.now):
			report.ExpiredAccepted = append(report.ExpiredAccepted, name)
		case len(r.accepted[i]) == 0:
			report.UnusedAccepted = append(report.UnusedAccepted, name)
		}
	}
	for _, record := range r.memory.Resolved {
		report.Resolved = append(report.Resolved, AWSFindingReport{Finding: record.Finding, Severity: record.Severity.String(), Region: record.Region,
			Resource: record.Resource, Since: &record.Since, Resolved: &record.Gone})
	}
	everywhere := append([]string{awsGlobal}, f.regions...)
	for _, check := range f.checks() {
		about, _ := awsfindings.Lookup(check.finding)
		result := AWSCheckReport{Finding: check.finding, Title: about.Title, Result: "pass", Open: open[check.finding], Accepted: accepted[check.finding]}
		result.Refused, result.Failed = f.trouble(slices.Concat(check.needs, check.helps), everywhere...)
		denied, failed := f.trouble(check.needs, everywhere...)
		switch {
		case result.Open > 0:
			result.Result = "fail"
		case len(denied)+len(failed) > 0:
			result.Result = "unknown"
		}
		report.Checks = append(report.Checks, result)
	}
	return report
}

func ofThisAccount(a core.AcceptedFinding, account string) bool {
	return a.Account == "" || a.Account == account
}

// nothingRead is the report of an account that did not let 1-SEC in. Every check
// is unknown, and what was found before stays open and not confirmed.
func (c *AWSPostureCollector) nothingRead(f *awsFacts, call awsCall) *AWSPostureReport {
	r := &awsRound{now: f.now, index: map[string]int{}}
	if c.memory.Account == f.account {
		for i := range c.memory.Open {
			c.memory.Open[i].Confirmed = false
		}
		r.memory = c.memory
	}
	f.unusedRights = c.unusedRights
	outcome := f.calls[awsPlace{call, awsGlobal}]
	for _, check := range f.checks() {
		for _, needed := range check.needs {
			f.calls[awsPlace{needed, awsGlobal}] = outcome
		}
	}
	report := c.makeReport(f, r)
	report.UnusedAccepted = []string{} // nobody knows
	for i := range report.Checks {
		one := &report.Checks[i]
		if one.Refused, one.Failed = nil, []string{string(call)}; outcome.denied {
			one.Refused, one.Failed = one.Failed, nil
		}
	}
	report.LastScan = time.Time{}
	if last := c.report.Load(); last != nil {
		report.LastScan = last.LastScan
	}
	return report
}

// postureReport is nil until the first whole round.
func (c *AWSPostureCollector) postureReport(now time.Time) *AWSPostureReport {
	last := c.report.Load()
	if last == nil {
		return nil
	}
	report := *last
	report.State = c.pollState(now)
	return &report
}
