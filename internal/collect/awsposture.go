package collect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// AWSPostureCollector reads a fixed set of AWS settings and emits config_scan
// and posture_check events for the cloud posture module. It can only make the
// calls in awsCalls, all read-only. The checks in awsChecks judge what it read;
// a call that was refused or failed makes them unknown, never clean.
//
// Config:
//
//	type: aws_posture
//	log_path: "us-east-1,eu-west-1"  (commercial regions to read)
//	tag: "aws"
//	unused_rights: false  (true also asks which broad rights nobody uses)
//	roles: []  (the accounts to read, each through a role in it; see awsPostures)
//
// Environment:
//
//	The names that the tools of AWS use, see awsSignIn.
type AWSPostureCollector struct {
	target   string
	tag      string
	regions  []string
	signIn   *awsSignIn
	interval time.Duration
	cancel   context.CancelFunc
	done     chan struct{}
	client   *http.Client
	endpoint string // tests only; the signed Host stays the real one

	unusedRights bool // ask which rights nobody uses; more calls

	role core.AWSRole  // of the one account that this collector reads, or empty
	turn chan struct{} // shared by the accounts of one source, or nil

	account  string
	pause    func(context.Context, time.Duration) error
	now      func() time.Time // tests only move it
	limit    time.Duration
	accepted []core.AcceptedFinding
	memory   awsMemory // findings already sent, so a standing fault is not repeated
	file     string    // where the memory survives a restart; empty keeps it in memory
	lastPoll atomic.Pointer[remotePollReceipt]
	report   atomic.Pointer[AWSPostureReport]
}

const (
	awsMaxRegions = 32
	awsWorkers    = 4
	awsPollLimit  = 30 * time.Minute
)

var (
	awsRegionRX  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,2}-[0-9]{1,2}$`)
	awsAccountRX = regexp.MustCompile(`^[0-9]{12}$`)
)

func NewAWSPostureCollector(target, tag string) *AWSPostureCollector {
	if tag == "" {
		tag = "aws"
	}
	client := core.NewAuthenticatedHTTPClient(30 * time.Second)
	// A signature is valid for one request only, so no redirect can be right.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &AWSPostureCollector{
		target:   target,
		tag:      tag,
		interval: 6 * time.Hour,
		client:   client,
		pause:    pauseFor,
		now:      time.Now,
		limit:    awsPollLimit,
	}
}

func (c *AWSPostureCollector) Name() string {
	return "aws_posture:" + c.target + ofAccount(c.role)
}

// pollState is one of unknown, current, overdue, partial, fetch_failed,
// publish_failed or stopped.
func (c *AWSPostureCollector) pollState(now time.Time) string {
	return remotePollState(c.lastPoll.Load(), c.interval, now)
}

func parseAWSRegions(target string) ([]string, error) {
	var regions []string
	for _, region := range strings.Split(target, ",") {
		region = strings.TrimSpace(region)
		if !awsRegionRX.MatchString(region) {
			return nil, errors.New("AWS posture target must be a comma-separated list of regions, such as us-east-1,eu-west-1")
		}
		if strings.HasPrefix(region, "cn-") || strings.HasPrefix(region, "us-gov-") || strings.HasPrefix(region, "us-iso") || strings.HasPrefix(region, "eu-isoe-") {
			return nil, fmt.Errorf("AWS region %s is in a separate partition that is not supported", region)
		}
		if !slices.Contains(regions, region) {
			regions = append(regions, region)
		}
	}
	if len(regions) > awsMaxRegions {
		return nil, fmt.Errorf("AWS posture is limited to %d regions", awsMaxRegions)
	}
	return regions, nil
}

func (c *AWSPostureCollector) useKeys() error {
	var err error
	if c.regions, err = parseAWSRegions(c.target); err != nil {
		return err
	}
	if c.signIn == nil {
		c.signIn = newAWSSignIn(c.regions[0])
	}
	return c.signIn.start()
}

func (c *AWSPostureCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.useKeys(); err != nil {
		return err
	}
	if err := c.load(); err != nil {
		return err
	}
	if c.role.ARN != "" {
		logger = logger.With().Str("account", c.role.Account()).Logger()
	}
	for _, a := range c.accepted {
		if a.Expired(time.Now()) && (c.role.ARN == "" || a.Account == "" || a.Account == c.role.Account()) {
			logger.Warn().Str("finding", a.Finding).Str("resource", a.Resource).Str("until", a.Until).Msg("an accepted AWS finding has expired and counts again")
		}
	}
	ctx, c.cancel = context.WithCancel(ctx)
	c.done = make(chan struct{})
	c.lastPoll.Store(nil)
	go func() {
		defer close(c.done)
		defer func() { c.lastPoll.Store(&remotePollReceipt{time.Now(), "stopped"}) }()
		// The next round is hours away, so the first one waits for the keys.
		if !c.signIn.waitForKeys(ctx, func(err error) {
			logger.Error().Err(err).Msg("AWS posture waits for its keys; nothing was read yet")
			c.lastPoll.Store(&remotePollReceipt{time.Now(), "fetch_failed"})
		}) {
			return
		}
		ticker := time.NewTicker(c.interval)
		defer ticker.Stop()
		for {
			leave, ok := takeTurn(ctx, c.turn)
			if !ok {
				return
			}
			c.poll(ctx, bus.PublishEvent, logger)
			leave()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (c *AWSPostureCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
		<-c.done
	}
	return nil
}

// read gathers all facts. Parts run side by side, and each keeps its own notes,
// so the result has the same order every time.
func (c *AWSPostureCollector) read(ctx context.Context, now time.Time) *awsFacts {
	parts := []func(*awsFacts){
		func(f *awsFacts) { c.readAccount(ctx, f) },
		func(f *awsFacts) { c.readUsers(ctx, f) },
		func(f *awsFacts) {
			c.readRights(ctx, f)
			if c.unusedRights {
				c.readUse(ctx, f)
			}
		},
		func(f *awsFacts) { c.readBuckets(ctx, f) },
		func(f *awsFacts) { c.readTrails(ctx, f) },
	}
	for _, region := range c.regions {
		parts = append(parts, func(f *awsFacts) {
			c.readNetwork(ctx, f, region)
			c.readMachines(ctx, f, region)
			c.readDatabases(ctx, f, region)
			c.readWatch(ctx, f, region)
			c.readFunctions(ctx, f, region)
			c.readClusters(ctx, f, region)
		})
	}
	learned := make([]*awsFacts, len(parts))
	places := make(chan struct{}, awsWorkers)
	var group sync.WaitGroup
	for i, part := range parts {
		places <- struct{}{}
		learned[i] = newAWSFacts(c.account, c.regions, now)
		group.Go(func() {
			defer func() { <-places }()
			part(learned[i])
		})
	}
	group.Wait()
	facts := newAWSFacts(c.account, c.regions, now)
	facts.unusedRights = c.unusedRights
	for _, part := range learned {
		facts.add(part)
	}
	return facts
}

func (c *AWSPostureCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) {
	publish = shortened(publish, logger)
	state := "fetch_failed"
	defer func() {
		if ctx.Err() != nil {
			state = "stopped"
		}
		c.lastPoll.Store(&remotePollReceipt{time.Now(), state})
	}()
	limited, cancel := context.WithTimeout(ctx, c.limit)
	defer cancel()
	// The start time is the honest age of the oldest fact in the snapshot.
	observed := c.now().UTC()

	account, err := c.identity(limited)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		what, call := "AWS posture could not confirm the account; nothing was read", callIdentity
		if roleRefused(err) {
			what += "; " + roleRefusedHint
		}
		var refused *awsCallError
		if errors.As(err, &refused) && refused.call == callAssumeRole {
			call = callAssumeRole
		}
		logger.Error().Err(err).Msg(what)
		facts := newAWSFacts(c.role.Account(), c.regions, observed) // the settings say which account a role is in
		facts.note(call, awsGlobal, err)
		event := c.snapshotEvent(facts, awsSnapshot{kind: "account", region: awsGlobal, calls: []awsCall{call}}, nil)
		if c.role.ARN != "" {
			c.report.Store(c.nothingRead(facts, call))
		}
		if err := publish(event); err != nil {
			state = "publish_failed"
		}
		return
	}
	c.account = account
	facts := c.read(limited, observed)
	if ctx.Err() != nil {
		return
	}

	round := c.judge(facts)
	state = "current"
	for _, snapshot := range awsSnapshots(facts) {
		if denied, failed := facts.trouble(snapshot.calls, snapshot.region, awsGlobal); len(denied)+len(failed) > 0 {
			state = "partial"
			logger.Warn().Str("resource_type", snapshot.kind).Str("region", snapshot.region).
				Strs("denied", denied).Strs("failed", failed).Msg("AWS posture snapshot is incomplete")
		} else if snapshot.resources == 0 && len(round.at(snapshot)) == 0 {
			continue // an empty region has nothing to tell
		}
		event := c.snapshotEvent(facts, snapshot, round.at(snapshot))
		if err := publish(event); err != nil {
			state = "publish_failed"
			logger.Error().Err(err).Msg("failed to publish AWS posture snapshot; the next poll sends a new one")
			return
		}
		if core.IsCut(event) {
			state = "partial"
		}
	}
	if round.cut > 0 {
		state = "partial"
		logger.Warn().Int("not_kept", round.cut).Int("limit", awsMaxOpen).Msg("AWS posture has more findings than it can keep")
	}
	for _, alert := range round.alerts() {
		event := c.findingEvent(alert, observed)
		if err := publish(event); err != nil {
			state = "publish_failed"
			logger.Error().Err(err).Msg("failed to publish AWS posture finding; the next poll retries it")
			break
		}
		if core.IsCut(event) {
			state = "partial"
		}
		for _, finding := range alert {
			round.told(finding)
		}
	}
	for _, gone := range round.resolved {
		logger.Info().Str("finding", gone.Finding).Str("region", gone.Region).Str("resource", gone.Resource).Msg("AWS posture finding is resolved")
	}
	c.memory = round.memory
	if err := c.save(); err != nil {
		logger.Error().Err(err).Msg("AWS posture could not store its findings; a restart reports them again")
	}
	c.report.Store(c.makeReport(facts, round))
}

func (c *AWSPostureCollector) newEvent(account, eventType, region string, observed time.Time, summary string) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, eventType, core.SeverityInfo, summary)
	event.Source = "collector:" + c.tag
	event.ObservationOnly = true
	event.Details["provider"] = "aws"
	event.Details["region"] = region
	event.Details["observed_at"] = observed.Format(time.RFC3339)
	if account != "" { // an unconfirmed account stays absent, not guessed
		event.Details["scope_id"] = account
		event.Details["account_id"] = account
	}
	return event
}

// awsSnapshot is one kind of resource in one region, with the calls that tell about it.
type awsSnapshot struct {
	kind, region string
	calls        []awsCall
	resources    int
}

func awsSnapshots(f *awsFacts) []awsSnapshot {
	var all []awsSnapshot
	index := map[string]int{}
	for _, check := range awsChecks {
		regions := f.regions
		if check.global && check.kind != "cloudtrail" {
			regions = []string{awsGlobal}
		}
		for _, region := range regions {
			at, known := index[check.kind+"@"+region]
			if !known {
				at = len(all)
				index[check.kind+"@"+region] = at
				all = append(all, awsSnapshot{kind: check.kind, region: region, resources: f.counts[awsPlace{awsCall(check.kind), region}]})
			}
			for _, call := range slices.Concat(check.needs, check.helps) {
				if !slices.Contains(all[at].calls, call) {
					all[at].calls = append(all[at].calls, call)
				}
			}
		}
	}
	return all
}

// trouble names the calls that were refused or failed in these places.
func (f *awsFacts) trouble(calls []awsCall, regions ...string) (denied, failed []string) {
	for _, call := range calls {
		for _, region := range regions {
			o := f.calls[awsPlace{call, region}]
			if o != nil && o.denied && !slices.Contains(denied, string(call)) {
				denied = append(denied, string(call))
			}
			if o != nil && o.failed && !slices.Contains(failed, string(call)) {
				failed = append(failed, string(call))
			}
		}
	}
	return denied, failed
}

func (c *AWSPostureCollector) snapshotEvent(f *awsFacts, s awsSnapshot, found []awsFinding) *core.SecurityEvent {
	denied, failed := f.trouble(s.calls, s.region, awsGlobal)
	complete := len(denied)+len(failed) == 0
	summary := fmt.Sprintf("AWS %s snapshot for %s", s.kind, s.region)
	if !complete {
		summary += " is incomplete"
	}
	event := c.newEvent(f.account, "config_scan", s.region, f.now, summary)
	critical, high := 0, 0
	kinds := map[string]int{}
	for _, finding := range found {
		kinds[finding.finding]++
		switch finding.severity {
		case core.SeverityCritical:
			critical++
		case core.SeverityHigh:
			high++
		}
	}
	var findings []string
	for kind, count := range kinds {
		findings = append(findings, fmt.Sprintf("%s: %d", kind, count))
	}
	slices.Sort(findings)
	var ok []string
	for _, call := range s.calls {
		for _, place := range []string{s.region, awsGlobal} {
			if o := f.calls[awsPlace{call, place}]; o != nil && o.ok && !slices.Contains(ok, string(call)) {
				ok = append(ok, string(call))
			}
		}
	}
	d := event.Details
	if s.kind == "storage_bucket" {
		for key, value := range f.noted {
			d[key] = value
		}
	}
	d["resource_type"] = "aws_" + s.kind
	d["scan_complete"] = complete
	d["resource_count"], d["critical_count"], d["high_count"] = s.resources, critical, high
	d["findings"] = strings.Join(findings, "; ")
	d["findings_sent_separately"] = true // each new one has its own event, so the counts need no alert
	d["calls_ok"], d["calls_denied"], d["calls_failed"] = strings.Join(ok, ","), strings.Join(denied, ","), strings.Join(failed, ",")
	return event
}

// findingEvent reports one new finding, or several that belong together.
func (c *AWSPostureCollector) findingEvent(found []awsFinding, observed time.Time) *core.SecurityEvent {
	first := found[0]
	event := c.newEvent(c.account, "posture_check", first.region, observed, "")
	var resources, ports []string
	for _, f := range found {
		if f.severity > first.severity {
			first = f
		}
		if f.region != event.Details["region"] {
			event.Details["region"] = "several"
		}
		resources = append(resources, f.resource)
		if f.port != "" {
			ports = append(ports, f.port)
		}
	}
	resource := strings.Join(resources[:min(len(resources), awsMaxNamed)], ", ")
	if more := len(resources) - awsMaxNamed; more > 0 {
		resource += fmt.Sprintf(" and %d more", more)
	}
	if len(ports) == len(found) && !slices.ContainsFunc(found, func(f awsFinding) bool { return f.name != first.name }) {
		resource = first.name // one group; the ports stand in their own field
	}
	event.Summary = "AWS " + first.finding + " on " + resource
	event.Severity = first.severity
	d := event.Details
	d["resource_finding"] = true
	d["resource_type"] = "aws_" + awsKindOf(first.finding)
	d["resource"], d["finding"], d["finding_count"] = resource, first.finding, len(found)
	d["fix_name"], d["fix_part"], d["fix_region"] = first.name, first.part, first.region
	for key, value := range map[string]string{"detail": first.detail, "port": strings.Join(ports, ",")} {
		if value != "" {
			d[key] = value
		}
	}
	return event
}

func awsKindOf(finding string) string {
	i := slices.IndexFunc(awsChecks, func(c awsCheck) bool { return c.finding == finding })
	return awsChecks[i].kind
}
