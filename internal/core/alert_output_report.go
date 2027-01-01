package core

// A regular report by email, for people who do not look at the dashboard. It
// also comes when nothing happened, so a missing one is a sign of its own.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	defaultReportHour = 8
	maxReportKinds    = 15
	reportFile        = "mail-reports.json"
)

type mailReport struct {
	From     time.Time      `json:"from"`
	To       time.Time      `json:"to"`
	Computer string         `json:"computer"`
	Version  string         `json:"version"`
	Counts   map[string]int `json:"counts"` // by severity
	Open     int            `json:"open"`   // HIGH and CRITICAL that nobody has closed
	Quiet    int            `json:"quiet"`  // kept quiet by an exception
	Kinds    []reportKind   `json:"kinds"`
	More     int            `json:"more"` // kinds that are not listed
	Partly   bool           `json:"partly"`
	Silent   []string       `json:"silent"`
	Started  *time.Time     `json:"started,omitempty"` // when the engine started within this time
}

type reportKind struct {
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
	Last     string `json:"last"`
}

func (o OutputConfig) checkReport() error {
	if o.Report != "" && o.Report != "daily" && o.Report != "weekly" {
		return fmt.Errorf("report %q is unknown (use daily or weekly)", plainText(o.Report, 20))
	}
	if o.ReportHour != nil && (*o.ReportHour < 0 || *o.ReportHour > 23) {
		return errors.New("report_hour must be 0 to 23")
	}
	if o.ReportHour != nil && o.Report == "" {
		return errors.New("report_hour needs report: daily or weekly")
	}
	return nil
}

// reportPlan says when the report of one output is due, by the clock of this
// computer. A weekly one comes on Monday.
type reportPlan struct {
	output *alertOutput
	weekly bool
	hour   int
	start  time.Time // of the engine
}

func (p reportPlan) next(after time.Time) time.Time {
	for day := 0; ; day++ {
		at := time.Date(after.Year(), after.Month(), after.Day()+day, p.hour, 0, 0, 0, after.Location())
		if at.After(after) && (!p.weekly || at.Weekday() == time.Monday) {
			return at
		}
	}
}

// reports gives the alerts since one time in the form of a report.
func (p *AlertPipeline) report(from, to time.Time) *mailReport {
	p.mu.RLock()
	defer p.mu.RUnlock()
	r := &mailReport{From: from, To: to, Version: Version, Counts: map[string]int{}}
	r.Computer, _ = os.Hostname()
	// The list has room for a number of alerts and drops the oldest.
	r.Partly = len(p.alerts) >= p.maxStore-max(1, p.maxStore/10) && p.alerts[0].Timestamp.After(from)
	type key struct {
		title    string
		severity Severity
	}
	kinds, last := map[key]*reportKind{}, map[*reportKind]time.Time{}
	for _, a := range p.alerts {
		if !a.Timestamp.After(from) || a.Timestamp.After(to) {
			continue
		}
		if a.ExceptedBy != "" {
			r.Quiet++
			continue
		}
		r.Counts[a.Severity.String()]++
		if a.Severity >= SeverityHigh && (a.Status == AlertStatusOpen || a.Status == AlertStatusAcknowledged) {
			r.Open++
		}
		k := key{a.Title, a.Severity}
		if kinds[k] == nil {
			kinds[k] = &reportKind{Title: plainText(a.Title, 120), Severity: a.Severity.String()}
		}
		if kinds[k].Count++; a.Timestamp.After(last[kinds[k]]) {
			last[kinds[k]] = a.Timestamp
		}
	}
	for k, kind := range kinds {
		kind.Last = last[kind].UTC().Format("2006-01-02 15:04 UTC")
		r.Kinds = append(r.Kinds, *kind)
		delete(kinds, k)
	}
	slices.SortFunc(r.Kinds, func(a, b reportKind) int {
		x, _ := mailSeverity(a.Severity)
		y, _ := mailSeverity(b.Severity)
		return cmp.Or(cmp.Compare(y, x), b.Count-a.Count, cmp.Compare(a.Title, b.Title))
	})
	if len(r.Kinds) > maxReportKinds {
		r.More = len(r.Kinds) - maxReportKinds
		r.Kinds = r.Kinds[:maxReportKinds]
	}
	return r
}

func (r *mailReport) subject() string {
	total, worst := 0, ""
	for severity := SeverityInfo; severity <= SeverityCritical; severity++ {
		if n := r.Counts[severity.String()]; n > 0 {
			total += n
			worst = fmt.Sprintf(", highest %s", severity)
		}
	}
	return fmt.Sprintf("[1-SEC] Report of %s: %d alerts%s", plainText(r.Computer, 100), total, worst)
}

func (r *mailReport) write(line func(format string, values ...any)) {
	const day = "2006-01-02 15:04 MST"
	line("Report of 1-SEC %s on %s", plainText(r.Version, 40), plainText(r.Computer, 100))
	line("From %s to %s", r.From.Format(day), r.To.Format(day))
	line("")
	if len(r.Kinds) == 0 {
		line("No alerts. 1-SEC was able to send this report, so it is running.")
	}
	if r.Started != nil {
		line("1-SEC was started on %s. What happened while it did not run is not in here, and alerts from before the start can be missing.", r.Started.Format(day))
	}
	for severity := SeverityCritical; severity >= SeverityInfo; severity-- {
		if n := r.Counts[severity.String()]; n > 0 {
			line("%-9s %d", severity, n)
		}
	}
	if r.Open > 0 {
		line("\n%d HIGH or CRITICAL alerts are still open. See them with: 1sec alerts --severity HIGH", r.Open)
	}
	if len(r.Kinds) > 0 {
		line("\nWhat was reported:")
	}
	for _, k := range r.Kinds {
		line("- %s %s: %d times, last at %s", plainText(k.Severity, 10), plainText(k.Title, 120), k.Count, plainText(k.Last, 30))
	}
	if r.More > 0 {
		line("- and %d other kinds", r.More)
	}
	if r.Quiet > 0 {
		line("\n%d more alerts were kept quiet by your exceptions.", r.Quiet)
	}
	if r.Partly {
		line("\nThere were so many alerts that the oldest ones are not counted here.")
	}
	if len(r.Silent) > 0 {
		line("\nThese log sources send nothing or cannot be read:")
		for _, s := range r.Silent {
			line("- %s", plainText(s, 200))
		}
	}
}

// startReports sends the reports of all email outputs until ctx ends.
func (e *Engine) startReports(ctx context.Context, every time.Duration) {
	var plans []reportPlan
	if e.AlertOutputs != nil {
		for _, o := range e.AlertOutputs.list {
			if o.report != nil {
				plans = append(plans, reportPlan{o, o.report.weekly, o.report.hour, time.Now()})
			}
		}
	}
	if len(plans) == 0 {
		return
	}
	path, last := "", map[string]time.Time{}
	if dir := e.Config.Bus.DataDir; dir != "" {
		path = filepath.Join(dir, reportFile)
		if data, err := os.ReadFile(path); err == nil && len(data) < 1<<16 { // #nosec G304 -- in the data folder
			_ = json.Unmarshal(data, &last) // a damaged file starts a new period
		}
	}
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			// The clock is asked each time: the computer may sleep for days.
			e.dueReports(plans, last, path, time.Now())
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

func (e *Engine) dueReports(plans []reportPlan, last map[string]time.Time, path string, now time.Time) {
	changed := false
	for _, p := range plans {
		from, known := last[p.output.name]
		if !known || from.After(now) { // the first period starts here
			last[p.output.name], changed = now, true
			continue
		}
		if p.next(from.In(now.Location())).After(now) {
			continue
		}
		report := e.Pipeline.report(from, now)
		if p.start.After(from) {
			report.Started = &p.start
		}
		if s := e.SourceWatchStatus(); s != nil {
			for _, source := range s.Silent[:min(len(s.Silent), 20)] {
				report.Silent = append(report.Silent, fmt.Sprintf("%s, since %s", source.Source, source.Since.UTC().Format("2006-01-02 15:04 UTC")))
			}
		}
		p.output.mail.sendReport(report)
		last[p.output.name], changed = now, true
	}
	if !changed || path == "" {
		return
	}
	data, err := json.Marshal(last)
	if err == nil {
		err = WritePrivateFile(path, data)
	}
	if err != nil {
		e.Logger.Warn().Err(err).Msg("the time of the last report could not be saved; after a restart a report can be missing")
	}
}

// sendReport is not held back by the hourly limit.
func (g *mailGroup) sendReport(r *mailReport) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.stopped {
		sent := g.sent
		g.send(mailNote{Report: r})
		g.sent = sent // and an alert does not wait because of it
	}
}
