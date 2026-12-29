package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

const comparisonScope = "Synthetic cases only. Match machine, harness, settings and build mode."
const rangeNote = "Ranges span five rounds. They are not confidence intervals."

// Shared outcomes use the distinct counts from one validated summary.
// The comparison has already required both runs to agree at every position.
type sharedOutcome struct {
	Module, Label, Group string
	Count, Total         int
}

func sharedOutcomes(modules []moduleResult) []sharedOutcome {
	var rows []sharedOutcome
	for _, m := range modules {
		if m.UnexpectedFlags > 0 {
			rows = append(rows, sharedOutcome{m.Module, "Unexpected flags", "quiet cases", m.UnexpectedFlags, m.Quiet})
		}
		if m.WarningMissing > 0 {
			rows = append(rows, sharedOutcome{m.Module, "Missed warnings", "expected warnings", m.WarningMissing, m.WarningExpected})
		}
		if m.UnscoredFlags > 0 {
			rows = append(rows, sharedOutcome{m.Module, "Unscored flags", "unscored cases", m.UnscoredFlags, m.Unscored})
		}
	}
	return rows
}

type comparison struct {
	shared                          []sharedOutcome
	coverage                        caseCoverage // display context from the validated distinct counts
	BaselineSHA256, CandidateSHA256 string
	Totals                          counts
	Profiles                        []profileChange
	RangeCounts                     []metricRanges
	MixedProfiles                   []mixedProfile
	Interpretation                  string
}

type metricRanges struct {
	Metric                        string
	Lower, Higher, Overlap, Clock int
}

type mixedProfile struct {
	Module, Profile string
	Lower, Higher   []string
}

type profileChange struct {
	Module, Profile, Scope, FixtureEvent string
	BatchInputs                          int
	BaselineClockNS, CandidateClockNS    int64
	Metrics                              []metricChange
}

type observedRange struct {
	Min, Median, Max int64
}

type metricChange struct {
	Metric              string
	Baseline, Candidate observedRange
	Delta               int64
	Percent             *float64
	Ranges              string
}

func observed(v [rounds]int64) observedRange {
	slices.Sort(v[:])
	return observedRange{v[0], v[len(v)/2], v[len(v)-1]}
}

// Compare the same per-round statistic across both runs. Never subtract a
// clock estimate. If any sample is at the timer floor, omit the percentage
// and direction for that statistic. Zero allocation baselines have no ratio.
func change(metric string, a, b [rounds]int64, atClock bool) metricChange {
	x, y := observed(a), observed(b)
	m := metricChange{Metric: metric, Baseline: x, Candidate: y, Delta: y.Median - x.Median}
	if atClock {
		m.Ranges = "clock"
		return m
	}
	if x.Median != 0 {
		pct := 100 * float64(m.Delta) / float64(x.Median)
		m.Percent = &pct
	}
	switch {
	case y.Max < x.Min:
		m.Ranges = "lower"
	case y.Min > x.Max:
		m.Ranges = "higher"
	default:
		m.Ranges = "overlap"
	}
	return m
}

type roundValues struct {
	p50, p95, p99, clock, bytes, allocs [rounds]int64
}

func (r *run) values(k series) roundValues {
	var v roundValues
	for i := range rounds {
		m := r.trials[slot{k, i}]
		v.p50[i], v.p95[i], v.p99[i] = m.MedianNS, m.P95NS, m.P99NS
		v.clock[i], v.bytes[i], v.allocs[i] = m.ClockNS, m.Bytes, m.Allocs
	}
	return v
}

func compareProfile(a, b roundValues) []metricChange {
	timing := func(name string, x, y [rounds]int64) metricChange {
		return change(name, x, y, clockHits(x, a.clock) > 0 || clockHits(y, b.clock) > 0)
	}
	return []metricChange{
		timing("p50_ns", a.p50, b.p50),
		timing("p95_ns", a.p95, b.p95),
		timing("p99_ns", a.p99, b.p99),
		change("batch_bytes", a.bytes, b.bytes, false),
		change("batch_allocs", a.allocs, b.allocs, false),
	}
}

// Both runs have passed validation and agree on individual outcomes.
// Use distinct counts only once, even for positions shared by both profiles.
func compareRuns(baseline, candidate *run, checked summary) comparison {
	c := comparison{
		BaselineSHA256: baseline.digest, CandidateSHA256: candidate.digest,
		coverage: checked.coverage(),
		shared:   sharedOutcomes(checked.Modules),
		Totals:   checked.Totals, Interpretation: comparisonScope + " " + rangeNote,
	}
	for _, module := range checked.Modules {
		for _, profile := range []string{"spread", "repeat"} {
			k := series{module.Module, profile}
			a, b := baseline.values(k), candidate.values(k)
			c.Profiles = append(c.Profiles, profileChange{
				Module: module.Module, Profile: profile, Scope: module.Scope, FixtureEvent: module.FixtureEvent,
				BatchInputs:     candidate.trials[slot{k, 0}].Samples,
				BaselineClockNS: median(a.clock), CandidateClockNS: median(b.clock),
				Metrics: compareProfile(a, b),
			})
		}
	}
	c.RangeCounts, c.MixedProfiles = reviewProfiles(c.Profiles)
	return c
}

// Count profiles, never rounds or inputs. A lower median within overlapping
// ranges cannot qualify a profile for either side of a mixed result.
func reviewProfiles(profiles []profileChange) ([]metricRanges, []mixedProfile) {
	var totals []metricRanges
	mixed := []mixedProfile{}
	for i, p := range profiles {
		row := mixedProfile{Module: p.Module, Profile: p.Profile}
		// compareProfile always emits the same five metrics in the same order.
		for j, metric := range p.Metrics {
			if i == 0 {
				totals = append(totals, metricRanges{Metric: metric.Metric})
			}
			switch metric.Ranges {
			case "lower":
				totals[j].Lower++
				row.Lower = append(row.Lower, metric.Metric)
			case "higher":
				totals[j].Higher++
				row.Higher = append(row.Higher, metric.Metric)
			case "overlap":
				totals[j].Overlap++
			case "clock":
				totals[j].Clock++
			}
		}
		if len(row.Lower) > 0 && len(row.Higher) > 0 {
			mixed = append(mixed, row)
		}
	}
	return totals, mixed
}

// Mixed profiles already list both directions in the text report. Surface
// the other increases too, including those outside the default p95 table.
func (p profileChange) higherOnly() []string {
	var names []string
	for _, m := range p.Metrics {
		switch m.Ranges {
		case "lower":
			return nil
		case "higher":
			names = append(names, m.Metric)
		}
	}
	return names
}

func (m metricChange) percentLabel() string {
	if m.Percent == nil {
		return "-"
	}
	if m.Delta == 0 {
		return "0.0"
	}
	if math.Abs(*m.Percent) < 0.1 {
		return fmt.Sprintf("%+.2g", *m.Percent)
	}
	label := fmt.Sprintf("%+.1f", *m.Percent)
	if label == "-100.0" && m.Candidate.Median != 0 {
		return ">-100"
	}
	return label
}

func (c comparison) write(w io.Writer, format string) error {
	switch format {
	case "html":
		return c.writeHTML(w)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(c)
	case "csv":
		return c.csv(w)
	}
	var out bytes.Buffer
	fmt.Fprintln(&out, "1-SEC   Saved benchmark comparison   /   p95 in nanoseconds")
	t := c.Totals
	fmt.Fprintf(&out, "%d distinct cases with matching outcomes and alert type counts.\n", t.Inputs)
	fmt.Fprintf(&out, "Unexpected flags %s  |  Missing warnings %s  |  Unscored %d (%d flagged)\n\n", ratio(t.UnexpectedFlags, t.Quiet), ratio(t.WarningMissing, t.WarningExpected), t.Unscored, t.UnscoredFlags)
	if c.coverage.Modules > 0 {
		fmt.Fprintln(&out, c.coverage.QuietLabel())
		c.coverage.writeText(&out)
		fmt.Fprintln(&out)
	}
	if len(c.shared) > 0 {
		fmt.Fprintln(&out, "Outcomes in both runs")
		fmt.Fprintln(&out, "Each case counts once. Flags on unscored cases have no pass or fail criterion.")
		for _, row := range c.shared {
			fmt.Fprintf(&out, "%-20s  %-16s  %d of %d %s\n", row.Module, row.Label, row.Count, row.Total, row.Group)
		}
		fmt.Fprintln(&out)
	}
	const line = "%-20s %-6s %9v %9v %9v %8s %8s\n"
	fmt.Fprintf(&out, line, "Module", "Series", "Baseline", "Candidate", "Change", "%", "Ranges")
	for _, p := range c.Profiles {
		m := p.Metrics[1]
		fmt.Fprintf(&out, line, p.Module, p.Profile, m.Baseline.Median, m.Candidate.Median, fmt.Sprintf("%+d", m.Delta), m.percentLabel(), m.Ranges)
	}
	fmt.Fprintf(&out, "\nRanges across %d module profiles\n", len(c.Profiles))
	const countsLine = "%-16s %7v %7v %8v %7v\n"
	fmt.Fprintf(&out, countsLine, "Metric", "Lower", "Higher", "Overlap", "Clock")
	for _, r := range c.RangeCounts {
		fmt.Fprintf(&out, countsLine, r.Metric, r.Lower, r.Higher, r.Overlap, r.Clock)
	}
	if len(c.MixedProfiles) > 0 {
		fmt.Fprintln(&out, "\nMixed directions within a profile")
		for _, row := range c.MixedProfiles {
			fmt.Fprintf(&out, "%s/%s\n  Lower   %s\n  Higher  %s\n", row.Module, row.Profile, strings.Join(row.Lower, ", "), strings.Join(row.Higher, ", "))
		}
	}
	listedHigher := false
	for _, p := range c.Profiles {
		if names := p.higherOnly(); len(names) != 0 {
			if !listedHigher {
				fmt.Fprintln(&out, "\nHigher ranges without a lower metric")
				listedHigher = true
			}
			fmt.Fprintf(&out, "%s/%s\n  Higher  %s\n", p.Module, p.Profile, strings.Join(names, ", "))
		}
	}
	fmt.Fprintln(&out, "\nChange = candidate minus baseline. Lower or higher requires disjoint ranges.")
	fmt.Fprintln(&out, "Clock = at least one round at or below clock cost. Percentage withheld.")
	fmt.Fprintln(&out, "JSON and CSV include p50, p95, p99 and process allocations per batch.")
	fmt.Fprintln(&out, rangeNote)
	fmt.Fprintln(&out, comparisonScope)
	_, err := out.WriteTo(w)
	return err
}

func (c comparison) csv(w io.Writer) error {
	dst := csv.NewWriter(w)
	if err := dst.Write([]string{"module", "profile", "scope", "fixture_event", "batch_inputs", "metric",
		"baseline_min", "baseline_median", "baseline_max", "candidate_min", "candidate_median", "candidate_max",
		"change", "change_percent", "ranges", "baseline_clock_ns", "candidate_clock_ns", "sample_kind", "baseline_sha256", "candidate_sha256"}); err != nil {
		return err
	}
	number := func(n int64) string { return strconv.FormatInt(n, 10) }
	for _, p := range c.Profiles {
		for _, m := range p.Metrics {
			percent := ""
			if m.Percent != nil {
				percent = strconv.FormatFloat(*m.Percent, 'g', -1, 64)
			}
			a, b := m.Baseline, m.Candidate
			if err := dst.Write([]string{p.Module, p.Profile, p.Scope, p.FixtureEvent, strconv.Itoa(p.BatchInputs), m.Metric,
				number(a.Min), number(a.Median), number(a.Max), number(b.Min), number(b.Median), number(b.Max),
				number(m.Delta), percent, m.Ranges, number(p.BaselineClockNS), number(p.CandidateClockNS), "synthetic", c.BaselineSHA256, c.CandidateSHA256}); err != nil {
				return err
			}
		}
	}
	dst.Flush()
	return dst.Error()
}
