package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
)

const comparisonScope = "Synthetic cases only. Match machine, harness, settings and build mode."
const rangeNote = "Ranges span five rounds. They are not confidence intervals."

type comparison struct {
	BaselineSHA256, CandidateSHA256 string
	Totals                          counts
	Profiles                        []profileChange
	Interpretation                  string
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
		for i := range rounds {
			if x[i] <= a.clock[i] || y[i] <= b.clock[i] {
				return change(name, x, y, true)
			}
		}
		return change(name, x, y, false)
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
		Totals: checked.Totals, Interpretation: comparisonScope + " " + rangeNote,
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
	return c
}

func (c comparison) write(w io.Writer, format string) error {
	switch format {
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
	fmt.Fprintf(&out, "Unexpected flags %s  |  Missing warnings %s  |  Unscored %d\n\n", ratio(t.UnexpectedFlags, t.Quiet), ratio(t.WarningMissing, t.WarningExpected), t.Unscored)
	const line = "%-20s %-6s %9v %9v %9v %8s %8s\n"
	fmt.Fprintf(&out, line, "Module", "Series", "Baseline", "Candidate", "Change", "%", "Ranges")
	for _, p := range c.Profiles {
		m := p.Metrics[1]
		pct := "-"
		if m.Percent != nil {
			pct = fmt.Sprintf("%+.1f", *m.Percent)
		}
		fmt.Fprintf(&out, line, p.Module, p.Profile, m.Baseline.Median, m.Candidate.Median, fmt.Sprintf("%+d", m.Delta), pct, m.Ranges)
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
