package main

import (
	"errors"
	"fmt"
	"slices"
)

// Keep the seven observations from one batch together. Equal medians,
// or even identical sets of values in each column, can hide different
// associations between timing, clock cost and allocation measurements.
type batchSample [7]int64
type profileSamples [rounds]batchSample

func (r *run) samples(k series) (s profileSamples) {
	for i := range s {
		m := r.trials[slot{k, i}]
		s[i] = batchSample{m.ClockNS, m.WallNS, m.MedianNS, m.P95NS, m.P99NS, m.Bytes, m.Allocs}
	}
	return s
}

// Match the five rows without regard to their order. Consume each matched
// row once so repeated observations retain their multiplicity.
func (a profileSamples) sameAs(b profileSamples) bool {
	remaining := b[:]
	for _, v := range a {
		i := slices.Index(remaining, v)
		if i < 0 {
			return false
		}
		last := len(remaining) - 1
		remaining[i] = remaining[last]
		remaining = remaining[:last]
	}
	return true
}

// The optional, stricter check looks for exact ties within each profile.
// A tie can be coincidental. Never include supplied labels or paths.
func (r *run) verifyRounds(other *run, mode string) error {
	type input struct {
		name string
		run  *run
	}
	runs := []input{{"primary", r}}
	switch mode {
	case "compare":
		runs = []input{{"baseline", other}, {"candidate", r}}
	case "confirm":
		runs = append(runs, input{"confirmation", other})
	}
	var issues []error
	for _, route := range catalog {
	profiles:
		for _, profile := range []string{"spread", "repeat"} {
			var seen [2 * rounds]batchSample
			for j, src := range runs {
				for i, v := range src.run.samples(series{route.name, profile}) {
					at := j*rounds + i
					if match := slices.Index(seen[:at], v); match >= 0 {
						issues = append(issues, fmt.Errorf("%s/%s: %s round %d matches all seven measurements from %s round %d", route.name, profile, src.name, i, runs[match/rounds].name, match%rounds))
						continue profiles
					}
					seen[at] = v
				}
			}
		}
	}
	return errors.Join(issues...)
}
