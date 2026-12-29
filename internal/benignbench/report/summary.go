package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Pin this reader to the 0.7.2 fixture set. An unknown route cannot
// silently replace a missing module while preserving the total count.
var catalog = [...]struct{ name, event string }{
	{"ai_analysis_engine", "maintenance_note"},
	{"ai_containment", "agent_identity_delegation"},
	{"api_fortress", "api_request"},
	{"auth_fortress", "login_success"},
	{"cloud_posture", "posture_check"},
	{"data_poisoning", "dataset_update"},
	{"deepfake_shield", "audio_analysis"},
	{"identity_monitor", "service_account_activity"},
	{"injection_shield", "http_request"},
	{"iot_shield", "firmware_check"},
	{"llm_firewall", "llm_input"},
	{"network_guardian", "network_connection"},
	{"quantum_crypto", "crypto_inventory"},
	{"ransomware", "backup_status"},
	{"runtime_watcher", "process_start"},
	{"supply_chain", "build_artifact"},
}

func scope(name string) string {
	switch name {
	case "ai_analysis_engine":
		return "correlation-only"
	case "deepfake_shield":
		return "non-speech"
	case "ransomware":
		return "receipt-only"
	default:
		return "flag-rate"
	}
}

type counts struct {
	Inputs, Receipts, Quiet, UnexpectedFlags, WarningExpected, WarningMissing, Unscored, UnscoredFlags int
}

type timing struct {
	P50NS, P95NS, P99NS, ClockNS int64
	ClockLimited                 clockLimits `json:",omitzero"`
}

// A median can hide a single timing at the clock floor. Compare each
// measurement to its own round's clock cost before sorting either series.
type clockLimits struct{ P50, P95, P99 int }

func clockHits(samples, clock [rounds]int64) int {
	n := 0
	for i, x := range samples {
		if x <= clock[i] {
			n++
		}
	}
	return n
}

func (t timing) Limited() bool {
	return t.ClockLimited != (clockLimits{})
}

func (s summary) limitedProfiles() int {
	n := 0
	for _, m := range s.Modules {
		for _, t := range []timing{m.Spread, m.Repeat} {
			if t.Limited() {
				n++
			}
		}
	}
	return n
}

type moduleResult struct {
	Module, Scope, FixtureEvent string
	counts
	Spread, Repeat timing
}

type summary struct {
	SourceSHA256    string
	ConfirmedSHA256 string `json:",omitempty"`
	Modules         []moduleResult
	ScoredModules   int
	Totals          counts
	Interpretation  string
}

func (c *counts) add(other counts) {
	c.Inputs += other.Inputs
	c.Receipts += other.Receipts
	c.Quiet += other.Quiet
	c.UnexpectedFlags += other.UnexpectedFlags
	c.WarningExpected += other.WarningExpected
	c.WarningMissing += other.WarningMissing
	c.Unscored += other.Unscored
	c.UnscoredFlags += other.UnscoredFlags
}

func hasFlag(state byte) bool { return state == 'F' || state == 'B' }

type caseGroup uint8

const (
	quietGroup caseGroup = iota
	warningGroup
	unscoredGroup
)

// Score and compare against the same fixture plan, independent of the
// outcome that either file happened to record.
func (k series) groupAt(i int) caseGroup {
	if scope(k.Module) != "flag-rate" {
		return unscoredGroup
	}
	if k.Module == "data_poisoning" && k.Profile == "repeat" && i >= shared {
		return warningGroup
	}
	return quietGroup
}

// RecordStates describes input positions. Multiple alerts for a single
// position are still one flagged case. Each repeated profile starts with
// the same 32 inputs as its spread counterpart.
func score(k series, states string, skip int) counts {
	var c counts
	for i := skip; i < len(states); i++ {
		flagged := hasFlag(states[i])
		c.Inputs++
		c.Receipts++
		switch k.groupAt(i) {
		case unscoredGroup:
			c.Unscored++
			if flagged {
				c.UnscoredFlags++
			}
		case warningGroup:
			c.WarningExpected++
			if !flagged {
				c.WarningMissing++
			}
		case quietGroup:
			c.Quiet++
			if flagged {
				c.UnexpectedFlags++
			}
		}
	}
	return c
}

func (m measurement) valid(event string) bool {
	n := 1024
	if m.Module == "deepfake_shield" {
		n = 256
	}
	if m.Event != event || m.Label == "" || m.Scope != scope(m.Module) || m.Samples != n || m.Reported != n ||
		len(m.RecordStates) != n || m.ClockNS < 0 || m.WallNS <= 0 || m.Bytes < 0 || m.Allocs < 0 ||
		m.MedianNS < 0 || m.P95NS == 0 || m.MedianNS > m.P95NS || m.P95NS > m.P99NS || m.P99NS > m.WallNS {
		return false
	}
	flags, info := 0, 0
	for _, v := range m.RecordStates {
		switch v {
		case '.':
		case 'I':
			info++
		case 'F':
			flags++
		case 'B':
			flags++
			info++
		default:
			return false
		}
	}
	if flags != m.Flagged || m.Alerts < flags || m.Notices < info || (flags == 0 && m.Alerts != 0) || (info == 0 && m.Notices != 0) {
		return false
	}
	alerts, notices := m.Alerts, m.Notices
	for kind, count := range m.Types {
		level, name, ok := strings.Cut(kind, "/")
		if !ok || name == "" || count <= 0 {
			return false
		}
		switch level {
		case "INFO":
			notices -= count
		case "LOW", "MEDIUM", "HIGH", "CRITICAL":
			alerts -= count
		default:
			return false
		}
		if alerts < 0 || notices < 0 {
			return false
		}
	}
	return alerts == 0 && notices == 0
}

func sameResults(a, b measurement) bool {
	return a.Label == b.Label && a.RecordStates == b.RecordStates && maps.Equal(a.Types, b.Types)
}

func median(v [rounds]int64) int64 {
	slices.Sort(v[:])
	return v[len(v)/2]
}

func (r *run) profile(k series, event string) (timing, error) {
	var p50, p95, p99, clock [rounds]int64
	first := r.trials[slot{k, 0}]
	for round := range rounds {
		m, ok := r.trials[slot{k, round}]
		if !ok || !m.valid(event) || !sameResults(first, m) {
			return timing{}, fmt.Errorf("%s/%s: missing or inconsistent round %d", k.Module, k.Profile, round)
		}
		p50[round], p95[round], p99[round], clock[round] = m.MedianNS, m.P95NS, m.P99NS, m.ClockNS
	}
	if r.cases[k] != score(k, first.RecordStates, 0) {
		return timing{}, fmt.Errorf("%s/%s: replay counts disagree with individual results", k.Module, k.Profile)
	}
	return timing{
		P50NS: median(p50), P95NS: median(p95), P99NS: median(p99), ClockNS: median(clock),
		ClockLimited: clockLimits{clockHits(p50, clock), clockHits(p95, clock), clockHits(p99, clock)},
	}, nil
}

func (r *run) summarize() (summary, error) {
	if len(r.trials) != len(catalog)*2*rounds || len(r.cases) != len(catalog)*3 {
		return summary{}, errors.New("expected 160 timings, 32 profile replays and 16 distinct summaries")
	}
	s := summary{
		SourceSHA256:   r.digest,
		Modules:        make([]moduleResult, 0, len(catalog)),
		Interpretation: "Synthetic cases only. Unexpected flags apply only to quiet cases. No production false-positive rate or detection estimate. Timings are medians of five rounds per profile.",
	}
	for _, route := range catalog {
		a, b := series{route.name, "spread"}, series{route.name, "repeat"}
		spread, err := r.profile(a, route.event)
		if err != nil {
			return summary{}, err
		}
		repeat, err := r.profile(b, route.event)
		if err != nil {
			return summary{}, err
		}
		first, second := r.trials[slot{a, 0}], r.trials[slot{b, 0}]
		if first.Label != second.Label || first.RecordStates[:shared] != second.RecordStates[:shared] {
			return summary{}, fmt.Errorf("%s: profiles disagree on shared inputs", route.name)
		}
		c := r.cases[a]
		c.add(score(b, second.RecordStates, shared))
		if c != r.cases[series{route.name, "distinct"}] {
			return summary{}, fmt.Errorf("%s: distinct counts disagree with profiles", route.name)
		}
		if c.Quiet > 0 {
			s.ScoredModules++
		}
		s.Totals.add(c)
		s.Modules = append(s.Modules, moduleResult{
			Module: route.name, Scope: scope(route.name), FixtureEvent: route.event,
			counts: c, Spread: spread, Repeat: repeat,
		})
	}
	return s, nil
}

// verifyOutcomes checks the expectations of a validated synthetic run.
// Use distinct counts so a shared input counts once, even in a comparison.
// Unscored cases have no expected outcome. Informational notices are allowed.
func (r *run) verifyOutcomes(s summary) error {
	var issues []error
	for _, m := range s.Modules {
		if m.UnexpectedFlags > 0 {
			issues = append(issues, fmt.Errorf("%s: unexpected flags on %d of %d quiet cases", m.Module, m.UnexpectedFlags, m.Quiet))
		}
	}
	if err := r.verifyWarnings(); err != nil {
		issues = append(issues, err)
	}
	return errors.Join(issues...)
}

// verifyWarnings runs only after summarize has checked the fixture plan,
// positions and type totals for every round. Saved runs lack per-position
// types. If all expected positions are flagged and the only alerts are
// exactly that many of the required type, each must have received one.
func (r *run) verifyWarnings() error {
	k := series{"data_poisoning", "repeat"}
	c := r.cases[k]
	if c.WarningExpected == 0 || c.WarningMissing != 0 {
		return errors.New("data_poisoning/repeat: expected warning positions are missing flags")
	}
	for i := range rounds {
		m := r.trials[slot{k, i}]
		if m.Alerts != c.WarningExpected || m.Types["CRITICAL/data_integrity_violation"] != c.WarningExpected {
			return fmt.Errorf("data_poisoning/repeat: round %d cannot establish one critical integrity warning per expected case", i)
		}
	}
	return nil
}

func (s *summary) confirm(primary, other *run) error {
	s.ConfirmedSHA256 = ""
	if primary.digest == other.digest {
		return errors.New("same file supplied twice")
	}
	if _, err := other.summarize(); err != nil {
		return err
	}
	// Event metadata, line endings and JSON spacing can change the file
	// digest without changing a single measurement.
	distinct := false
	// Use catalog order so a disagreement always identifies the same
	// first module and profile, even when several outcomes differ.
	for _, route := range catalog {
		for _, profile := range []string{"spread", "repeat"} {
			for i := range rounds {
				k := slot{series{route.name, profile}, i}
				a, b := primary.trials[k], other.trials[k]
				switch {
				case a.Label != b.Label:
					return outcomeMismatch{k.series, "fixture labels differ"}
				case a.RecordStates != b.RecordStates:
					return outcomeMismatch{k.series, "individual outcomes differ"}
				case !maps.Equal(a.Types, b.Types):
					return outcomeMismatch{k.series, "alert type counts differ"}
				}
				if a.ClockNS != b.ClockNS || a.WallNS != b.WallNS || a.MedianNS != b.MedianNS ||
					a.P95NS != b.P95NS || a.P99NS != b.P99NS || a.Bytes != b.Bytes || a.Allocs != b.Allocs {
					distinct = true
				}
			}
		}
	}
	if !distinct {
		return errors.New("identical measurements in every round. Supply a separate saved run")
	}
	s.ConfirmedSHA256 = other.digest
	return nil
}
