package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"strings"
)

// Preserve the existing per-reply limit and bound separators and trailing space.
const modulePairLimit = 2*operatorStatusLimit + 4096

//go:embed module_evidence_compare.html
var moduleComparisonHTML string

type moduleRoster struct {
	Listed   int `json:"listed"`
	Disabled int `json:"disabled"`
	Outside  int `json:"outside_catalog"`
}

type moduleComparison struct {
	Scope        string             `json:"scope"`
	Baseline     moduleRoster       `json:"baseline"`
	Candidate    moduleRoster       `json:"candidate"`
	Changed      int                `json:"changed_modules"`
	Compared     int                `json:"comparable_sections"`
	Lost         *int               `json:"lost"`
	Gained       *int               `json:"gained"`
	ReadableBoth *int               `json:"readable_in_both"`
	GapsBoth     *int               `json:"gaps_in_both"`
	GapCounts    []savedGapCount    `json:"gap_counts,omitempty"`
	Modules      []moduleDifference `json:"modules"`
}

type moduleDifference struct {
	Name        string              `json:"name"`
	Baseline    string              `json:"baseline"`
	Candidate   string              `json:"candidate"`
	Changed     bool                `json:"changed"`
	Compared    int                 `json:"comparable_sections"`
	Differences []sectionDifference `json:"section_changes"`
	SharedGaps  []sectionDifference `json:"shared_gaps"`
	Sources     []sourceComparison  `json:"reported_sources,omitempty"`
}

// The single-reply reader already supplies fixed labels and an ordered
// set of typed fields. A numeric zero is available. Never compare values,
// infer a counter reset or carry an input-supplied name into a report.
type sourceComparison struct {
	Key             string   `json:"key"`
	Baseline        string   `json:"baseline"`
	Candidate       string   `json:"candidate"`
	BaselineFields  int      `json:"baseline_fields"`
	CandidateFields int      `json:"candidate_fields"`
	Total           int      `json:"total_fields"`
	Lost            []string `json:"lost_fields"`
	Gained          []string `json:"gained_fields"`
	Changed         bool     `json:"changed"`
}

func compareSavedSource(key string, left, right evidenceSource) sourceComparison {
	d := sourceComparison{Key: key, Baseline: left.State, Candidate: right.State, Total: len(left.Metrics), Lost: []string{}, Gained: []string{}}
	// Both projections construct lists in the same order, including
	// placeholders for absent fields.
	for i, field := range left.Metrics {
		before, after := field.Value != nil, right.Metrics[i].Value != nil
		if before {
			d.BaselineFields++
		}
		if after {
			d.CandidateFields++
		}
		if before && !after {
			d.Lost = append(d.Lost, field.Key)
		}
		if !before && after {
			d.Gained = append(d.Gained, field.Key)
		}
	}
	d.Changed = d.Baseline != d.Candidate || len(d.Lost)+len(d.Gained) > 0
	return d
}

func (s sourceComparison) Label() string {
	if s.Key == outcomeSection {
		return "Application outcomes"
	}
	if s.Key == "kernel_events" {
		return "Linux kernel notifications"
	}
	return "Process monitor (overall)"
}

func (d moduleDifference) SourcesChanged() bool {
	for _, s := range d.Sources {
		if s.Changed {
			return true
		}
	}
	return false
}

func (c moduleComparison) HasSourceChanges() bool {
	for _, d := range c.Modules {
		if d.Name == "runtime_watcher" && d.SourcesChanged() {
			return true
		}
	}
	return false
}

func (c moduleComparison) HasOutcomeChanges() bool {
	for _, d := range c.Modules {
		if d.Name != "runtime_watcher" && d.SourcesChanged() {
			return true
		}
	}
	return false
}

type sectionDifference struct {
	Key       string `json:"key"`
	Baseline  string `json:"baseline"`
	Candidate string `json:"candidate"`
}

// Keep the order explicit. These saved replies cannot establish clock order,
// common provenance, or continuity of a process or counter.
func readModuleComparison(src io.Reader, gapCounts bool, required evidenceRequirements) (moduleComparison, error) {
	limited := &io.LimitedReader{R: src, N: modulePairLimit + 1}
	dec := json.NewDecoder(limited)
	var pair [2]moduleEvidenceReport
	for i, side := range []string{"baseline", "candidate"} {
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return moduleComparison{}, fmt.Errorf("expected two saved /api/v1/modules replies, baseline first (invalid or missing %s)", side)
		}
		r, err := readModuleEvidence(bytes.NewReader(raw))
		if err != nil {
			return moduleComparison{}, fmt.Errorf("%s reply: %w", side, err)
		}
		pair[i] = r
	}
	var extra json.RawMessage
	if dec.Decode(&extra) != io.EOF || limited.N == 0 {
		return moduleComparison{}, fmt.Errorf("expected exactly two saved replies within %d bytes", modulePairLimit)
	}
	// Validate both replies and the stream boundary first. Requirements
	// target the candidate so an improvement over the baseline can pass.
	if err := required.checkCandidate(&pair[0], &pair[1]); err != nil {
		return moduleComparison{}, err
	}
	c := compareModuleEvidence(pair[0], pair[1])
	if gapCounts {
		c.GapCounts = savedGapCounts(pair[0], pair[1])
		c.Scope += " Gap counts compare saved values only. Zeros can be defaults. Loss signals do not count lost events. Counter continuity is unverified."
	}
	return c, nil
}

func (r moduleEvidenceReport) roster() moduleRoster {
	return moduleRoster{r.Received, r.Disabled, r.Outside}
}

// The reader has already projected each enabled built-in into one availability
// or gap reason per catalog key. Missing and disabled rows have neither.
func (row moduleEvidenceRow) sectionState(key string) string {
	for _, k := range row.Sections {
		if k == key {
			return "readable"
		}
	}
	for _, g := range row.Gaps {
		if g.Key == key {
			return g.Reason
		}
	}
	return ""
}

func compareModuleEvidence(a, b moduleEvidenceReport) moduleComparison {
	c := moduleComparison{
		Scope:     "Saved module states and section availability in supplied order. Source identity, timing and protection are unverified.",
		Baseline:  a.roster(),
		Candidate: b.roster(),
		Modules:   make([]moduleDifference, len(allModules)),
	}
	lost, gained, readableBoth, gapsBoth := 0, 0, 0, 0
	// Both replies have been normalized to the complete built-in catalog order.
	for i, m := range allModules {
		left, right := a.Modules[i], b.Modules[i]
		d := moduleDifference{
			Name:        m.Name,
			Baseline:    left.DisplayStatus(),
			Candidate:   right.DisplayStatus(),
			Differences: []sectionDifference{},
			SharedGaps:  []sectionDifference{},
		}
		for _, k := range evidenceSections[m.Name] {
			x, y := left.sectionState(k), right.sectionState(k)
			if x == "" || y == "" {
				continue
			}
			d.Compared++
			pair := sectionDifference{k, x, y}
			// Availability and changes answer different questions. Two gaps
			// may have the same reason or a different reason in each reply.
			switch {
			case x == "readable" && y == "readable":
				readableBoth++
			case x == "readable":
				lost++
			case y == "readable":
				gained++
			default:
				gapsBoth++
				d.SharedGaps = append(d.SharedGaps, pair)
			}
			if x != y {
				d.Differences = append(d.Differences, pair)
			}
		}
		if m.Name == "runtime_watcher" && left.sectionState("process_monitor") == "readable" && right.sectionState("process_monitor") == "readable" {
			d.Sources = []sourceComparison{
				compareSavedSource("process_monitor", a.Monitor, b.Monitor),
				compareSavedSource("kernel_events", a.Kernel, b.Kernel),
			}
		}
		if left.Outcomes != nil && right.Outcomes != nil {
			d.Sources = []sourceComparison{compareSavedSource(outcomeSection, *left.Outcomes, *right.Outcomes)}
		}
		d.Changed = d.Baseline != d.Candidate || len(d.Differences) > 0 || d.SourcesChanged()
		if d.Changed {
			c.Changed++
		}
		c.Compared += d.Compared
		c.Modules[i] = d
	}
	if c.Compared > 0 {
		c.Lost, c.Gained = &lost, &gained
		c.ReadableBoth, c.GapsBoth = &readableBoth, &gapsBoth
	}
	return c
}

func (c moduleComparison) ComparedModules() int {
	n := 0
	for _, m := range c.Modules {
		if m.Compared > 0 {
			n++
		}
	}
	return n
}

func (c moduleComparison) HasDifferences() bool {
	for _, m := range c.Modules {
		if len(m.Differences) > 0 {
			return true
		}
	}
	return false
}

func (c moduleComparison) SingleSharedGap() bool { return c.GapsBoth != nil && *c.GapsBoth == 1 }
func (c moduleComparison) HasSharedGaps() bool   { return c.GapsBoth != nil && *c.GapsBoth > 0 }
func (c moduleComparison) HasLoss() bool         { return c.Lost != nil && *c.Lost > 0 }
func (c moduleComparison) HasGain() bool         { return c.Gained != nil && *c.Gained > 0 }

func (c moduleComparison) write(dst io.Writer, mode string) error {
	if mode == "json" {
		return json.NewEncoder(dst).Encode(c)
	}
	w := bufio.NewWriterSize(dst, 16<<10)
	switch mode {
	case "html":
		page, err := template.New("comparison").Funcs(template.FuncMap{
			"position": func(i int) int { return i + 1 },
			"words":    func(s string) string { return strings.ReplaceAll(s, "_", " ") },
		}).Parse(reportStyle + moduleComparisonHTML)
		if err != nil {
			return err
		}
		if err := page.Execute(w, c); err != nil {
			return err
		}
	case "table":
		fmt.Fprintln(w, "1-SEC  /  Module changes")
		for i, r := range []moduleRoster{c.Baseline, c.Candidate} {
			fmt.Fprintf(w, "%-10s %d built-ins listed, %d disabled, %d outside catalog\n", []string{"Baseline", "Candidate"}[i], r.Listed, r.Disabled, r.Outside)
		}
		if c.Baseline.Listed == 0 && c.Candidate.Listed == 0 {
			fmt.Fprintln(w, "Neither reply lists any built-in modules.")
		} else {
			fmt.Fprintf(w, "%d of %d built-ins changed\n", c.Changed, len(c.Modules))
		}
		if c.Compared == 0 {
			fmt.Fprintln(w, "No comparable sections. See the module states below.")
		} else {
			fmt.Fprintf(w, "%d comparable sections, %d no longer readable, %d newly readable\n", c.Compared, *c.Lost, *c.Gained)
			gapLabel := "gaps"
			if c.SingleSharedGap() {
				gapLabel = "gap"
			}
			fmt.Fprintf(w, "%d readable in both, %d %s in both replies\n", *c.ReadableBoth, *c.GapsBoth, gapLabel)
		}
		if len(c.GapCounts) > 0 {
			fmt.Fprintln(w, "\nRuntime Watcher gap counts")
			fmt.Fprintf(w, "%-24s %-7s %20s %20s\n", "Indicator", "Reading", "Baseline", "Candidate")
			for _, row := range c.GapCounts {
				fmt.Fprintf(w, "%-24s %-7s %20s %20s\n", row.Label, row.Reading, row.Before(), row.After())
			}
			fmt.Fprintln(w, "A dash means missing or invalid. Zero can be a default.")
			fmt.Fprintln(w, "Continuity is unknown. Loss signals do not count lost events.")
			fmt.Fprintln(w, "Value changes alone do not affect the changed module count.")
		}
		if c.HasOutcomeChanges() {
			fmt.Fprintln(w, "Application reporting or readable fields changed. This does not verify blocking.")
		}
		if c.HasSourceChanges() {
			fmt.Fprintln(w, "Reported states or field availability differ for Runtime Watcher.")
		}
		fmt.Fprintln(w, "\n    Module or section          Baseline          Candidate")
		for _, m := range c.Modules {
			mark := " "
			if m.Changed {
				mark = "*"
			}
			fmt.Fprintf(w, "  %s %-26s %-17s %s\n", mark, m.Name, m.Baseline, m.Candidate)
			for _, d := range m.Differences {
				fmt.Fprintf(w, "      %-24s %-17s %s\n", d.Key, d.Baseline, d.Candidate)
			}
			for _, s := range m.Sources {
				fmt.Fprintf(w, "    %-26s %-17s %s\n", s.Label(), s.Baseline, s.Candidate)
				fmt.Fprintf(w, "      %-24s %-17s %d/%d\n", "Readable fields", fmt.Sprintf("%d/%d", s.BaselineFields, s.Total), s.CandidateFields, s.Total)
				for _, field := range s.Lost {
					fmt.Fprintf(w, "      No longer readable   %s\n", field)
				}
				for _, field := range s.Gained {
					fmt.Fprintf(w, "      Newly readable       %s\n", field)
				}
			}
			if m.Name == "runtime_watcher" && len(m.Sources) > 0 {
				fmt.Fprintln(w, "    Overall state includes kernel issues. Field values can still differ.")
			}
		}
		if c.HasSharedGaps() {
			fmt.Fprintln(w, "\nGaps in both replies")
			fmt.Fprintln(w, "    Module or section          Baseline          Candidate")
			for _, m := range c.Modules {
				if len(m.SharedGaps) == 0 {
					continue
				}
				fmt.Fprintf(w, "    %s\n", m.Name)
				for _, g := range m.SharedGaps {
					fmt.Fprintf(w, "      %-24s %-17s %s\n", g.Key, g.Baseline, g.Candidate)
				}
			}
			fmt.Fprintln(w, "    A changed gap reason also appears in the module comparison above.")
		}
		fmt.Fprintln(w, "\n* Changed state, gap reason or field availability.")
		fmt.Fprintln(w, "Sections count only for modules enabled in both saved replies.")
		fmt.Fprintln(w, "Input order only. Source identity, timing and protection are unverified.")
	default:
		return errors.New("unknown saved comparison format")
	}
	return w.Flush()
}
