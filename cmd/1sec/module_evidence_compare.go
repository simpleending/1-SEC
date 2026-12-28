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
	Scope     string             `json:"scope"`
	Baseline  moduleRoster       `json:"baseline"`
	Candidate moduleRoster       `json:"candidate"`
	Changed   int                `json:"changed_modules"`
	Compared  int                `json:"comparable_sections"`
	Lost      *int               `json:"lost"`
	Gained    *int               `json:"gained"`
	Modules   []moduleDifference `json:"modules"`
}

type moduleDifference struct {
	Name        string              `json:"name"`
	Baseline    string              `json:"baseline"`
	Candidate   string              `json:"candidate"`
	Changed     bool                `json:"changed"`
	Compared    int                 `json:"comparable_sections"`
	Differences []sectionDifference `json:"section_changes"`
}

type sectionDifference struct {
	Key       string `json:"key"`
	Baseline  string `json:"baseline"`
	Candidate string `json:"candidate"`
}

// Keep the order explicit. These saved replies cannot establish clock order,
// common provenance, or continuity of a process or counter.
func readModuleComparison(src io.Reader) (moduleComparison, error) {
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
	return compareModuleEvidence(pair[0], pair[1]), nil
}

func (r moduleEvidenceReport) roster() moduleRoster {
	return moduleRoster{r.Received, r.Disabled, r.Outside}
}

// The reader has already projected each enabled built-in into one availability
// or gap reason per catalog key. Missing and disabled rows have neither.
func (r moduleEvidenceRow) sectionState(key string) string {
	for _, k := range r.Sections {
		if k == key {
			return "readable"
		}
	}
	for _, g := range r.Gaps {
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
	lost, gained := 0, 0
	// Both replies have been normalized to the complete built-in catalog order.
	for i, m := range allModules {
		left, right := a.Modules[i], b.Modules[i]
		d := moduleDifference{
			Name:        m.Name,
			Baseline:    left.DisplayStatus(),
			Candidate:   right.DisplayStatus(),
			Differences: []sectionDifference{},
		}
		for _, k := range evidenceSections[m.Name] {
			x, y := left.sectionState(k), right.sectionState(k)
			if x == "" || y == "" {
				continue
			}
			d.Compared++
			if x == y {
				continue
			}
			d.Differences = append(d.Differences, sectionDifference{k, x, y})
			if x == "readable" {
				lost++
			}
			if y == "readable" {
				gained++
			}
		}
		d.Changed = d.Baseline != d.Candidate || len(d.Differences) > 0
		if d.Changed {
			c.Changed++
		}
		c.Compared += d.Compared
		c.Modules[i] = d
	}
	if c.Compared > 0 {
		c.Lost, c.Gained = &lost, &gained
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

func (c moduleComparison) HasLoss() bool { return c.Lost != nil && *c.Lost > 0 }
func (c moduleComparison) HasGain() bool { return c.Gained != nil && *c.Gained > 0 }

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
		}
		fmt.Fprintln(w, "\n* Changed state or gap reason. Only changed sections appear below each module.")
		fmt.Fprintln(w, "Sections count only for modules enabled in both saved replies.")
		fmt.Fprintln(w, "Input order only. Source identity, timing and protection are unverified.")
	default:
		return errors.New("unknown saved comparison format")
	}
	return w.Flush()
}
