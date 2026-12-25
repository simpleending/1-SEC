package exposure

// Opt-in VEX (OpenVEX and CycloneDX) applied to findings. A statement is the
// author's claim about a product, so it only changes findings on the assets the
// operator lists, always shows its source, and never removes a finding.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// VEXConfig names one local document and the assets its author speaks for.
type VEXConfig struct {
	Path   string   `yaml:"path"`
	Assets []string `yaml:"assets"`
}

const (
	maxVEXDocuments  = 64
	maxVEXStatements = 100000

	vexNotAffected   = "not_affected"
	vexAffected      = "affected"
	vexFixed         = "fixed"
	vexInvestigating = "under_investigation"
)

// VEXView says which statement applies to a finding.
type VEXView struct {
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
	Author        string `json:"author,omitempty"`
	Document      string `json:"document"`
	At            string `json:"at,omitempty"`
}

// VEXDocumentView reports how much of a document could be used.
type VEXDocumentView struct {
	Document   string `json:"document"`
	Format     string `json:"format"`
	Statements int    `json:"statements"`
	// Skipped statements lack a usable product, vulnerability or reason.
	Skipped int      `json:"skipped"`
	Assets  []string `json:"assets"`
}

type vexStatement struct {
	view     VEXView
	at       time.Time
	assets   map[string]bool
	product  Component
	versions []string // empty means every version of the product
}

type vexIndex struct {
	byID      map[string][]vexStatement // upper-case vulnerability ID
	documents []VEXDocumentView
}

func validateVEX(docs []VEXConfig, assets map[string]string) error {
	if len(docs) > maxVEXDocuments {
		return fmt.Errorf("exposure accepts at most %d vex documents", maxVEXDocuments)
	}
	for i, d := range docs {
		if !filepath.IsAbs(d.Path) {
			return fmt.Errorf("exposure.vex[%d].path must be absolute", i)
		}
		if len(d.Assets) == 0 {
			return fmt.Errorf("exposure.vex[%d].assets must list the assets this document speaks for", i)
		}
		for _, id := range d.Assets {
			if assets[id] == "" {
				return fmt.Errorf("exposure.vex[%d] names unknown asset %q", i, id)
			}
		}
	}
	return nil
}

// loadVEX fails on an unreadable or unrecognised document, so a configured
// statement is never silently absent.
func loadVEX(docs []VEXConfig) (*vexIndex, error) {
	index := &vexIndex{byID: map[string][]vexStatement{}}
	total := 0
	for _, cfg := range docs {
		name := clean(filepath.Base(cfg.Path), 128)
		data, err := readVEX(cfg.Path)
		if err != nil {
			return nil, reject(ErrInput, "vex document %s: %v", name, err)
		}
		assets := map[string]bool{}
		for _, id := range cfg.Assets {
			assets[id] = true
		}
		summary := VEXDocumentView{Document: name, Assets: slices.Clone(cfg.Assets)}
		add := func(ids []string, s vexStatement) {
			s.assets, s.view.Document = assets, name
			for _, id := range ids {
				index.byID[strings.ToUpper(id)] = append(index.byID[strings.ToUpper(id)], s)
			}
		}
		var head struct {
			Context   string `json:"@context"`
			BOMFormat string `json:"bomFormat"`
		}
		if err := json.Unmarshal(data, &head); err != nil {
			return nil, reject(ErrInput, "vex document %s is not valid JSON", name)
		}
		switch {
		case strings.HasPrefix(head.Context, "https://openvex.dev/ns"):
			summary.Format = "openvex"
			err = parseOpenVEX(data, &summary, add)
		case head.BOMFormat == "CycloneDX":
			summary.Format = "cyclonedx"
			err = parseCycloneDXVEX(data, &summary, add)
		default:
			err = errors.New("not an OpenVEX or CycloneDX document")
		}
		if err != nil {
			return nil, reject(ErrInput, "vex document %s: %v", name, err)
		}
		if total += summary.Statements; total > maxVEXStatements {
			return nil, reject(ErrInput, "vex documents hold more than %d statements", maxVEXStatements)
		}
		index.documents = append(index.documents, summary)
	}
	return index, nil
}

func readVEX(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxDocument+1))
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	if len(data) > MaxDocument {
		return nil, errors.New("is too large")
	}
	return data, nil
}

type openVEXProduct struct {
	ID          string `json:"@id"`
	Identifiers struct {
		PURL string `json:"purl"`
	} `json:"identifiers"`
	Subcomponents []openVEXProduct `json:"subcomponents"`
}

func (p openVEXProduct) purl() string {
	if p.Identifiers.PURL != "" {
		return p.Identifiers.PURL
	}
	return p.ID
}

func parseOpenVEX(data []byte, summary *VEXDocumentView, add func([]string, vexStatement)) error {
	var doc struct {
		Author     string    `json:"author"`
		Timestamp  time.Time `json:"timestamp"`
		Updated    time.Time `json:"last_updated"`
		Statements []struct {
			Vulnerability struct {
				Name    string   `json:"name"`
				Aliases []string `json:"aliases"`
			} `json:"vulnerability"`
			Timestamp       time.Time        `json:"timestamp"`
			Updated         time.Time        `json:"last_updated"`
			Products        []openVEXProduct `json:"products"`
			Status          string           `json:"status"`
			Justification   string           `json:"justification"`
			ImpactStatement string           `json:"impact_statement"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return errors.New("does not follow the OpenVEX 0.2 layout")
	}
	for _, st := range doc.Statements {
		reason := clean(st.Justification, 128)
		if reason == "" {
			reason = clean(st.ImpactStatement, 300)
		}
		at := st.Updated
		for _, other := range []time.Time{st.Timestamp, doc.Updated, doc.Timestamp} {
			if at.IsZero() {
				at = other
			}
		}
		var products []Component
		for _, p := range st.Products {
			// With subcomponents the claim is about those packages inside the
			// product, and the configured assets identify the product.
			targets := p.Subcomponents
			if len(targets) == 0 {
				targets = []openVEXProduct{p}
			}
			for _, target := range targets {
				if c, ok := parsePURL(target.purl()); ok {
					products = append(products, c)
				}
			}
		}
		ids := vulnerabilityIDs(append([]string{st.Vulnerability.Name}, st.Vulnerability.Aliases...))
		if !usable(st.Status, reason, ids) || len(products) == 0 {
			summary.Skipped++
			continue
		}
		used := false
		for _, product := range products {
			if st.Status == vexFixed && product.Version == "" {
				continue // "fixed" says nothing without the version that holds the fix
			}
			used = true
			add(ids, vexStatement{view: newVEXView(st.Status, reason, doc.Author, at), at: at, product: product})
		}
		if used {
			summary.Statements++
		} else {
			summary.Skipped++
		}
	}
	return nil
}

var cycloneStates = map[string]string{
	"not_affected": vexNotAffected, "false_positive": vexNotAffected,
	"resolved": vexFixed, "resolved_with_pedigree": vexFixed,
	"exploitable": vexAffected, "in_triage": vexInvestigating,
}

type cycloneComponent struct {
	Ref        string             `json:"bom-ref"`
	PURL       string             `json:"purl"`
	Components []cycloneComponent `json:"components"`
}

func parseCycloneDXVEX(data []byte, summary *VEXDocumentView, add func([]string, vexStatement)) error {
	var doc struct {
		Metadata struct {
			Timestamp time.Time        `json:"timestamp"`
			Component cycloneComponent `json:"component"`
			Supplier  struct {
				Name string `json:"name"`
			} `json:"supplier"`
		} `json:"metadata"`
		Components      []cycloneComponent `json:"components"`
		Vulnerabilities []struct {
			ID         string    `json:"id"`
			Updated    time.Time `json:"updated"`
			References []struct {
				ID string `json:"id"`
			} `json:"references"`
			Analysis struct {
				State         string `json:"state"`
				Justification string `json:"justification"`
				Detail        string `json:"detail"`
			} `json:"analysis"`
			Affects []struct {
				Ref      string `json:"ref"`
				Versions []struct {
					Version string `json:"version"`
					Range   string `json:"range"`
					Status  string `json:"status"`
				} `json:"versions"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return errors.New("does not follow the CycloneDX JSON layout")
	}
	refs := map[string]string{}
	var index func([]cycloneComponent, int)
	index = func(list []cycloneComponent, depth int) {
		for _, c := range list {
			if c.Ref != "" && c.PURL != "" {
				refs[c.Ref] = c.PURL
			}
			if depth < 32 {
				index(c.Components, depth+1)
			}
		}
	}
	index(append(doc.Components, doc.Metadata.Component), 0)

	for _, v := range doc.Vulnerabilities {
		status := cycloneStates[v.Analysis.State]
		reason := clean(v.Analysis.Justification, 128)
		if reason == "" {
			reason = clean(v.Analysis.Detail, 300)
		}
		at := v.Updated
		if at.IsZero() {
			at = doc.Metadata.Timestamp
		}
		names := []string{v.ID}
		for _, r := range v.References {
			names = append(names, r.ID)
		}
		ids := vulnerabilityIDs(names)
		if !usable(status, reason, ids) {
			summary.Skipped++
			continue
		}
		used := false
		for _, affect := range v.Affects {
			ref := affect.Ref
			if strings.HasPrefix(ref, "urn:cdx:") {
				_, ref, _ = strings.Cut(ref, "#")
			}
			raw := refs[ref]
			if raw == "" {
				raw = ref
			}
			product, ok := parsePURL(raw)
			if !ok {
				continue
			}
			var versions []string
			ranged := false
			for _, listed := range affect.Versions {
				ranged = ranged || listed.Range != ""
				// Only versions whose stated status agrees with the analysis.
				agrees := listed.Status == "" || (listed.Status == "unaffected") == (status == vexNotAffected || status == vexFixed)
				if listed.Version != "" && agrees {
					versions = append(versions, listed.Version)
				}
			}
			// Ranges are not evaluated; widening one to "every version" would be wrong.
			if ranged || (len(affect.Versions) > 0 && len(versions) == 0) {
				continue
			}
			if status == vexFixed && product.Version == "" && len(versions) == 0 {
				continue
			}
			used = true
			add(ids, vexStatement{view: newVEXView(status, reason, doc.Metadata.Supplier.Name, at), at: at, product: product, versions: versions})
		}
		if used {
			summary.Statements++
		} else {
			summary.Skipped++
		}
	}
	return nil
}

func vulnerabilityIDs(names []string) []string {
	var ids []string
	for _, name := range names {
		if token(name, 128) {
			ids = append(ids, strings.ToUpper(name))
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// usable requires a reason for every claim that would lower a finding.
func usable(status, reason string, ids []string) bool {
	if len(ids) == 0 {
		return false
	}
	switch status {
	case vexNotAffected:
		return reason != ""
	case vexAffected, vexFixed, vexInvestigating:
		return true
	}
	return false
}

func newVEXView(status, reason, author string, at time.Time) VEXView {
	view := VEXView{Status: status, Justification: reason, Author: clean(author, 128)}
	if !at.IsZero() {
		view.At = at.UTC().Format(time.RFC3339)
	}
	return view
}

func (s vexStatement) covers(c Component) bool {
	p := s.product
	// A distribution purl without a release ("debian:") covers its releases.
	sameScope := p.Scope == c.Scope || strings.HasSuffix(p.Scope, ":") && strings.HasPrefix(c.Scope, p.Scope)
	if !sameScope || matchName(p.Scope, p.Name) != matchName(c.Scope, packageName(c.Scope, c.Name)) || p.Arch != "" && c.Arch != "" && p.Arch != c.Arch {
		return false
	}
	if len(s.versions) > 0 {
		return slices.Contains(s.versions, c.Version)
	}
	return p.Version == "" || p.Version == c.Version
}

// caution orders statements issued at the same time: the safer claim wins.
var caution = map[string]int{vexAffected: 4, vexInvestigating: 3, vexNotAffected: 2, vexFixed: 1}

// find returns the newest statement about this component and vulnerability.
func (x *vexIndex) find(asset string, c Component, ids []string) *vexStatement {
	if x == nil {
		return nil
	}
	var best *vexStatement
	for _, id := range ids {
		list := x.byID[strings.ToUpper(id)]
		for i := range list {
			s := &list[i]
			if !s.assets[asset] || !s.covers(c) {
				continue
			}
			if best == nil || s.at.After(best.at) || s.at.Equal(best.at) && caution[s.view.Status] > caution[best.view.Status] {
				best = s
			}
		}
	}
	return best
}

// apply adjusts one evaluated row. History and stored lifecycle are untouched,
// so removing a document restores what the advisories say.
func (x *vexIndex) apply(w *row) {
	switch w.status {
	case StatusAffected, StatusNoFix, StatusReview:
	default:
		return
	}
	s := x.find(w.asset.ID, w.component, append([]string{w.result.id}, w.aliases...))
	if s == nil {
		return
	}
	view := s.view
	w.vex = &view
	who := view.Author
	if who == "" {
		who = "its author"
	}
	var note string
	switch view.Status {
	case vexNotAffected:
		w.status = StatusNotAffected
		note = fmt.Sprintf("A VEX statement from %s says this is not affected (%s).", who, view.Justification)
	case vexFixed:
		w.status = StatusRemediated
		note = fmt.Sprintf("A VEX statement from %s says this version contains the fix.", who)
	case vexAffected:
		note = fmt.Sprintf("A VEX statement from %s confirms this is affected.", who)
	case vexInvestigating:
		note = fmt.Sprintf("A VEX statement from %s says this is still under investigation.", who)
	}
	w.reasons = append(slices.Clone(w.reasons), note+" This is the author's claim and was not tested on this system.")
}
