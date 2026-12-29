package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	versionInputBytes = 8 << 20
	versionPageLimit  = 128
	versionRowLimit   = 200
)

// A component page has no durable snapshot or tenant ID. Keep pages separate
// even when offsets, timestamps or asset labels appear to line up.
type versionLookup struct {
	PerAsset bool          `json:"-"`
	Name     string        `json:"name"`
	Scope    string        `json:"scope,omitempty"`
	Expect   string        `json:"expect,omitempty"`
	Pages    []versionPage `json:"pages"`
}

type versionPage struct {
	AsOf    time.Time      `json:"as_of"`
	Offset  int            `json:"offset"`
	Rows    int            `json:"rows"`
	Total   int            `json:"total"`
	Partial bool           `json:"partial_page"`
	Matches []versionMatch `json:"matches"`
}

type versionMatch struct {
	Asset    string    `json:"asset"`
	Scope    string    `json:"scope"`
	Arch     string    `json:"arch,omitempty"`
	Train    string    `json:"release_train,omitempty"`
	Version  string    `json:"version,omitempty"`
	Observed time.Time `json:"observed_at"`
	Stale    bool      `json:"stale"`
	Result   string    `json:"result"`
}

func versionText(s string) bool {
	return s != "" && len(s) <= 1024 && strings.TrimSpace(s) == s && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool { return r == utf8.RuneError || !unicode.IsPrint(r) }) < 0
}

func runVersionLookup(args []string, src io.Reader, out io.Writer) error {
	var query versionLookup
	fs := flag.NewFlagSet("exposure versions", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&query.Name, "name", "", "Exact package name")
	fs.StringVar(&query.Scope, "scope", "", "Exact inventory scope")
	fs.StringVar(&query.Expect, "expect", "", "Compare to this literal version within one scope")
	check := fs.Bool("check", false, "Check a roster of expected assets against saved pages")
	fs.BoolVar(&query.PerAsset, "per-asset", false, "With --check, read one expected version per asset instead of --expect")
	exceptions := fs.Bool("exceptions", false, "With --check, show only assets without a confirmed match")
	asJSON := fs.Bool("json", false, "Write JSON")
	if fs.Parse(args) != nil || fs.NArg() != 0 || !versionText(query.Name) {
		return errors.New("use exposure versions --name NAME with saved component pages on stdin. See 1sec help exposure for comparison and rollout options")
	}
	var invalid bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "json" && !versionText(f.Value.String()) {
			invalid = true
		}
	})
	if invalid || (query.Expect != "" && query.Scope == "") {
		return errors.New("use nonblank names and versions, and specify --scope with --expect")
	}
	if *exceptions && !*check {
		return errors.New("--exceptions requires --check")
	}
	if query.PerAsset && (!*check || query.Scope == "" || query.Expect != "") {
		return errors.New("--per-asset requires --check and --scope and cannot be combined with --expect")
	}
	if *check && !query.PerAsset && query.Expect == "" {
		return errors.New("--check requires --scope and either --expect or --per-asset")
	}
	data, err := io.ReadAll(io.LimitReader(src, versionInputBytes+1))
	if err != nil || len(data) > versionInputBytes || !utf8.Valid(data) || !unambiguousInputs(data) {
		return errors.New("expected UTF-8 inventory JSON up to 8 MiB without duplicate fields")
	}
	if *check {
		return query.checkRollout(data, out, *asJSON, *exceptions)
	}
	if err := query.readPages(data, nil); err != nil {
		return err
	}
	// Finish validating every page before writing any rows.
	if *asJSON {
		return json.NewEncoder(out).Encode(query)
	}
	return query.writeText(out)
}

// A rollout can count observations as they arrive. Regular lookups retain
// the matching rows on each page. Neither path writes until all pages validate.
type versionVisitor func(asOf time.Time, match versionMatch)

func (query *versionLookup) readPages(data []byte, visit versionVisitor) error {
	data = bytes.TrimSpace(data)
	dec := json.NewDecoder(bytes.NewReader(data))
	array := data[0] == '['
	if array {
		if _, err := dec.Token(); err != nil {
			return errors.New("invalid page array")
		}
	}
	for !array || dec.More() {
		if len(query.Pages) == versionPageLimit {
			return errors.New("at most 128 component pages per lookup")
		}
		page, err := query.readPage(dec, visit)
		if err != nil {
			return fmt.Errorf("component page %d: %w", len(query.Pages)+1, err)
		}
		query.Pages = append(query.Pages, page)
		if !array {
			break
		}
	}
	if len(query.Pages) == 0 {
		return errors.New("supply at least one saved component page")
	}
	return nil
}

func (q *versionLookup) readPage(dec *json.Decoder, visit versionVisitor) (versionPage, error) {
	var page struct {
		State                string
		AsOf                 time.Time `json:"as_of"`
		Total, Offset, Limit *int
		Items                json.RawMessage
	}
	var result versionPage
	if dec.Decode(&page) != nil || page.AsOf.IsZero() || page.Total == nil || page.Offset == nil || page.Limit == nil ||
		*page.Total < 0 || *page.Offset < 0 || *page.Offset > *page.Total || *page.Limit < 1 || *page.Limit > versionRowLimit ||
		(page.State != "ready" && !(page.State == "empty" && *page.Total == 0)) {
		return result, errors.New("invalid state, time or page bounds")
	}
	items := json.NewDecoder(bytes.NewReader(page.Items))
	if tok, err := items.Token(); err != nil || tok != json.Delim('[') {
		return result, errors.New("missing component items")
	}
	expected := min(*page.Limit, *page.Total-*page.Offset)
	result = versionPage{AsOf: page.AsOf, Offset: *page.Offset, Total: *page.Total, Partial: expected != *page.Total, Matches: []versionMatch{}}
	type componentRow struct {
		Asset     string
		Observed  time.Time `json:"observed_at"`
		Stale     *bool
		Component struct {
			Name, Scope, Version, Arch string
			Train                      string `json:"release_train"`
		}
	}
	var row componentRow
	for items.More() {
		if result.Rows == expected {
			return result, errors.New("more rows than the page declares")
		}
		result.Rows++
		// Missing fields must not inherit values from the previous row.
		row = componentRow{}
		if items.Decode(&row) != nil || !versionText(row.Asset) || row.Observed.IsZero() || row.Stale == nil ||
			!versionText(row.Component.Name) || !versionText(row.Component.Scope) {
			return result, fmt.Errorf("invalid component or missing observation fields at row %d", result.Rows)
		}
		c := row.Component
		if c.Name != q.Name || (q.Scope != "" && c.Scope != q.Scope) {
			continue
		}
		for _, label := range []string{c.Version, c.Arch, c.Train} {
			if label != "" && !versionText(label) {
				return result, fmt.Errorf("invalid version or platform label at row %d", result.Rows)
			}
		}
		m := versionMatch{Asset: row.Asset, Scope: c.Scope, Version: c.Version, Arch: c.Arch, Train: c.Train, Observed: row.Observed, Stale: *row.Stale}
		switch {
		case row.Observed.After(page.AsOf):
			m.Result = "time_conflict"
		case m.Stale:
			m.Result = "stale"
		case c.Version == "":
			m.Result = "unknown"
		case q.Expect == "":
			m.Result = "reported"
		case c.Version == q.Expect:
			m.Result = "same"
		default:
			m.Result = "different"
		}
		if visit != nil {
			visit(page.AsOf, m)
		} else {
			result.Matches = append(result.Matches, m)
		}
	}
	if result.Rows != expected {
		return result, errors.New("fewer rows than the page declares")
	}
	return result, nil
}

func (q *versionLookup) writeText(out io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Saved inventory for %q", q.Name)
	if q.Scope != "" {
		fmt.Fprintf(&b, " in %q", q.Scope)
	}
	if q.Expect != "" {
		fmt.Fprintf(&b, " compared with %q", q.Expect)
	}
	b.WriteString("\nFreshness is as recorded on each page. No live state checked.\n")
	for i, p := range q.Pages {
		fmt.Fprintf(&b, "Page %d · %s · %d of %d rows · offset %d", i+1, p.AsOf.UTC().Format(time.RFC3339Nano), p.Rows, p.Total, p.Offset)
		if p.Partial {
			b.WriteString(" · partial page")
		}
		b.WriteByte('\n')
		if len(p.Matches) == 0 {
			b.WriteString("  No matching record on this page.\n")
		}
		for _, m := range p.Matches {
			fmt.Fprintf(&b, "  %-13s asset=%q scope=%q", m.Result, m.Asset, m.Scope)
			if m.Version == "" {
				b.WriteString(" version=unknown")
			} else {
				fmt.Fprintf(&b, " version=%q", m.Version)
			}
			if m.Arch != "" {
				fmt.Fprintf(&b, " arch=%q", m.Arch)
			}
			if m.Train != "" {
				fmt.Fprintf(&b, " train=%q", m.Train)
			}
			fmt.Fprintf(&b, " observed=%s\n", m.Observed.UTC().Format(time.RFC3339Nano))
		}
	}
	_, err := io.WriteString(out, b.String())
	return err
}
