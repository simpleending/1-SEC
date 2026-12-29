package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

var errRolloutUnconfirmed = errors.New("saved inventory does not confirm the requested rollout")

// The operator supplies one roster, one reference time and pages from one
// query. Counts describe only the supplied evidence, never a live endpoint.
type rolloutAsset struct {
	Asset             string   `json:"asset"`
	Result            string   `json:"result"`
	Same              int      `json:"same"`
	Different         int      `json:"different"`
	DifferentVersions []string `json:"different_versions,omitempty"`
	Stale             int      `json:"stale"`
	Unknown           int      `json:"unknown"`
	TimeConflict      int      `json:"time_conflict"`
}

type rolloutCheck struct {
	Name                 string         `json:"name"`
	Scope                string         `json:"scope"`
	Expected             string         `json:"expected_version"`
	AsOf                 time.Time      `json:"as_of"`
	MaxAge               string         `json:"max_age"`
	Pages                int            `json:"pages"`
	PageSequenceComplete bool           `json:"page_sequence_complete"`
	TimeConflict         bool           `json:"page_time_conflict"`
	Matched              int            `json:"matched_assets"`
	ExpectedAssets       int            `json:"expected_assets,omitempty"`
	ExceptionsOnly       bool           `json:"exceptions_only,omitempty"`
	Assets               []rolloutAsset `json:"assets"`
	Satisfied            bool           `json:"satisfied"`
}

func (q *versionLookup) checkRollout(data []byte, out io.Writer, asJSON, exceptions bool) error {
	var input struct {
		AsOf          time.Time `json:"as_of"`
		MaxAge        string    `json:"max_age"`
		Assets, Pages json.RawMessage
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || input.AsOf.IsZero() || len(input.Pages) == 0 || input.Pages[0] != '[' {
		return errors.New("--check needs as_of, max_age, assets and a pages array")
	}
	limit, err := time.ParseDuration(input.MaxAge)
	if err != nil || limit <= 0 {
		return errors.New("max_age must be a positive duration such as 24h")
	}
	result := rolloutCheck{Name: q.Name, Scope: q.Scope, Expected: q.Expect, AsOf: input.AsOf, MaxAge: input.MaxAge}
	assets := json.NewDecoder(bytes.NewReader(input.Assets))
	if tok, err := assets.Token(); err != nil || tok != json.Delim('[') || !assets.More() {
		return errors.New("assets must list 1 to 4096 unique labels")
	}
	// A comma inside a label may only increase the allocation hint.
	capacity := min(4096, 1+bytes.Count(input.Assets, []byte{','}))
	result.Assets = make([]rolloutAsset, 0, capacity)
	index := make(map[string]int, capacity)
	for assets.More() {
		var label string
		if len(index) == 4096 {
			return errors.New("at most 4096 expected assets")
		}
		if assets.Decode(&label) != nil || !versionText(label) {
			return fmt.Errorf("invalid asset label at position %d", len(index)+1)
		}
		if _, ok := index[label]; ok {
			return fmt.Errorf("duplicate asset label at position %d", len(index)+1)
		}
		index[label] = len(result.Assets)
		result.Assets = append(result.Assets, rolloutAsset{Asset: label})
	}
	if err := q.readPages(input.Pages); err != nil {
		return err
	}
	result.Pages = len(q.Pages)
	// Count contiguous rows. Equal totals cannot prove a common snapshot.
	total, next := q.Pages[0].Total, 0
	result.PageSequenceComplete = true
	cutoff := input.AsOf.Add(-limit)
	for i, p := range q.Pages {
		if p.Offset != next || p.Total != total || (i > 0 && p.Rows == 0) {
			result.PageSequenceComplete = false
		}
		next += p.Rows
		future := p.AsOf.After(input.AsOf)
		if future {
			result.TimeConflict = true
		}
		for _, m := range p.Matches {
			n, wanted := index[m.Asset]
			if !wanted {
				continue
			}
			a := &result.Assets[n]
			switch {
			case future || m.Result == "time_conflict":
				a.TimeConflict++
			case m.Stale || m.Observed.Before(cutoff):
				a.Stale++
			case m.Result == "same":
				a.Same++
			case m.Result == "different":
				a.Different++
				if exceptions {
					a.DifferentVersions = append(a.DifferentVersions, m.Version)
				}
			default:
				a.Unknown++
			}
		}
	}
	result.PageSequenceComplete = result.PageSequenceComplete && next == total
	for i := range result.Assets {
		a := &result.Assets[i]
		switch {
		case a.TimeConflict > 0:
			a.Result = "time_conflict"
		case a.Same > 0 && a.Different > 0:
			a.Result = "mixed"
		case a.Different > 0:
			a.Result = "different"
		case a.Stale > 0:
			a.Result = "stale"
		case a.Unknown > 0:
			a.Result = "unknown"
		case a.Same > 0:
			a.Result = "same"
			result.Matched++
		default:
			a.Result = "unconfirmed"
		}
	}
	result.Satisfied = result.PageSequenceComplete && !result.TimeConflict && result.Matched == len(result.Assets)
	if exceptions {
		result.keepExceptions()
	}
	if asJSON {
		err = json.NewEncoder(out).Encode(result)
	} else {
		err = result.writeText(out)
	}
	if err != nil {
		return err
	}
	if !result.Satisfied {
		return errRolloutUnconfirmed
	}
	return nil
}

// Filter only after the full roster, page sequence and reference time have
// determined the result. An empty list can still have a page-level problem.
func (r *rolloutCheck) keepExceptions() {
	r.ExceptionsOnly = true
	r.ExpectedAssets = len(r.Assets)
	rows := r.Assets[:0]
	for _, a := range r.Assets {
		if a.Result == "same" {
			continue
		}
		slices.Sort(a.DifferentVersions)
		a.DifferentVersions = slices.Compact(a.DifferentVersions)
		rows = append(rows, a)
	}
	r.Assets = rows
}

func (r *rolloutCheck) writeText(out io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Saved versions of %q in %q compared with %q\n", r.Name, r.Scope, r.Expected)
	total := len(r.Assets)
	if r.ExceptionsOnly {
		total = r.ExpectedAssets
	}
	fmt.Fprintf(&b, "As of %s · maximum age %s · %d of %d assets matched\n", r.AsOf.UTC().Format(time.RFC3339Nano), r.MaxAge, r.Matched, total)
	if !r.PageSequenceComplete {
		b.WriteString("Incomplete page sequence. Check offsets and totals.\n")
	}
	if r.TimeConflict {
		b.WriteString("A page is later than the supplied reference time.\n")
	}
	if r.ExceptionsOnly {
		fmt.Fprintf(&b, "Assets without a confirmed match: %d\n", len(r.Assets))
	}
	for _, a := range r.Assets {
		fmt.Fprintf(&b, "  %-13s %q", a.Result, a.Asset)
		if len(a.DifferentVersions) > 0 {
			const preview = 3
			shown := min(preview, len(a.DifferentVersions))
			fmt.Fprintf(&b, "\n    Other versions %q", a.DifferentVersions[:shown])
			if more := len(a.DifferentVersions) - shown; more > 0 {
				fmt.Fprintf(&b, " (+%d more in --json)", more)
			}
		}
		b.WriteByte('\n')
	}
	if r.Satisfied {
		b.WriteString("All expected labels match in the supplied records.\n")
	} else {
		b.WriteString("Rollout unconfirmed in the supplied records.\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}
