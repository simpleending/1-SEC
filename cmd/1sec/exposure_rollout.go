package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

var errRolloutUnconfirmed = errors.New("saved inventory does not confirm the requested rollout")

// Match the precision of saved observation timestamps. time.Parse alone
// accepts out-of-range zone offsets and silently truncates subnanoseconds.
var rolloutStartFormat = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func readRolloutStart(raw json.RawMessage, asOf time.Time) (*time.Time, error) {
	if raw == nil {
		return nil, nil
	}
	var stamp string
	if json.Unmarshal(raw, &stamp) == nil && rolloutStartFormat.MatchString(stamp) {
		start, err := time.Parse(time.RFC3339, stamp)
		if err == nil && !start.IsZero() && !start.After(asOf) {
			return &start, nil
		}
	}
	return nil, errors.New("observed_since must be an RFC 3339 timestamp no later than as_of")
}

// The operator supplies one roster, one reference time and pages from one
// query. Counts describe only the supplied evidence, never a live endpoint.
type rolloutAsset struct {
	ObservedSince     *time.Time        `json:"observed_since,omitempty"`
	BeforeWindow      int               `json:"before_window,omitempty"`
	RequiredPlatforms []rolloutPlatform `json:"required_platforms,omitempty"`
	Expected          string            `json:"expected_version,omitempty"`
	Asset             string            `json:"asset"`
	Result            string            `json:"result"`
	Same              int               `json:"same"`
	Different         int               `json:"different"`
	DifferentVersions []string          `json:"different_versions,omitempty"`
	Stale             int               `json:"stale"`
	Unknown           int               `json:"unknown"`
	TimeConflict      int               `json:"time_conflict"`
}

type rolloutCheck struct {
	ObservedSince        *time.Time     `json:"observed_since,omitempty"`
	Name                 string         `json:"name"`
	Scope                string         `json:"scope"`
	Expected             string         `json:"expected_version,omitempty"`
	PerAsset             bool           `json:"per_asset,omitempty"`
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
		AsOf          time.Time       `json:"as_of"`
		MaxAge        string          `json:"max_age"`
		ObservedSince json.RawMessage `json:"observed_since"`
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
	since, err := readRolloutStart(input.ObservedSince, input.AsOf)
	if err != nil {
		return err
	}
	result := rolloutCheck{ObservedSince: since, Name: q.Name, Scope: q.Scope, Expected: q.Expect, PerAsset: q.PerAsset, AsOf: input.AsOf, MaxAge: input.MaxAge}
	assets := json.NewDecoder(bytes.NewReader(input.Assets))
	assets.DisallowUnknownFields()
	if tok, err := assets.Token(); err != nil || tok != json.Delim('[') || !assets.More() {
		return errors.New("assets must list 1 to 4096 unique labels")
	}
	// Each per-asset object adds one separator. Embedded commas may
	// increase this estimate, but the actual limit applies to decoded rows.
	capacity := 1 + bytes.Count(input.Assets, []byte{','})
	if q.PerAsset {
		capacity /= 2
	}
	capacity = min(4096, capacity)
	result.Assets = make([]rolloutAsset, 0, capacity)
	index := make(map[string]int, capacity)
	type rosterRow struct {
		Asset         string
		Expected      string          `json:"expected_version"`
		Platforms     json.RawMessage `json:"required_platforms"`
		ObservedSince json.RawMessage `json:"observed_since"`
	}
	var plans []io.Reader
	// Adjacent rows often share a rollout wave. Reuse the last parsed
	// timestamp only on an exact match within this one saved plan.
	lastStart, lastRaw := since, input.ObservedSince
	var row rosterRow
	for assets.More() {
		if len(index) == 4096 {
			return errors.New("at most 4096 expected assets")
		}
		// Missing fields must not inherit values from the previous row.
		row = rosterRow{}
		if q.PerAsset {
			if assets.Decode(&row) != nil || !versionText(row.Asset) || !versionText(row.Expected) {
				return fmt.Errorf("expected asset and expected_version at position %d", len(index)+1)
			}
		} else if assets.Decode(&row.Asset) != nil || !versionText(row.Asset) {
			return fmt.Errorf("invalid asset label at position %d", len(index)+1)
		}
		if _, ok := index[row.Asset]; ok {
			return fmt.Errorf("duplicate asset label at position %d", len(index)+1)
		}
		n := len(result.Assets)
		a := rolloutAsset{Asset: row.Asset, Expected: row.Expected}
		if row.ObservedSince != nil {
			if !bytes.Equal(row.ObservedSince, lastRaw) {
				lastStart, err = readRolloutStart(row.ObservedSince, input.AsOf)
				if err != nil {
					return fmt.Errorf("asset at position %d: %w", n+1, err)
				}
				lastRaw = row.ObservedSince
			}
			a.ObservedSince = lastStart
		}
		if row.Platforms != nil {
			// Mark this row for the corresponding list in the ordered stream.
			// A missing field needs no decoder work or output fields.
			if plans == nil {
				plans = make([]io.Reader, 0, capacity)
			}
			plans = append(plans, bytes.NewReader(row.Platforms))
			a.RequiredPlatforms = []rolloutPlatform{}
		}
		index[row.Asset] = n
		result.Assets = append(result.Assets, a)
	}
	platforms, err := readPlatformPlans(result.Assets, plans)
	if err != nil {
		return err
	}
	cutoff := input.AsOf.Add(-limit)
	visit := func(asOf time.Time, m versionMatch) {
		n, wanted := index[m.Asset]
		if !wanted {
			return
		}
		a := &result.Assets[n]
		expected := q.Expect
		if q.PerAsset {
			expected = a.Expected
		}
		switch {
		case asOf.After(input.AsOf) || m.Result == "time_conflict":
			a.TimeConflict++
		case m.Stale || m.Observed.Before(cutoff):
			a.Stale++
		case (since != nil && m.Observed.Before(*since)) || (a.ObservedSince != nil && m.Observed.Before(*a.ObservedSince)):
			a.BeforeWindow++
		case m.Version == "":
			a.Unknown++
		case m.Version == expected:
			a.Same++
			if len(a.RequiredPlatforms) > 0 {
				platforms.record(n, m, a)
			}
		default:
			a.Different++
			if exceptions {
				a.DifferentVersions = append(a.DifferentVersions, m.Version)
			}
		}
	}

	if err := q.readPages(input.Pages, visit); err != nil {
		return err
	}
	result.Pages = len(q.Pages)
	// Count contiguous rows. Equal totals cannot prove a common snapshot.
	total, next := q.Pages[0].Total, 0
	result.PageSequenceComplete = true
	for i, p := range q.Pages {
		if p.Offset != next || p.Total != total || (i > 0 && p.Rows == 0) {
			result.PageSequenceComplete = false
		}
		next += p.Rows
		if p.AsOf.After(input.AsOf) {
			result.TimeConflict = true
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
		case a.BeforeWindow > 0:
			a.Result = "before_window"
		case a.Unknown > 0:
			a.Result = "unknown"
		case a.Same > 0 && !a.platformsCovered():
			a.Result = "platform_gap"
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
	if r.PerAsset {
		fmt.Fprintf(&b, "Saved versions of %q in %q compared with the version expected for each asset\n", r.Name, r.Scope)
	} else {
		fmt.Fprintf(&b, "Saved versions of %q in %q compared with %q\n", r.Name, r.Scope, r.Expected)
	}
	total := len(r.Assets)
	if r.ExceptionsOnly {
		total = r.ExpectedAssets
	}
	fmt.Fprintf(&b, "As of %s · maximum age %s · %d of %d assets matched\n", r.AsOf.UTC().Format(time.RFC3339Nano), r.MaxAge, r.Matched, total)
	if r.ObservedSince != nil {
		fmt.Fprintf(&b, "Plan requires observations at or after %s\n", r.ObservedSince.UTC().Format(time.RFC3339Nano))
	}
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
		if r.PerAsset {
			fmt.Fprintf(&b, "  expected %q", a.Expected)
		}
		if a.ObservedSince != nil {
			fmt.Fprintf(&b, "  asset start %s", a.ObservedSince.UTC().Format(time.RFC3339Nano))
		}
		if a.BeforeWindow > 0 {
			fmt.Fprintf(&b, "\n    Observations before the required start: %d", a.BeforeWindow)
		}
		if len(a.DifferentVersions) > 0 {
			const preview = 3
			shown := min(preview, len(a.DifferentVersions))
			fmt.Fprintf(&b, "\n    Other versions %q", a.DifferentVersions[:shown])
			if more := len(a.DifferentVersions) - shown; more > 0 {
				fmt.Fprintf(&b, " (+%d more in --json)", more)
			}
		}
		b.WriteByte('\n')
		for _, p := range a.RequiredPlatforms {
			if !p.ExpectedSeen {
				fmt.Fprintf(&b, "    No timely match for arch %q", p.Arch)
				if p.Train != "" {
					fmt.Fprintf(&b, " on release train %q", p.Train)
				}
				b.WriteByte('\n')
			}
		}
	}
	if r.Satisfied {
		b.WriteString("All expected labels match in the supplied records.\n")
	} else {
		b.WriteString("Rollout unconfirmed in the supplied records.\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}
