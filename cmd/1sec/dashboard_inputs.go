package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The wire format must distinguish missing counts from measured zeroes.
// Decode optional evidence separately so a partial summary cannot hide status.
type monitorInputs struct {
	Samples      *uint64         `json:"samples"`
	Reported     *uint64         `json:"reported"`
	Missing      *uint64         `json:"missing"`
	Truncated    *uint64         `json:"truncated"`
	Unavailable  *uint64         `json:"unavailable"`
	Stale        *uint64         `json:"stale"`
	Inconsistent *uint64         `json:"inconsistent"`
	Last         core.InputState `json:"last"`
	LastReceipt  *time.Time      `json:"last_receipt"`
	Inventory    json.RawMessage `json:"inventory"`
}

// Counts are cumulative since module start. A nil breakdown means there
// was no usable sampled row. A measured row can have five zero counts.
type inputGapCounts struct {
	Missing      uint64 `json:"missing"`
	Truncated    uint64 `json:"truncated"`
	Unavailable  uint64 `json:"unavailable"`
	Stale        uint64 `json:"stale"`
	Inconsistent uint64 `json:"inconsistent"`
}

// Only project a validated, sampled summary after checking clock order.
func (s monitorInputs) gapCounts() *inputGapCounts {
	return &inputGapCounts{
		Missing: *s.Missing, Truncated: *s.Truncated, Unavailable: *s.Unavailable,
		Stale: *s.Stale, Inconsistent: *s.Inconsistent,
	}
}

func (g *inputGapCounts) reasons() []string {
	if g == nil {
		return nil
	}
	var parts []string
	for _, v := range []struct {
		name string
		n    uint64
	}{
		{"missing", g.Missing}, {"truncated", g.Truncated}, {"unavailable", g.Unavailable},
		{"stale", g.Stale}, {"inconsistent", g.Inconsistent},
	} {
		if v.n != 0 {
			parts = append(parts, fmt.Sprintf("%s %d", v.name, v.n))
		}
	}
	return parts
}

func (g *inputGapCounts) Text() string { return strings.Join(g.reasons(), ", ") }

// Wrap between reasons so even the largest exact counter stays intact.
func (g *inputGapCounts) write(w io.Writer, prefix string) {
	line := ""
	for _, part := range g.reasons() {
		switch {
		case line == "":
			line = prefix + part
		case len(line)+2+len(part) > 78:
			fmt.Fprintln(w, line)
			line = "      " + part
		default:
			line += ", " + part
		}
	}
	if line != "" {
		fmt.Fprintln(w, line)
	}
}

func reconciles(total *uint64, counts ...*uint64) bool {
	// Keep the same exact integer range as the browser.
	if total == nil || *total > 1<<53-1 {
		return false
	}
	left := *total
	for _, count := range counts {
		if count == nil || *count > left {
			return false
		}
		left -= *count
	}
	return left == 0
}

func (s monitorInputs) valid() bool {
	if !reconciles(s.Samples, s.Reported, s.Missing, s.Truncated, s.Unavailable, s.Stale, s.Inconsistent) {
		return false
	}
	if *s.Samples == 0 {
		return s.Last == "" && s.LastReceipt == nil
	}
	if s.LastReceipt == nil || s.LastReceipt.IsZero() {
		return false
	}
	count := map[core.InputState]*uint64{
		core.InputReported: s.Reported, core.InputMissing: s.Missing, core.InputTruncated: s.Truncated,
		core.InputUnavailable: s.Unavailable, core.InputStale: s.Stale, core.InputInconsistent: s.Inconsistent,
	}[s.Last]
	return count != nil && *count > 0
}

type monitorInventory struct {
	Expected        *uint64 `json:"expected"`
	ReportedMatches *uint64 `json:"reported_matches"`
	Different       *uint64 `json:"different"`
	Unknown         *uint64 `json:"unknown"`
	Stale           *uint64 `json:"stale"`
}

// An omitted comparison has no denominator. A supplied but invalid
// comparison is visible as unknown, independently of the sample counts.
func readInputInventory(raw json.RawMessage) (v monitorInventory, present, valid bool) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return v, false, false
	}
	valid = json.Unmarshal(raw, &v) == nil && reconciles(v.Expected, v.ReportedMatches, v.Different, v.Unknown) &&
		*v.Expected > 0 && v.Stale != nil && *v.Stale <= *v.Unknown
	return v, true, valid
}

func renderInputInventory(w io.Writer, name string, raw json.RawMessage) {
	v, present, valid := readInputInventory(raw)
	if !present {
		return
	}
	if !valid {
		fmt.Fprintf(w, "  %-22s inventory unknown\n", name)
		return
	}
	fmt.Fprintf(w, "  %-22s inventory %d expected, %d reported matches, %d different, %d unknown (%d stale)\n", name, *v.Expected, *v.ReportedMatches, *v.Different, *v.Unknown, *v.Stale)
}

// Keep a bounded view even when a malformed or custom status reply is large.
// All sixteen built-in modules fit without omitting any configured module.
const maxInputEvidenceModules = 128

func inputModuleLabels(status monitorStatus) ([]string, map[string]int) {
	names := make([]string, len(status.Modules))
	counts := make(map[string]int, len(status.Modules))
	for i, mod := range status.Modules {
		names[i] = strings.TrimSpace(monitorFit(mod.Name, 22))
		counts[names[i]]++
	}
	return names, counts
}

// The engine already returns its UTC status timestamp. Decode it separately
// from the rest of the status reply; older/malformed optional timestamps
// cannot hide otherwise valid local evidence.
func inputSnapshotTime(raw json.RawMessage) time.Time {
	var at time.Time
	if json.Unmarshal(raw, &at) != nil || at.IsZero() {
		return time.Time{}
	}
	return at.UTC()
}

func inputReceiptAge(snapshot, receipt time.Time) (time.Duration, bool) {
	if snapshot.IsZero() || receipt.IsZero() || receipt.After(snapshot) {
		return 0, false
	}
	age := snapshot.Sub(receipt)
	// time.Sub saturates for an out-of-range interval; that is not a
	// measured receipt age.
	if age == time.Duration(1<<63-1) {
		return 0, false
	}
	return age.Truncate(time.Second), true
}

// renderInputSummary reports selected inputs, not detector execution or asset
// health. No arbitrary cadence or client-clock freshness is inferred.
func renderInputSummary(w io.Writer, status monitorStatus) {
	fmt.Fprintln(w, "  SELECTED INPUTS  since module start / receipt time in UTC")
	fmt.Fprintln(w, "  Detector execution and expected cadence: not measured.")
	fmt.Fprintln(w, "  Reported fields do not prove authenticity, safety or delivery.")
	if status.Modules == nil {
		fmt.Fprintln(w, "  module roster not reported")
		return
	}
	if len(status.Modules) == 0 {
		fmt.Fprintln(w, "  empty module roster")
		return
	}
	if len(status.Modules) > maxInputEvidenceModules {
		fmt.Fprintf(w, "  module roster exceeds local display limit (%d received); evidence unknown\n", len(status.Modules))
		return
	}
	snapshot := inputSnapshotTime(status.SnapshotTime)
	names, counts := inputModuleLabels(status)
	for i, mod := range status.Modules {
		name := names[i]
		switch {
		case name == "":
			fmt.Fprintln(w, "  (unnamed) | invalid module name")
			continue
		case counts[name] > 1:
			fmt.Fprintf(w, "  %-22s | ambiguous module name\n", name)
			continue
		case mod.Enabled == nil:
			fmt.Fprintf(w, "  %-22s | configuration unknown\n", name)
			continue
		case !*mod.Enabled:
			fmt.Fprintf(w, "  %-22s | configured off\n", name)
			continue
		case len(mod.Input) == 0 || bytes.Equal(bytes.TrimSpace(mod.Input), []byte("null")):
			fmt.Fprintf(w, "  %-22s | configured on | summary not reported by this reply\n", name)
			continue
		}
		var s monitorInputs
		decodeErr := json.Unmarshal(mod.Input, &s)
		if decodeErr != nil || !s.valid() {
			fmt.Fprintf(w, "  %-22s | configured on | input evidence unknown (invalid summary)\n", name)
			fmt.Fprintln(w, "    receipt age at engine snapshot: unknown")
			// A malformed receipt can stop the decoder before it reaches the
			// separate inventory. Validate only that aggregate; never infer an age.
			if decodeErr != nil {
				var fields struct {
					Inventory json.RawMessage `json:"inventory"`
				}
				if json.Unmarshal(mod.Input, &fields) == nil {
					renderInputInventory(w, name, fields.Inventory)
				}
			} else {
				renderInputInventory(w, name, s.Inventory)
			}
			continue
		}
		if *s.Samples == 0 {
			fmt.Fprintf(w, "  %-22s | configured on | no selected samples\n", name)
			renderInputInventory(w, name, s.Inventory)
			continue
		}
		if !snapshot.IsZero() && s.LastReceipt.After(snapshot) {
			fmt.Fprintf(w, "  %-22s | configured on | input evidence unknown (clock ordering)\n", name)
			fmt.Fprintln(w, "    receipt age at engine snapshot: unknown")
			renderInputInventory(w, name, s.Inventory)
			continue
		}
		fmt.Fprintf(w, "  %-22s | configured on\n", name)
		fmt.Fprintf(w, "    %d/%d reported | last input: %s\n", *s.Reported, *s.Samples, string(s.Last))
		if *s.Reported < *s.Samples {
			s.gapCounts().write(w, "    Gaps since start: ")
		}
		fmt.Fprintf(w, "    received %s\n", s.LastReceipt.UTC().Format(time.RFC3339Nano))
		if age, ok := inputReceiptAge(snapshot, *s.LastReceipt); ok {
			fmt.Fprintf(w, "    receipt age at engine snapshot: %s\n", age)
		} else {
			fmt.Fprintln(w, "    receipt age at engine snapshot: unknown")
		}
		renderInputInventory(w, name, s.Inventory)
	}
}
