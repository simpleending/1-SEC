package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

func renderInputInventory(w io.Writer, name string, raw json.RawMessage) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return
	}
	var v struct {
		Expected        *uint64 `json:"expected"`
		ReportedMatches *uint64 `json:"reported_matches"`
		Different       *uint64 `json:"different"`
		Unknown         *uint64 `json:"unknown"`
		Stale           *uint64 `json:"stale"`
	}
	if json.Unmarshal(raw, &v) != nil || !reconciles(v.Expected, v.ReportedMatches, v.Different, v.Unknown) || *v.Expected == 0 || v.Stale == nil || *v.Stale > *v.Unknown {
		fmt.Fprintf(w, "  %-22s inventory unknown\n", name)
		return
	}
	fmt.Fprintf(w, "  %-22s inventory %d expected, %d reported matches, %d different, %d unknown (%d stale)\n", name, *v.Expected, *v.ReportedMatches, *v.Different, *v.Unknown, *v.Stale)
}

// renderInputSummary omits unsupported servers. Totals count samples, not assets.
func renderInputSummary(w io.Writer, status monitorStatus) {
	header := false
	for _, mod := range status.Modules {
		if len(mod.Input) == 0 || bytes.Equal(mod.Input, []byte("null")) || mod.Enabled == nil || !*mod.Enabled {
			continue
		}
		if !header {
			fmt.Fprintln(w, "  SELECTED INPUTS  since startup / receipt time in UTC")
			fmt.Fprintln(w, "  Reported fields do not prove authenticity or safety.")
			fmt.Fprintf(w, "  %-22s %12s  %-12s %s\n", "Module", "Reported/all", "Last", "Received")
			header = true
		}
		name := monitorFit(mod.Name, 22)
		var s monitorInputs
		if json.Unmarshal(mod.Input, &s) != nil || !s.valid() {
			fmt.Fprintf(w, "  %-22s %12s  unknown\n", name, "-")
			continue
		}
		renderInputInventory(w, name, s.Inventory)
		if *s.Samples == 0 {
			fmt.Fprintf(w, "  %-22s %12s  no samples\n", name, "-")
			continue
		}
		fmt.Fprintf(w, "  %-22s %12s  %-12s %s\n", name, fmt.Sprintf("%d/%d", *s.Reported, *s.Samples), monitorFit(string(s.Last), 12), s.LastReceipt.UTC().Format("01-02 15:04:05"))
	}
}
