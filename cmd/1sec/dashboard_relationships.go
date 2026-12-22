package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

func renderRelationships(w io.Writer, data []byte) {
	var response struct {
		Activity *struct {
			Retained   *uint64              `json:"retained"`
			Missing    *uint64              `json:"missing_scope"`
			Evicted    *uint64              `json:"evicted"`
			Duplicates *uint64              `json:"duplicate_ids"`
			Late       *uint64              `json:"unlinked_alerts"`
			Total      *uint64              `json:"total_groups"`
			Groups     []core.ActivityGroup `json:"groups"`
			Files      *struct {
				Seen         *uint64            `json:"observations"`
				WithProcess  *uint64            `json:"with_process"`
				Paths        *uint64            `json:"paths"`
				Uncertain    *uint64            `json:"uncertain_paths"`
				Reappeared   *uint64            `json:"reappearances"`
				Unidentified *uint64            `json:"without_path"`
				Recent       []core.FileHistory `json:"recent"`
			} `json:"files"`
		} `json:"activity"`
		Drops *uint64 `json:"source_queue_drops"`
	}
	if json.Unmarshal(data, &response) != nil {
		fmt.Fprintln(w, "  Related activity unknown")
		return
	}
	a := response.Activity
	if a == nil {
		return
	}
	if response.Drops == nil || a.Retained == nil || a.Total == nil || a.Missing == nil || a.Evicted == nil || a.Late == nil || a.Duplicates == nil || a.Groups == nil || uint64(len(a.Groups)) > *a.Total {
		fmt.Fprintln(w, "  Related activity unknown")
		return
	}
	fmt.Fprintf(w, "  RELATED ACTIVITY  %d observations, %d overlapping groups in 15 min\n", *a.Retained, *a.Total)
	fmt.Fprintf(w, "  Since startup  %d missing scope / %d displaced / %d repeated IDs / %d unlinked alerts / %d IP queue drops\n", *a.Missing, *a.Evicted, *a.Duplicates, *a.Late, *response.Drops)
	for _, g := range a.Groups[:min(5, len(a.Groups))] {
		if len(g.Sequences) == 0 || g.Samples < 2 {
			fmt.Fprintln(w, "  Incomplete group")
			continue
		}
		fmt.Fprintf(w, "  #%d  %s  %d samples  %s\n", g.Sequences[0], monitorFit(g.Relationship, 20), g.Samples, monitorFit(strings.Join(g.Kinds, " / "), 70))
		if len(g.AlertIDs) > 0 {
			fmt.Fprintf(w, "    Linked alert %s\n", monitorFit(g.AlertIDs[0], 40))
		}
	}
	f := a.Files
	if f == nil || f.Seen == nil || f.WithProcess == nil || f.Paths == nil || f.Uncertain == nil || f.Reappeared == nil || f.Unidentified == nil || *f.WithProcess > *f.Seen || *f.Uncertain > *f.Paths || *f.Paths > *f.Seen || *f.Reappeared > *f.Seen {
		fmt.Fprintln(w, "  File evidence unknown")
		return
	}
	fmt.Fprintf(w, "  FILE HISTORY  %d returns, %d paths, %d/%d with process, %d without path, %d uncertain paths\n", *f.Reappeared, *f.Paths, *f.WithProcess, *f.Seen, *f.Unidentified, *f.Uncertain)
	for _, r := range f.Recent[:min(len(f.Recent), 5)] {
		fmt.Fprintf(w, "  #%d  %s  %s  returns %d  digest %s  writer changes %d\n", r.Sequence, monitorFit(r.Source, 16), monitorFit(r.Change, 22), r.Reappearances, monitorFit(r.Comparison, 12), r.WriterChanges)
		if r.AlertID != "" {
			fmt.Fprintf(w, "    Linked alert %s\n", monitorFit(r.AlertID, 40))
		}
	}
	fmt.Fprintln(w, "  Shared context or a returning path alone does not establish an incident.")
}

func holdOverview(items []core.GatewayHoldState) string {
	paused := 0
	for _, h := range items {
		switch h.State {
		case "paused":
			paused++
		case "ready", "released", "expired":
		default:
			return "Gateway holds unknown"
		}
	}
	return fmt.Sprintf("Gateway holds   %d paused / %d enrolled", paused, len(items))
}
func holdDetails(w io.Writer, items []core.GatewayHoldState) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintln(w, "  GATEWAY HOLDS  admission only / resets on restart")
	for _, item := range items {
		fmt.Fprintf(w, "  %s  %s  %ds  %d denials during last hold", monitorFit(item.Name, 48), monitorFit(item.State, 16), item.Seconds, item.Denied)
		if item.State == "paused" && item.Until != nil {
			fmt.Fprintf(w, "  until %s UTC", item.Until.UTC().Format("01-02 15:04:05"))
		}
		fmt.Fprintln(w)
	}
}
