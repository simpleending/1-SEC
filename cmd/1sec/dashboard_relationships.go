package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func renderRelationships(w io.Writer, data []byte) {
	var response struct {
		Hunt     *hunterReport `json:"file_hunt"`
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
		Expired *uint64 `json:"source_expired_on_arrival"`
		Drops   *uint64 `json:"source_queue_drops"`
	}
	if json.Unmarshal(data, &response) != nil {
		fmt.Fprintln(w, "  Related activity unknown")
		return
	}
	response.Hunt.render(w)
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
	if response.Expired != nil {
		fmt.Fprintf(w, "  IP alerts outside the window on arrival  %d since startup\n", *response.Expired)
	}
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

type hunterReport struct {
	State   string               `json:"state"`
	At      *time.Time           `json:"as_of"`
	Through *uint64              `json:"through"`
	Indexed *uint64              `json:"indexed"`
	Skipped *uint64              `json:"skipped"`
	Total   *uint64              `json:"total"`
	Matches []core.FileHuntMatch `json:"matches"`
}

func (h *hunterReport) render(w io.Writer) {
	if h == nil {
		return
	}
	switch h.State {
	case "disabled", "starting", "stale", "stopped", "unavailable":
		fmt.Fprintf(w, "  Rust file hunter %s. No current results.\n", h.State)
		return
	case "observed":
	default:
		fmt.Fprintln(w, "  File index unknown")
		return
	}
	if h.At == nil || h.At.IsZero() || h.Through == nil || h.Indexed == nil || h.Skipped == nil || h.Total == nil || h.Matches == nil || uint64(len(h.Matches)) != min(*h.Total, 16) {
		fmt.Fprintln(w, "  File index unknown")
		return
	}
	fmt.Fprintf(w, "  RUST FILE HUNTER  %d indexed, %d excluded, %d groups through #%d at %s\n", *h.Indexed, *h.Skipped, *h.Total, *h.Through, h.At.UTC().Format(time.RFC3339))
	for _, m := range h.Matches[:min(5, len(h.Matches))] {
		label := "Same reported digest"
		if m.Relation == "same_writer" {
			label = "Shared reported writer"
		} else if m.Relation != "same_content" {
			fmt.Fprintln(w, "  Unknown relationship")
			continue
		}
		if m.Paths < 2 || m.Relation == "same_writer" && m.Paths < 3 || uint64(m.Paths) > *h.Indexed || len(m.Samples) != min(8, m.Paths) {
			fmt.Fprintln(w, "  Incomplete evidence")
			continue
		}
		fmt.Fprintf(w, "  %s across %d paths, observations %v\n", label, m.Paths, m.Samples)
		if len(m.Alerts) > 0 {
			fmt.Fprintf(w, "    Linked alert %s\n", monitorFit(m.Alerts[0], 40))
		}
	}
	fmt.Fprintln(w, "  Review only. Backups or deployments can match. Current file presence is unknown.")
}
