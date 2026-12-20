package main

import (
	"encoding/json"
	"fmt"
)

// Derive deltas only inside a single bus lifetime. A missing snapshot
// breaks the series so an unavailable sample cannot look like zero loss.
type reportWindow struct{ epoch, rejected, retries int64 }

func (p *reportWindow) summary(raw []byte) string {
	var snap struct {
		Bus map[string]*int64 `json:"bus"`
	}
	old := *p
	*p = reportWindow{}
	if json.Unmarshal(raw, &snap) != nil {
		return "unknown (metrics unavailable)"
	}
	b := snap.Bus
	get := func(name string) int64 {
		v := b["observer_reports_"+name]
		if v == nil {
			return -1
		}
		return *v
	}
	available := get("available")
	if available == 0 {
		if r := get("rejected"); r >= 0 {
			return fmt.Sprintf("unavailable • rejected %d", r)
		}
		return "unavailable"
	}
	if available != 1 {
		return "unknown (metrics unavailable)"
	}
	for _, k := range []string{"pending", "pending_bytes", "oldest_seconds", "blocked", "rejected", "retry_errors", "confirmed"} {
		if get(k) < 0 {
			return "unknown (incomplete metrics)"
		}
	}
	if get("blocked") > 1 {
		return "unknown (incomplete metrics)"
	}
	depth := fmt.Sprintf("%d queued, %s", get("pending"), formatBytes(get("pending_bytes")))
	if get("capacity") > 0 && get("capacity_bytes") > 0 {
		depth = fmt.Sprintf("%d/%d queued, %s/%s", get("pending"), get("capacity"), formatBytes(get("pending_bytes")), formatBytes(get("capacity_bytes")))
	}
	*p = reportWindow{get("epoch_ms"), get("rejected"), get("retry_errors")}
	delta := "process totals"
	if p.epoch > 0 && old.epoch > 0 {
		if p.epoch != old.epoch || p.rejected < old.rejected || p.retries < old.retries {
			delta = "counters reset"
		} else {
			delta = fmt.Sprintf("change +%d/+%d", p.rejected-old.rejected, p.retries-old.retries)
		}
	}
	return fmt.Sprintf("%s • oldest %ds • blocked %t • broker confirmed %d • rejected/retries %d/%d (%s)", depth, get("oldest_seconds"), get("blocked") == 1, get("confirmed"), p.rejected, p.retries, delta)
}
