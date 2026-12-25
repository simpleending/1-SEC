package main

import (
	"encoding/json"
	"fmt"
	"io"
)

// renderDispatcherEvidence projects only documented local gauges. A queue entry
// can be taken by a worker before the remote application has observed anything.
func renderDispatcherEvidence(out io.Writer, raw []byte, readErr error) {
	fmt.Fprintln(out, "  WEBHOOK DISPATCHER (local snapshot)")
	defer fmt.Fprintln(out, "    Independent receiver delivery: unknown (not measured by this status).")
	if readErr != nil {
		fmt.Fprintln(out, "    Dispatcher statistics: unavailable")
		return
	}
	var m map[string]json.RawMessage
	if len(raw) > 16<<10 || json.Unmarshal(raw, &m) != nil || m == nil {
		fmt.Fprintln(out, "    Dispatcher statistics: unknown")
		return
	}
	// A current engine represents an unconfigured dispatcher with this single
	// message. Do not turn a partial/contradictory reply into a known off state.
	if message, ok := m["message"]; ok {
		var text string
		if len(m) == 1 && json.Unmarshal(message, &text) == nil && text == "webhook dispatcher not configured" {
			fmt.Fprintln(out, "    Dispatcher: not configured (reported by engine)")
		} else {
			fmt.Fprintln(out, "    Dispatcher statistics: unknown")
		}
		return
	}
	// These API counters cross an existing JSON-number redaction boundary.
	// Show safe exact nonnegative integers, keep missing/malformed/null unknown,
	// and never display unrecognized keys, URLs or response text.
	gauge := func(key string) *int64 {
		var v *int64
		if json.Unmarshal(m[key], &v) != nil || v == nil || *v < 0 || *v > 1<<53-1 {
			return nil
		}
		return v
	}
	depth, capacity := gauge("queue_depth"), gauge("queue_capacity")
	if depth != nil && capacity != nil && *depth > *capacity {
		depth, capacity = nil, nil
	}
	dead, circuits := gauge("dead_letters"), gauge("open_circuits")
	workers, retries := gauge("workers"), gauge("max_retries")
	if depth == nil && capacity == nil && dead == nil && circuits == nil && workers == nil && retries == nil {
		fmt.Fprintln(out, "    Dispatcher statistics: unknown")
		return
	}
	fmt.Fprintf(out, "    Queue depth: %s; capacity: %s\n", displayCount(depth), displayCount(capacity))
	fmt.Fprintf(out, "    Retained dead letters: %s; open circuits: %s\n", displayCount(dead), displayCount(circuits))
	fmt.Fprintf(out, "    Configured workers: %s; retry limit: %s (not observed attempts)\n", displayCount(workers), displayCount(retries))
}
