package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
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
	if len(raw) > 512<<10 || json.Unmarshal(raw, &m) != nil || m == nil {
		fmt.Fprintln(out, "    Dispatcher statistics: unknown")
		return
	}
	if raw, ok := m["outputs"]; ok {
		var outputs any
		if json.Unmarshal(raw, &outputs) == nil {
			defer renderAlertOutputs(out, outputs)
		}
		delete(m, "outputs")
	}
	if raw, ok := m["alerts"]; ok {
		var alerts map[string]any
		if json.Unmarshal(raw, &alerts) == nil {
			defer fmt.Fprintf(out, "    Alert webhooks: delivered %s, waiting %s, given up %s\n",
				outputCount(alerts, "delivered"), outputCount(alerts, "waiting"), outputCount(alerts, "dead_letters"))
		}
		delete(m, "alerts")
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

// renderAlertOutputs shows the counts of alerts.outputs, at most 8 of them.
func renderAlertOutputs(out io.Writer, value any) {
	list, _ := value.([]any)
	if len(list) == 0 {
		return
	}
	fmt.Fprintln(out, "\n  Alert outputs (since the engine started):")
	for _, item := range list[:min(len(list), 8)] {
		m, _ := item.(map[string]any)
		name, _ := m["name"].(string)
		if len(name) > 32 || strings.IndexFunc(name, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			name = "?"
		}
		count := func(key string) string { return outputCount(m, key) }
		note := ""
		if best, _ := m["best_effort"].(bool); best {
			note = " (udp, best effort)"
		}
		if _, email := m["collecting"]; email {
			note = fmt.Sprintf(" (email messages; alerts collecting %s, held by the hourly limit %s, not listed %s)",
				count("collecting"), count("held_by_hourly_limit"), count("not_listed"))
		}
		fmt.Fprintf(out, "    %s: sent %s, waiting %s, failed %s, dropped %s%s\n",
			name, count("sent"), count("waiting"), count("failed"), count("dropped"), note)
		if problem, _ := m["last_error"].(string); problem != "" {
			fmt.Fprintf(out, "      last error: %s\n", core.PlainText(problem, 200))
		}
	}
}

func outputCount(m map[string]any, key string) string {
	n, ok := m[key].(float64)
	if !ok || n < 0 {
		return "unknown"
	}
	return strconv.FormatFloat(n, 'f', 0, 64)
}
