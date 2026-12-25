package main

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

// These rows are local executor records, not measurements from the affected system.
const executorHistoryLimit = "Executor status is reported by the local engine. The original action's effect is unknown from these records; any rollback readback refers only to rollback."
const executorHistoryUnknown = "Executor history unavailable; outcome unknown."
const executorHistoryEmpty = "No executor records returned for this view; outcome unknown."

func executorHistoryRows(data map[string]any) ([]any, string) {
	rows, ok := data["records"].([]any)
	if !ok || rows == nil {
		return nil, executorHistoryUnknown
	}
	if v, present := data["count"]; present {
		if n, valid := v.(float64); !valid || n != float64(len(rows)) {
			return nil, executorHistoryUnknown
		}
	}
	if len(rows) == 0 {
		return nil, executorHistoryEmpty
	}
	return rows, ""
}

func executorStatusLabel(v any) string {
	status, _ := v.(string)
	switch status {
	case "SUCCESS", "FAILED", "PENDING", "EXECUTING", "SKIPPED", "COOLDOWN", "DRY_RUN":
		return status
	default:
		return "unknown"
	}
}

// The producer counts each retained record once in by_status under the same lock.
func renderExecutorRecordCounts(out io.Writer, stats map[string]any) {
	total, ok := executorRecordCount(stats["total_records"])
	if !ok {
		fmt.Fprintln(out, "  Executor record count unknown; status breakdown not verified.")
		return
	}
	showTotal := func() {
		fmt.Fprintf(out, "  %-20s %d\n", "Executor records:", total)
	}
	source, supplied := stats["by_status"]
	if !supplied {
		showTotal()
		fmt.Fprintln(out, "  Executor status breakdown not reported.")
		return
	}
	buckets, ok := source.(map[string]any)
	if !ok || buckets == nil {
		showTotal()
		fmt.Fprintln(out, "  Executor status breakdown unavailable.")
		return
	}
	var sum uint64
	var exceeds, malformed, unknownLabel bool
	var parts []string
	for status, value := range buckets {
		count, ok := executorRecordCount(value)
		if !ok {
			malformed = true
			continue
		}
		if count > total-sum {
			exceeds = true
		} else {
			sum += count
		}
		if executorStatusLabel(status) == "unknown" {
			unknownLabel = true
		} else {
			parts = append(parts, fmt.Sprintf("%s:%d", status, count))
		}
	}
	// A valid subset can disprove the total even if another count is unreadable.
	if exceeds || (!malformed && sum != total) {
		fmt.Fprintln(out, "  Executor record count and status breakdown inconsistent; counts unknown.")
		return
	}
	showTotal()
	if malformed {
		fmt.Fprintln(out, "  Executor status breakdown unavailable.")
		return
	}
	if unknownLabel {
		fmt.Fprintln(out, "  Executor status breakdown includes an unrecognized status.")
		return
	}
	if len(parts) != 0 {
		sort.Strings(parts)
		fmt.Fprintf(out, "  %-20s %s\n", "Executor statuses:", strings.Join(parts, "  "))
	}
}

func executorRecordCount(value any) (uint64, bool) {
	n, ok := value.(float64)
	if !ok || !(n >= 0 && n <= 1<<53-1 && n == math.Trunc(n)) {
		return 0, false
	}
	return uint64(n), true
}
