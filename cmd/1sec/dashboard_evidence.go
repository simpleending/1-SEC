package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

func displayCount(n *int64) string {
	if n == nil || *n < 0 {
		return "unknown"
	}
	return strconv.FormatInt(*n, 10)
}

// The current registry exports events_dropped but never increments it.
// A zero cannot establish loss-free delivery. Preserve positive readings.
func monitorDrops(value *int64) string {
	if value == nil || *value <= 0 {
		return "unknown"
	}
	return displayCount(value)
}

type eventFrequency struct {
	name  string
	count int64
}

// Keep only the five leaders. Alphabetical tie-breaking also prevents
// rows with equal frequencies from moving at each dashboard refresh.
func topEventCounts(counts map[string]int64) string {
	var top [5]eventFrequency
	used := 0
	for name, n := range counts {
		if n <= 0 {
			continue
		}
		candidate := eventFrequency{name, n}
		index, _ := slices.BinarySearchFunc(top[:used], candidate, func(a, b eventFrequency) int {
			if a.count != b.count {
				return cmp.Compare(b.count, a.count)
			}
			return cmp.Compare(a.name, b.name)
		})
		if index >= len(top) {
			continue
		}
		copy(top[index+1:], top[index:])
		top[index] = candidate
		used = min(len(top), used+1)
	}
	var parts []string
	for _, entry := range top[:used] {
		parts = append(parts, entry.name+":"+strconv.FormatInt(entry.count, 10))
	}
	return strings.Join(parts, "  ")
}

func dashboardTraffic(raw []byte) (bus, routing, top, overflow string) {
	var s struct {
		Bus     map[string]*int64 `json:"bus"`
		Routing struct {
			Submitted *int64           `json:"events_routed"`
			Skipped   *int64           `json:"routing_skipped"`
			Dropped   *int64           `json:"events_dropped"`
			Errors    map[string]int64 `json:"module_errors"`
			Counts    map[string]int64 `json:"events_by_type"`
			Overflow  json.RawMessage  `json:"event_type_overflow"`
		} `json:"routing"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return "unknown", "unknown", "", "unknown"
	}
	bus = fmt.Sprintf("events:%s  alerts:%s  failed:%s", displayCount(s.Bus["events_published"]), displayCount(s.Bus["alerts_published"]), displayCount(s.Bus["events_failed"]))
	r := s.Routing
	routing = fmt.Sprintf("submitted:%s  skipped:%s  dropped:%s", displayCount(r.Submitted), displayCount(r.Skipped), monitorDrops(r.Dropped))
	var problems []string
	for name, n := range r.Errors {
		if n > 0 {
			problems = append(problems, fmt.Sprintf("%s-err:%d", name, n))
		}
	}
	slices.Sort(problems)
	if len(problems) > 0 {
		routing += "  " + red(strings.Join(problems, "  "))
	}
	// Overflow counts events outside the bounded type map, not distinct types or drops.
	overflow = "unknown"
	if n, err := strconv.ParseInt(string(r.Overflow), 10, 64); err == nil {
		overflow = displayCount(&n)
	}
	return bus, routing, topEventCounts(r.Counts), overflow
}

type dashboardArchive struct {
	Enabled   json.RawMessage `json:"enabled"`
	Running   json.RawMessage `json:"running"`
	Events    json.RawMessage `json:"events_archived"`
	Alerts    json.RawMessage `json:"alerts_archived"`
	Responses json.RawMessage `json:"responses_archived"`
	Sampled   json.RawMessage `json:"events_sampled"`
	Rotations json.RawMessage `json:"files_rotated"`
	Failures  json.RawMessage `json:"write_failures"`
	Bytes     json.RawMessage `json:"bytes_written"`
	File      json.RawMessage `json:"current_file"`
}

// A malformed optional counter does not invalidate an independent state or count.
func archiveCount(raw json.RawMessage) *int64 {
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

func (s dashboardArchive) summary() (string, string) {
	size := "unknown"
	if n := archiveCount(s.Bytes); n != nil {
		size = formatBytes(*n)
	}
	return fmt.Sprintf("events:%s  alerts:%s  responses:%s", displayCount(archiveCount(s.Events)), displayCount(archiveCount(s.Alerts)), displayCount(archiveCount(s.Responses))),
		fmt.Sprintf("%s logical  sampled out:%s  rotations:%s  write failures:%s", size, displayCount(archiveCount(s.Sampled)), displayCount(archiveCount(s.Rotations)), displayCount(archiveCount(s.Failures)))
}

func renderArchiveReportedState(out io.Writer, body []byte, readErr error) {
	fmt.Fprintf(out, "\n  %s\n", bold("ARCHIVE"))
	if readErr != nil {
		fmt.Fprintln(out, "  Archive status unavailable")
		return
	}

	var s *dashboardArchive
	if json.Unmarshal(body, &s) != nil || s == nil {
		fmt.Fprintln(out, "  Archive status unreadable")
		return
	}
	switch string(s.Enabled) {
	case "false":
		if string(s.Running) == "true" {
			fmt.Fprintln(out, "  Archive status unknown (conflicting configuration and process state)")
		} else {
			fmt.Fprintln(out, "  Archive configuration: reported disabled")
		}
		return
	case "true":
		fmt.Fprintln(out, "  Archive configuration: reported enabled")
	default:
		fmt.Fprintln(out, "  Archive configuration: unknown")
		return
	}

	switch string(s.Running) {
	case "true":
		fmt.Fprintln(out, "  Archive process: reported running")
	case "false":
		fmt.Fprintln(out, "  Archive process: reported not running")
	default:
		fmt.Fprintln(out, "  Archive process: unknown")
	}
	fmt.Fprintln(out, "  Reported process totals; these do not show whether writes are occurring now.")
	totals, health := s.summary()
	fmt.Fprintf(out, "  %-20s %s\n", "Stored:", totals)
	fmt.Fprintf(out, "  %-20s %s\n", "Written:", health)
	var file string
	// The producer returns filepath.Base("") == "." before its first file.
	if json.Unmarshal(s.File, &file) == nil && file != "" && file != "." {
		fmt.Fprintf(out, "  %-20s %s\n", "Reported file:", dim(file))
	}
}
