package main

import (
	"cmp"
	"encoding/json"
	"fmt"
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

func dashboardTraffic(raw []byte) (bus, routing, top string) {
	var s struct {
		Bus     map[string]*int64 `json:"bus"`
		Routing struct {
			Submitted *int64           `json:"events_routed"`
			Skipped   *int64           `json:"routing_skipped"`
			Dropped   *int64           `json:"events_dropped"`
			Errors    map[string]int64 `json:"module_errors"`
			Counts    map[string]int64 `json:"events_by_type"`
		} `json:"routing"`
	}
	if json.Unmarshal(raw, &s) != nil {
		return "unknown", "unknown", ""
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
	return bus, routing, topEventCounts(r.Counts)
}

type dashboardArchive struct {
	Enabled   bool   `json:"enabled"`
	Events    *int64 `json:"events_archived"`
	Alerts    *int64 `json:"alerts_archived"`
	Responses *int64 `json:"responses_archived"`
	Sampled   *int64 `json:"events_sampled"`
	Rotations *int64 `json:"files_rotated"`
	Failures  *int64 `json:"write_failures"`
	Bytes     *int64 `json:"bytes_written"`
	File      string `json:"current_file"`
}

func (s dashboardArchive) summary() (string, string) {
	size := "unknown"
	if s.Bytes != nil && *s.Bytes >= 0 {
		size = formatBytes(*s.Bytes)
	}
	return fmt.Sprintf("events:%s  alerts:%s  responses:%s", displayCount(s.Events), displayCount(s.Alerts), displayCount(s.Responses)),
		fmt.Sprintf("%s logical  sampled out:%s  rotations:%s  write failures:%s", size, displayCount(s.Sampled), displayCount(s.Rotations), displayCount(s.Failures))
}
