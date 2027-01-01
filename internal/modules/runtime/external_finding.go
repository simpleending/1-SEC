package runtime

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// handleExternalFinding shows another tool's rule match under that tool's name.
// Anything below MEDIUM stays an event: those tools also log routine activity.
func (w *Watcher) handleExternalFinding(event *core.SecurityEvent) {
	rule := getStringDetail(event, "rule")
	if rule == "" || event.Severity < core.SeverityMedium {
		return
	}
	// 1-SEC reads start entries and account files itself. The event is kept.
	if host, err := os.Hostname(); err == nil && event.Severity == core.SeverityMedium && strings.EqualFold(getStringDetail(event, "host_id"), host) && getStringDetail(event, "pid") == strconv.Itoa(os.Getpid()) {
		return
	}
	tool := getStringDetail(event, "reported_by")
	if tool == "" {
		tool = "another tool"
	}
	same := strings.Join([]string{tool, rule, getStringDetail(event, "host_id"), getStringDetail(event, "container_id"), event.Severity.String(),
		getStringDetail(event, "process_name"), getStringDetail(event, "path"), getStringDetail(event, "command_line"), getStringDetail(event, "resource"), event.SourceIP, event.DestIP}, "\x00")
	// A cloud sends the same finding again each time it counts up.
	id := getStringDetail(event, "finding_id")
	if id != "" {
		id += "\x00" + event.Severity.String()
		if w.findings.Full(id) {
			return
		}
	}
	limit := toolRuleAlerts
	if event.Severity > core.SeverityMedium {
		limit = 0 // serious matches are all shown, except for exact repeats
	}
	kind := strings.Join([]string{tool, rule, getStringDetail(event, "host_id"), getStringDetail(event, "process_name"), getStringDetail(event, "path"), getStringDetail(event, "resource")}, "\x00")
	show, last := w.toolAlerts.seen(time.Now(), same, kind, tool+"\x00"+rule, getStringDetail(event, "process_name"), limit)
	if !show {
		return // the event itself is kept
	}
	w.findings.Add(id, "x")
	text := fmt.Sprintf("Reported by %s, not checked by 1-SEC. Rule: %s. Level: %s.", tool, truncate(rule, 200), truncate(getStringDetail(event, "vendor_level"), 40))
	for _, field := range []struct{ key, label string }{
		{"host_id", "Host"}, {"process_name", "Process"}, {"path", "Path"}, {"user", "User"}, {"resource", "Resource"}, {"description", "Description"}, {"techniques", "Techniques"},
		{"connection", "Connection"}, {"dest_host", "Name"}, {"category", "Category"}, {"message", "Message"},
	} {
		if v := getStringDetail(event, field.key); v != "" {
			text += fmt.Sprintf(" %s: %s.", field.label, truncate(v, 200))
		}
	}
	if getStringDetail(event, "action") == "blocked" {
		text += " The tool blocked it."
	}
	if line := getStringDetail(event, "command_line"); line != "" {
		text += " Command: " + truncate(shownCommandLine(event, line), 200)
	}
	if last {
		text += " This rule matches very often. For the rest of this minute further matches like this one are kept as events, without an alert."
	}
	w.raiseAlert(event, event.Severity, "Rule Match From Another Security Tool", text, "external_finding_match")
}

const (
	toolRuleAlerts  = 10               // MEDIUM alerts for one rule of another tool in a minute, and as many for programs and files it has not shown lately
	toolRepeatPause = 10 * time.Minute // between two alerts for exactly the same match
	toolRepeatsKept = 4096
)

// repeats remembers what was shown, so that a rule which matches all day does
// not bury the other alerts.
type repeats struct {
	mu     sync.Mutex
	shown  map[string]time.Time
	minute time.Time
	used   map[string]int
}

// seen reports whether to show this match, and whether it is the last one of its
// rule for this minute. A program and file that the rule has not shown lately
// has a limit of its own for each program, so that busy ones cannot hide it, and
// all programs together have three times that. A limit of 0 is no limit.
func (r *repeats) seen(now time.Time, same, kind, rule, program string, limit int) (show, last bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, ok := r.shown[same]; ok && now.Sub(at) < toolRepeatPause && !now.Before(at) {
		return false, false
	}
	if r.used == nil || now.Sub(r.minute) >= time.Minute || now.Before(r.minute) {
		r.minute, r.used = now, map[string]int{}
	}
	kind = "kind\x00" + kind
	if at, ok := r.shown[kind]; !ok || now.Sub(at) >= toolRepeatPause || now.Before(at) {
		rule += "\x00new"
		if limit > 0 {
			all := rule
			if rule += "\x00" + program; r.used[all] >= 3*limit {
				return false, false
			} else if r.used[rule] < limit {
				r.used[all]++
			}
		}
	}
	if limit > 0 {
		if r.used[rule] >= limit {
			return false, false
		}
		r.used[rule]++
		last = r.used[rule] == limit
	}
	if len(r.shown)+2 > toolRepeatsKept {
		for key, at := range r.shown {
			if now.Sub(at) >= toolRepeatPause || now.Before(at) {
				delete(r.shown, key)
			}
		}
	}
	if r.shown == nil || len(r.shown)+2 > toolRepeatsKept {
		r.shown = map[string]time.Time{} // showing one twice is better than hiding one
	}
	r.shown[same], r.shown[kind] = now, now
	return true, last
}
