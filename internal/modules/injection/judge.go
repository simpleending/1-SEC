package injection

import (
	"hash/maphash"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// JudgeWeb answers the door. The alert comes later, from the event that the door
// writes, so nothing is counted here.
func (s *Shield) JudgeWeb(event *core.SecurityEvent) (out []core.WebFinding, partly bool) {
	quiet := &Shield{patterns: s.patterns, exceptions: s.exceptions}
	found, fields, state := quiet.inspect(event)
	for _, f := range found {
		for _, d := range f.hits {
			out = append(out, core.WebFinding{Rule: d.PatternName, Group: d.Category, Severity: d.Severity, Field: f.field})
		}
	}
	partly = state == core.InputTruncated || state == core.InputInconsistent || state == core.InputUnavailable
	for _, value := range fields {
		partly = partly || len(value) > core.LongText
	}
	return out, partly
}

func (s *Shield) WebRules() []string { return s.ruleNames() }

// doorAnswer tells the reader of an alert what happened to the request.
func doorAnswer(event *core.SecurityEvent) string {
	switch core.DetailText(event, core.WebDoorMark) {
	case "refused":
		return " The web door refused this request, so it did not reach the application."
	case "reported":
		return " The web door let this request pass and only reports it."
	}
	return ""
}

// doorMemory knows for two minutes which requests the door has reported. The web
// server writes the same request into its log a moment later, and that must not
// become a second alert.
type doorMemory struct {
	mu   sync.Mutex
	seed maphash.Seed
	seen map[uint64]time.Time
}

const (
	doorMemoryTime = 2 * time.Minute
	doorMemorySize = 20000
)

func (m *doorMemory) key(event *core.SecurityEvent) uint64 {
	target := core.DetailText(event, "path")
	if query := core.DetailText(event, "query"); query != "" {
		target += "?" + query
	}
	return maphash.String(m.seed, event.SourceIP+"\n"+strings.ToUpper(core.DetailText(event, "method"))+"\n"+target)
}

// again remembers a request of the door, and is true for the log line about it.
func (m *doorMemory) again(event *core.SecurityEvent) bool {
	fromDoor := core.DetailText(event, core.WebDoorMark) != ""
	if !fromDoor && (core.DetailText(event, core.LogKind) != "nginx" || event.SourceIP == "") {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if !fromDoor {
		if len(m.seen) == 0 {
			return false
		}
		at, ok := m.seen[m.key(event)]
		return ok && now.Sub(at) < doorMemoryTime
	}
	if m.seen == nil {
		m.seed, m.seen = maphash.MakeSeed(), map[uint64]time.Time{}
	}
	if len(m.seen) >= doorMemorySize {
		for key, at := range m.seen {
			if now.Sub(at) >= doorMemoryTime {
				delete(m.seen, key)
			}
		}
		if len(m.seen) >= doorMemorySize { // a flood: two alerts are better than none
			return false
		}
	}
	m.seen[m.key(event)] = now
	return false
}
