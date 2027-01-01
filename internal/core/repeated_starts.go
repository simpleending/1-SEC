package core

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	lru "github.com/hashicorp/golang-lru/v2"
)

// RepeatedStarts notices a program start that another source has reported too,
// so that it is checked once. Each module that checks starts keeps its own.
type RepeatedStarts struct {
	seen *lru.Cache[string, reportedStart]
}

type reportedStart struct {
	source, line string
	at           time.Time
}

const sameStartWithin = 2 * time.Minute

func NewRepeatedStarts() *RepeatedStarts {
	seen, _ := lru.New[string, reportedStart](8192)
	return &RepeatedStarts{seen}
}

// Add is true when another source reported this start, with the same command
// line or a better one. Process numbers are used again quickly, so a different
// command line always means a different start.
func (r *RepeatedStarts) Add(event *SecurityEvent) bool {
	if r == nil {
		return false
	}
	text := func(key string) string {
		if value := event.Details[key]; value != nil {
			return strings.ToLower(fmt.Sprint(value))
		}
		return ""
	}
	pid := text("pid")
	if pid == "" {
		pid = text("process_id")
	}
	if pid == "" || pid == "0" {
		return false
	}
	host, _, _ := strings.Cut(text("host_id"), ".")
	name := text("process_name")
	key := host + "\x00" + pid + "\x00" + name[strings.LastIndexAny(name, `/\`)+1:]
	raw, _ := event.Details["command_line"].(string)
	now := reportedStart{event.Source + "\x00" + text("reported_by"), lettersOf(RedactCommandLine(raw)), event.Timestamp}
	before, known := r.seen.Get(key)
	if known && before.source != now.source && now.at.Sub(before.at).Abs() < sameStartWithin &&
		(now.line == "" || now.line == before.line) {
		return true
	}
	r.seen.Add(key, now)
	return false
}

// lettersOf leaves out what the sources write differently: quotes and spaces.
func lettersOf(line string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '"' {
			return -1
		}
		return unicode.ToLower(r)
	}, line)
}
