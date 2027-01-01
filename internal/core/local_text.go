package core

import (
	"sync"
	"time"
)

// The event bus is stored on disk, so a command line goes there without its
// secrets. Checks need the whole line, or hiding a value would also hide an
// attack. A reader in the same process as the checks therefore keeps the line
// in memory for a moment. Where it is missing, the checks see the shorter line.

const (
	localTextBytes = 16 << 20
	localTextAge   = 2 * time.Minute
)

var commandFields = []string{"command_line", "parent_command_line", "command"}

type heldText struct {
	id    string
	at    time.Time
	size  int
	texts map[string]string
}

var localText = struct {
	sync.Mutex
	held  map[string]*heldText
	order []*heldText
	bytes int
}{held: map[string]*heldText{}}

// HoldCommandLines takes the secrets out of the command lines of an event that
// goes to the bus, and keeps the whole lines for FullCommandLines.
func HoldCommandLines(event *SecurityEvent) {
	kept := &heldText{id: event.ID, at: time.Now(), texts: map[string]string{}}
	for _, key := range commandFields {
		line, _ := event.Details[key].(string)
		if shown := RedactCommandLine(line); shown != line {
			event.Details[key], kept.texts[key] = shown, line
			kept.size += len(line)
		}
	}
	if kept.size == 0 {
		return
	}
	localText.Lock()
	defer localText.Unlock()
	localText.held[event.ID] = kept
	localText.order = append(localText.order, kept)
	localText.bytes += kept.size
	n := 0
	for n < len(localText.order) && (localText.bytes > localTextBytes || time.Since(localText.order[n].at) > localTextAge) {
		localText.bytes -= localText.order[n].size
		delete(localText.held, localText.order[n].id)
		localText.order[n] = nil
		n++
	}
	localText.order = localText.order[n:]
}

// FullCommandLines returns a copy of the event with the whole command lines, or
// the event itself when nothing was kept.
func FullCommandLines(event *SecurityEvent) *SecurityEvent {
	localText.Lock()
	kept := localText.held[event.ID]
	localText.Unlock()
	if kept == nil {
		return event
	}
	full := *event
	full.Details = make(map[string]any, len(event.Details))
	for key, value := range event.Details {
		full.Details[key] = value
	}
	for key, line := range kept.texts {
		full.Details[key] = line
	}
	return &full
}
