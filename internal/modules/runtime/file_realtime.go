package runtime

// Joins the two ways in which a changed file is noticed. The system tells at
// once that something happened to it, and a pass says what changed. That is one
// cause and one alert.

import (
	"os"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxHeldChanges = 5000
	oneWrite       = 10 * time.Second // creating, writing and closing a file are one deed
)

type heldChange struct {
	change FileChange
	at     time.Time
}

// holdForPass keeps a change of a file that a pass reads anyway, and asks for
// that pass. It is false when nobody would look.
func (w *Watcher) holdForPass(change FileChange) bool {
	if w.fim == nil {
		return false
	}
	name := w.fim.watchedName(change.Path)
	if name == "" {
		return false
	}
	w.heldMu.Lock()
	defer w.heldMu.Unlock()
	if old, seen := w.held[name]; seen && old.change.Type != "attrib" {
		old.at = time.Now()
		w.held[name] = old
	} else if !seen && len(w.held) >= maxHeldChanges {
		return false
	} else {
		if w.held == nil {
			w.held = map[string]heldChange{}
		}
		change.Path = name
		w.held[name] = heldChange{change, time.Now()}
	}
	w.fim.soon()
	return true
}

func (w *Watcher) takeHeld() map[string]heldChange {
	w.heldMu.Lock()
	defer w.heldMu.Unlock()
	held := w.held
	w.held = nil
	return held
}

// settleHeld reports what the pass could not see: a file that came and went, or
// that somebody put back as it was.
func (w *Watcher) settleHeld(held map[string]heldChange, result fileIntegrityScan) {
	if w.reported == nil {
		return
	}
	now := time.Now()
	for _, c := range result.changes {
		w.reported.Add("pass|"+c.Path, reportedFile{at: now})
	}
	for path, h := range held {
		// A change just before the pass can arrive here only after it.
		if last, ok := w.reported.Get("pass|" + path); ok && !last.at.Add(2*time.Second).Before(h.at) {
			continue
		}
		c := h.change
		c.settled = true
		if !pathUnderUnknown(path, result.unsure) {
			if w.fim.knows(path) {
				if c.Type == "attrib" {
					continue
				}
				c.Type, c.Severity, c.What = "modified", core.SeverityLow, []string{"it was written, and holds the same as before"}
			} else if _, err := os.Lstat(path); err != nil && (c.Type == "created" || c.Type == "moved_to" || c.Type == "close_write" || c.Type == "modified") {
				c.What = []string{"it is gone again"}
			}
		}
		w.emitFileChange(c, "realtime")
	}
}

func (fim *FileIntegrityMonitor) knows(path string) bool {
	fim.mu.RLock()
	defer fim.mu.RUnlock()
	_, known := fim.baseline[path]
	return known
}

// toldJustNow is true when the same deed was reported a moment ago.
func (w *Watcher) toldJustNow(change FileChange, severity core.Severity, now time.Time) bool {
	if w.reported == nil {
		return false
	}
	key := "now|" + change.Path
	if change.Type == "deleted" || change.Type == "moved_from" {
		key = "gone|" + change.Path
		w.reported.Remove("now|" + change.Path)
	}
	if last, ok := w.reported.Get(key); ok && now.Sub(last.at) < oneWrite && severity <= last.severity {
		return true
	}
	w.reported.Add(key, reportedFile{at: now, severity: severity})
	return false
}
