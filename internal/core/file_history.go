package core

import (
	"encoding/hex"
	"slices"
	"sort"
	"strings"
	"time"
)

// ObserveLocalFile is used only by the local runtime monitor. Imported records
// stay in their own namespace. Nothing here opens a path supplied by an event.
func (p *AlertPipeline) ObserveLocalFile(e *SecurityEvent, source string) {
	if p == nil || p.activity == nil || (source != "polling" && source != "realtime") {
		return
	}
	p.activity.observe(e, source)
}

type fileFact struct {
	path, content  activityKey
	change, source string
	attributed     bool
	actor          activityKey
	digest         string
	when           time.Time
	gap            bool
}

func fileObservation(e *SecurityEvent, source, process string, key func(string, string) activityKey) *fileFact {
	path, _ := e.Details["path"].(string)
	change := ""
	switch e.Type {
	case "file_created":
		change = "created"
	case "file_modified":
		change = "modified"
	case "file_deleted":
		change = "deleted"
	case "process_start", "process_exec":
		path, _ = e.Details["executable_path"].(string)
		change = "execution reported"
	case "file_change", "file_integrity_violation":
		change = activityField(e, "change_type")
	}
	if source != "" {
		change = activityField(e, "change_type")
	} else {
		source = "reported"
	}
	switch change {
	case "created", "modified", "deleted", "close_write", "moved_to", "moved_from", "execution reported":
	default:
		change = "other"
	}
	if !validActivityText(path, 4096) {
		return nil
	}
	digestKey := "new_hash"
	if change == "deleted" || change == "moved_from" {
		digestKey = "old_hash"
	}
	if change == "execution reported" {
		digestKey = "executable_hash"
	}
	digest := activityField(e, digestKey)
	if data, err := hex.DecodeString(digest); err != nil || len(data) != 32 {
		digest = ""
	}
	gap := false
	if _, ok := e.Details["dropped_events"]; ok {
		n, valid := InputCount(e, "dropped_events")
		gap = !valid || n > 0
	}
	fact := &fileFact{path: key("file", path), source: source, change: change, attributed: process != "", actor: key("process", process), digest: strings.ToLower(digest), when: e.Timestamp, gap: gap}
	if fact.digest != "" {
		fact.content = key("content", fact.digest)
	}
	return fact
}

type FileHistory struct {
	Source        string    `json:"source"`
	Change        string    `json:"latest_change"`
	Receipt       time.Time `json:"last_receipt"`
	Sequence      uint64    `json:"sequence"`
	Observations  int       `json:"observations"`
	WriterChanges int       `json:"writer_changes"`
	Attributed    int       `json:"with_process"`
	Reappearances int       `json:"reappearances"`
	Comparison    string    `json:"last_comparison"`
	Uncertain     bool      `json:"order_or_loss_unknown"`
	AlertID       string    `json:"latest_alert_id,omitempty"`
}
type FileActivity struct {
	Seen         int           `json:"observations"`
	Unidentified int           `json:"without_path"`
	WithProcess  int           `json:"with_process"`
	Reappeared   int           `json:"reappearances"`
	Uncertain    int           `json:"uncertain_paths"`
	Paths        int           `json:"paths"`
	Recent       []FileHistory `json:"recent"`
}

// Compare only an observed removal with a subsequent creation at the exact
// same scoped path. A returned path is a review signal, never a verdict.
func summarizeFiles(rows []activityRow) FileActivity {
	type entry struct {
		FileHistory
		previous    time.Time
		removed     bool
		priorDigest string
		lastWriter  activityKey
	}
	entries := map[activityKey]*entry{}
	f := FileActivity{Recent: []FileHistory{}}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		obs := r.file
		if obs == nil {
			if r.kind == "file" {
				f.Unidentified++
			}
			continue
		}
		f.Seen++
		item := entries[obs.path]
		if item == nil {
			item = &entry{FileHistory: FileHistory{Source: obs.source, Comparison: "none"}}
			entries[obs.path] = item
		}
		// Never rewind the source-time watermark. A late removal cannot
		// establish a new pair, even if followed by a later creation.
		ordered := !obs.when.IsZero() && (item.previous.IsZero() || obs.when.After(item.previous))
		if ordered {
			item.previous = obs.when
		}
		if obs.gap || !ordered {
			item.Uncertain = true
			item.removed = false
			item.lastWriter = activityKey{}
		}
		item.Change = obs.change
		item.Sequence = r.ref.seq
		item.Receipt = r.at.UTC()
		item.Observations++
		if obs.attributed {
			f.WithProcess++
			item.Attributed++
			switch obs.change {
			case "created", "modified", "close_write":
				if !ordered || obs.gap {
					break
				}
				if item.lastWriter.relationship != "" && item.lastWriter != obs.actor {
					item.WriterChanges++
				}
				item.lastWriter = obs.actor
			}
		}
		if len(r.alertIDs) > 0 {
			item.AlertID = r.alertIDs[len(r.alertIDs)-1]
		}
		switch obs.change {
		case "deleted", "moved_from":
			item.removed = ordered && !obs.gap
			item.priorDigest = obs.digest
		case "created", "moved_to":
			if item.removed {
				item.Reappearances++
				f.Reappeared++
				switch {
				case item.priorDigest == "" || obs.digest == "":
					item.Comparison = "unknown"
				case item.priorDigest == obs.digest:
					item.Comparison = "same"
				default:
					item.Comparison = "different"
				}
			}
			item.removed = false
		default:
			item.removed = false
		}
	}
	f.Paths = len(entries)
	for _, item := range entries {
		if item.Uncertain {
			f.Uncertain++
		}
		f.Recent = append(f.Recent, item.FileHistory)
	}
	sort.Slice(f.Recent, func(i, k int) bool {
		a, b := f.Recent[i], f.Recent[k]
		if (a.Reappearances > 0) != (b.Reappearances > 0) {
			return a.Reappearances > 0
		}
		return a.Sequence > b.Sequence
	})
	if len(f.Recent) > 16 {
		f.Recent = slices.Clone(f.Recent[:16])
	}
	return f
}
