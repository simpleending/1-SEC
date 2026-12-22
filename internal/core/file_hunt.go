package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"time"
)

// FileHuntStatus is evidence about observations, never a file inventory.
// Only linked observation numbers and local alert IDs leave the engine.
type FileHuntStatus struct {
	State   string          `json:"state"`
	AsOf    *time.Time      `json:"as_of,omitempty"`
	Through uint64          `json:"through"`
	Indexed int             `json:"indexed"`
	Skipped int             `json:"skipped"`
	Total   int             `json:"total"`
	Matches []FileHuntMatch `json:"matches"`
}
type FileHuntMatch struct {
	Relation string   `json:"relation"`
	Paths    int      `json:"paths"`
	Samples  []uint64 `json:"samples"`
	Alerts   []string `json:"alert_ids,omitempty"`
}
type fileHunter struct {
	mu   sync.Mutex
	last FileHuntStatus
	done chan struct{}
}

func (h *fileHunter) status() FileHuntStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last.State == "" {
		return FileHuntStatus{State: "disabled"}
	}
	s := h.last
	if s.AsOf != nil {
		at := *s.AsOf
		s.AsOf = &at
		if time.Since(at) > 15*time.Second {
			return FileHuntStatus{State: "stale", AsOf: &at}
		}
	}
	s.Matches = slices.Clone(s.Matches)
	for i := range s.Matches {
		m := &s.Matches[i]
		m.Samples = slices.Clone(m.Samples)
		m.Alerts = slices.Clone(m.Alerts)
	}
	return s
}
func (h *fileHunter) set(s FileHuntStatus) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.last = s
}
func (h *fileHunter) start(ctx context.Context, binary string, j *activityJournal) {
	h.done = make(chan struct{})
	h.set(FileHuntStatus{State: "starting"})
	go func() {
		defer close(h.done)
		defer h.set(FileHuntStatus{State: "stopped"})
		for ctx.Err() == nil {
			h.run(ctx, binary, j)
			if ctx.Err() != nil {
				return
			}
			h.set(FileHuntStatus{State: "unavailable"})
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	}()
}
func (h *fileHunter) wait() {
	if h.done != nil {
		<-h.done
	}
}

// Frames contain only local numeric references. The child never receives a
// config file, file path, digest, event text, operator name or broker token.
type huntFrame struct {
	V       int         `json:"v"`
	Floor   uint64      `json:"floor"`
	Through uint64      `json:"through"`
	Rows    [][4]uint64 `json:"rows"`
}
type huntCursor struct {
	last, links uint64
	cached      huntInput
	expiry      time.Time
	refs        map[activityKey]uint64
}
type huntInput struct {
	huntFrame
	at      time.Time
	skipped int
	samples map[uint64]activityRow
}

func (c *huntCursor) frame(j *activityJournal) huntInput {
	j.mu.Lock()
	now, last := j.now(), j.next
	// Preserve a warm mapping while the retained window and its links are unchanged.
	if c.cached.V != 0 && last == c.last && c.links == j.links && (c.expiry.IsZero() || now.Before(c.expiry)) {
		j.mu.Unlock()
		f := c.cached
		f.at = now.UTC()
		return f
	}
	c.links = j.links
	rows := make([]activityRow, 0, min(last, activityLimit))
	for n := last; n > 0 && last-n < activityLimit; n-- {
		r := j.rows[(n-1)%activityLimit]
		if now.Sub(r.at) >= activityWindow {
			break
		}
		rows = append(rows, r)
	}
	j.mu.Unlock()
	f := huntInput{huntFrame: huntFrame{V: 1, Floor: last + 1 - uint64(len(rows)), Through: last, Rows: [][4]uint64{}}, at: now.UTC(), samples: map[uint64]activityRow{}}
	refs := map[activityKey]uint64{}
	refer := func(k activityKey, n uint64) uint64 {
		if refs[k] == 0 {
			refs[k] = c.refs[k]
			if refs[k] == 0 {
				refs[k] = n
			}
		}
		return refs[k]
	}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if r.kind != "file" {
			continue
		}
		a := r.file
		if a == nil || a.gap || a.when.IsZero() || (a.change != "created" && a.change != "modified" && a.change != "close_write" && a.change != "moved_to") {
			f.skipped++
			continue
		}
		n := r.ref.seq
		var content, writer uint64
		if a.digest != "" {
			content = refer(a.content, n)
		}
		if a.attributed && a.change != "moved_to" {
			writer = refer(a.actor, n)
		}
		if content == 0 && writer == 0 {
			f.skipped++
			continue
		}
		path := refer(a.path, n)
		f.samples[n] = r
		if n > c.last {
			f.Rows = append(f.Rows, [4]uint64{n, path, content, writer})
		}
	}
	c.last = last
	c.refs = refs
	c.expiry = time.Time{}
	if len(rows) > 0 {
		c.expiry = rows[len(rows)-1].at.Add(activityWindow)
	}
	c.cached = f
	c.cached.Rows = [][4]uint64{}
	return f
}

var errHuntReply = errors.New("file index reply did not match local evidence")

func (f huntInput) verify(b []byte) (FileHuntStatus, error) {
	var r struct {
		V       int     `json:"v"`
		Through *uint64 `json:"through"`
		Indexed *int    `json:"indexed"`
		Total   *int    `json:"total"`
		Matches []struct {
			Relation string   `json:"relation"`
			Paths    int      `json:"paths"`
			Samples  []uint64 `json:"samples"`
		} `json:"matches"`
	}
	bad := FileHuntStatus{State: "unavailable"}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || r.V != 1 || r.Through == nil || *r.Through != f.Through || r.Indexed == nil || *r.Indexed != len(f.samples) || r.Total == nil || *r.Total < 0 || *r.Total > len(f.samples)/2+len(f.samples)/3 || r.Matches == nil || len(r.Matches) != min(*r.Total, 16) {
		return bad, errHuntReply
	}
	s := FileHuntStatus{State: "observed", Through: f.Through, AsOf: &f.at, Indexed: *r.Indexed, Skipped: f.skipped, Total: *r.Total, Matches: []FileHuntMatch{}}
	seen := map[activityKey]bool{}
	for _, m := range r.Matches {
		minimum := 2
		if m.Relation == "same_writer" {
			minimum = 3
		} else if m.Relation != "same_content" {
			return bad, errHuntReply
		}
		if m.Paths < minimum || m.Paths > s.Indexed || len(m.Samples) != min(8, m.Paths) {
			return bad, errHuntReply
		}
		match := FileHuntMatch{Relation: m.Relation, Paths: m.Paths, Samples: m.Samples}
		paths := map[activityKey]bool{}
		var shared activityKey
		for i, n := range m.Samples {
			row, ok := f.samples[n]
			if !ok || paths[row.file.path] || (i > 0 && n >= m.Samples[i-1]) {
				return bad, errHuntReply
			}
			a := row.file
			paths[a.path] = true
			k := a.content
			if m.Relation == "same_writer" {
				if !a.attributed || a.change == "moved_to" {
					return bad, errHuntReply
				}
				k = a.actor
			}
			if i == 0 {
				shared = k
			}
			if k.relationship == "" || k != shared || seen[k] {
				return bad, errHuntReply
			}
			if len(row.alertIDs) > 0 {
				match.Alerts = append(match.Alerts, row.alertIDs[len(row.alertIDs)-1])
			}
		}
		seen[shared] = true
		s.Matches = append(s.Matches, match)
	}
	return s, nil
}

func (h *fileHunter) run(parent context.Context, binary string, j *activityJournal) {
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--file-hunt")
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	defer stdout.Close()
	if err = cmd.Start(); err != nil {
		return
	}
	defer func() { cancel(); _ = stdin.Close(); _ = stdout.Close(); _ = cmd.Wait() }()
	reader := bufio.NewReaderSize(stdout, 16384)
	writer := json.NewEncoder(stdin)
	var cursor huntCursor
	for ctx.Err() == nil {
		f := cursor.frame(j)
		watchdog := time.AfterFunc(3*time.Second, cancel)
		if err = writer.Encode(f.huntFrame); err != nil {
			watchdog.Stop()
			return
		}
		line, err := reader.ReadSlice('\n')
		if !watchdog.Stop() || err != nil || ctx.Err() != nil {
			return
		}
		result, err := f.verify(line)
		if err != nil {
			return
		}
		h.set(result)
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// The asynchronous index can report a sample before the alert pipeline
// finishes linking it. Read the latest local links at display time. Reject a
// displaced sample rather than joining it to a reused journal slot.
func (j *activityJournal) refreshHuntLinks(s *FileHuntStatus) {
	if s.State != "observed" || len(s.Matches) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.now()
	for i := range s.Matches {
		m := &s.Matches[i]
		m.Alerts = nil
		for _, seq := range m.Samples {
			row := &j.rows[(seq-1)%activityLimit]
			if seq == 0 || row.ref.seq != seq || row.ref.epoch != j.epoch || now.Sub(row.at) >= activityWindow {
				*s = FileHuntStatus{State: "stale", AsOf: s.AsOf}
				return
			}
			if n := len(row.alertIDs); n > 0 {
				m.Alerts = append(m.Alerts, row.alertIDs[n-1])
			}
		}
	}
}
