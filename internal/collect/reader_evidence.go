package collect

import (
	"maps"
	"regexp"
	"sync"
	"time"
)

// FileEvidence counts local reads, never downstream detection. No source names,
// paths, log contents, credentials or arbitrary error text enter the snapshot.
type FileEvidence struct {
	Active        int        `json:"active"`
	Waiting       int        `json:"waiting_for_line"`
	Impaired      int        `json:"impaired"`
	Starts        uint64     `json:"starts"`
	Interruptions uint64     `json:"interruptions"`
	Rotations     uint64     `json:"reopens"`
	Lines         uint64     `json:"lines"`
	Unconfirmed   uint64     `json:"unconfirmed_lines"`
	Partial       uint64     `json:"unfinished_at_boundary"`
	RecordsLeft   uint64     `json:"records_left_out,omitempty"` // of a list: too long, or too many
	FilesLeft     uint64     `json:"files_left_out,omitempty"`   // not read to their end
	LastLine      *time.Time `json:"last_line_receipt,omitempty"`
	// Skipped counts records of Suricata, Zeek, NetFlow and VPC flow logs that
	// could not be used or that no check reads, by kind.
	Skipped map[string]uint64 `json:"records_without_a_check,omitempty"`
}
type fileCounters struct {
	mu      sync.Mutex
	summary FileEvidence
}
type fileCountersKey struct{}
type fileReader struct {
	source            *sourceWitness
	counters          *fileCounters
	waiting, impaired bool
}

// Each reader is updated only by its own tail goroutine. Aggregate reads and
// writes share one lock so a poll sees a coherent set of related counts.
func (c *fileCounters) start() *fileReader {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.summary.Active++
	c.summary.Starts++
	c.summary.Waiting++
	return &fileReader{counters: c, waiting: true}
}
func (r *fileReader) stop() {
	if r == nil {
		return
	}
	r.source.stop()
	c := r.counters
	c.mu.Lock()
	defer c.mu.Unlock()
	c.summary.Active--
	if r.waiting {
		c.summary.Waiting--
	}
	if r.impaired {
		c.summary.Impaired--
	}
}
func (r *fileReader) health(impaired bool) {
	if r == nil {
		return
	}
	r.source.check(impaired, false, false)
	if r.impaired == impaired {
		return
	}
	c := r.counters
	c.mu.Lock()
	defer c.mu.Unlock()
	r.impaired = impaired
	if impaired {
		c.summary.Impaired++
		c.summary.Interruptions++
	} else {
		c.summary.Impaired--
	}
}
func (r *fileReader) boundary(partial, rotation bool) {
	if r == nil {
		return
	}
	c := r.counters
	c.mu.Lock()
	defer c.mu.Unlock()
	if partial {
		c.summary.Partial++
	}
	if rotation {
		c.summary.Rotations++
		if !r.waiting {
			r.waiting = true
			c.summary.Waiting++
		}
	}
}
func (r *fileReader) line(ok bool) {
	if r == nil {
		return
	}
	r.source.check(false, true, ok)
	c := r.counters
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.waiting {
		c.summary.Waiting--
		r.waiting = false
	}
	c.summary.Lines++
	if !ok {
		c.summary.Unconfirmed++
	}
	if c.summary.LastLine == nil {
		c.summary.LastLine = new(time.Time)
	}
	*c.summary.LastLine = time.Now().UTC()
}

const maxSkippedKinds = 40

// skip counts a record that no check reads.
func (c *fileCounters) skip(kind string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.summary.Skipped == nil {
		c.summary.Skipped = map[string]uint64{}
	}
	if _, known := c.summary.Skipped[kind]; !known && (len(c.summary.Skipped) >= maxSkippedKinds || !plainKind.MatchString(kind)) {
		kind = "other"
	}
	c.summary.Skipped[kind]++
}

var plainKind = regexp.MustCompile(`^[a-z]+ [A-Za-z0-9_-]{1,40}$`)

func (m *Manager) FileEvidence() *FileEvidence {
	if m == nil {
		return nil
	}
	m.files.mu.Lock()
	defer m.files.mu.Unlock()
	s := m.files.summary
	s.Skipped = maps.Clone(s.Skipped)
	if s.LastLine != nil {
		t := *s.LastLine
		s.LastLine = &t
	}
	return &s
}
