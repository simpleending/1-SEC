package core

// Saved alert reviews. An alert is a candidate until a person records a verdict;
// the record keeps who decided, when, and why, and outlives the alert store.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxReviewNote     = 500
	maxReviewsInUse   = 20000
	maxReviewFileSize = 64 << 20
)

var ErrReviewNote = errors.New("note must be at most 500 printable characters")

// AlertReview is one decision. ReviewerKind "shared_key" means the engine knows
// only that a write key was used, not which person used it.
type AlertReview struct {
	AlertID      string    `json:"alert_id"`
	Module       string    `json:"module"`
	Type         string    `json:"type"`
	Severity     string    `json:"severity"`
	Verdict      string    `json:"verdict"`
	Note         string    `json:"note,omitempty"`
	Reviewer     string    `json:"reviewer"`
	ReviewerKind string    `json:"reviewer_kind"` // operator or shared_key
	At           time.Time `json:"at"`
}

// AlertReviews is an append-only private journal.
type AlertReviews struct {
	mu      sync.Mutex
	path    string
	reviews []AlertReview
	failed  error // the file could not be opened; every Add is refused
}

func OpenAlertReviews(dir string) (*AlertReviews, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := RestrictPrivatePath(dir, true); err != nil {
		return nil, err
	}
	j := &AlertReviews{path: filepath.Join(dir, "alert-reviews.jsonl")}
	if err := j.loadPrevious(dir); err != nil {
		return nil, err
	}
	info, err := os.Stat(j.path)
	if errors.Is(err, fs.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Size() > maxReviewFileSize {
		return nil, fmt.Errorf("alert review file is larger than %d bytes", maxReviewFileSize)
	}
	data, err := os.ReadFile(j.path)
	if err != nil {
		return nil, err
	}
	// A crash can leave a partial last line. Only that one may be dropped.
	complete := data[:bytes.LastIndexByte(data, '\n')+1]
	for line := range bytes.Lines(complete) {
		var r AlertReview
		if err := json.Unmarshal(line, &r); err != nil || r.AlertID == "" {
			return nil, errors.New("alert review file is damaged")
		}
		j.keep(r)
	}
	if len(complete) != len(data) {
		if err := os.Truncate(j.path, int64(len(complete))); err != nil {
			return nil, err
		}
	}
	return j, nil
}

// loadPrevious reads the newest full file, so that a restart soon after a new
// file was started does not hide recent reviews.
func (j *AlertReviews) loadPrevious(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	newest := "" // the names end in the time, and ReadDir sorts them
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), filepath.Base(j.path)+".") {
			newest = entry.Name()
		}
	}
	if newest == "" {
		return nil
	}
	f, err := os.Open(filepath.Join(dir, newest))
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReviewFileSize+1))
	if err != nil {
		return err
	}
	for line := range bytes.Lines(data) {
		var r AlertReview
		if json.Unmarshal(line, &r) == nil && r.AlertID != "" { // this file is never written again
			j.keep(r)
		}
	}
	return nil
}

func (j *AlertReviews) keep(r AlertReview) {
	if len(j.reviews) >= maxReviewsInUse {
		j.reviews = slices.Clone(j.reviews[maxReviewsInUse/10:])
	}
	j.reviews = append(j.reviews, r)
}

// Add stores a review before it takes effect.
func (j *AlertReviews) Add(r AlertReview) error {
	r.Note = strings.TrimSpace(r.Note)
	if !utf8.ValidString(r.Note) || utf8.RuneCountInString(r.Note) > maxReviewNote ||
		strings.ContainsFunc(r.Note, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return ErrReviewNote
	}
	r.At = time.Now().UTC()
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed != nil {
		return j.failed
	}
	var size int64
	if info, err := os.Stat(j.path); err == nil {
		size = info.Size()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if size+int64(len(line)) >= maxReviewFileSize {
		if err := os.Rename(j.path, j.path+"."+r.At.Format("20060102T150405.000000000")); err != nil {
			return err
		}
		size = 0
	}
	if err := appendReview(j.path, append(line, '\n')); err != nil {
		// A partial line would make the next review unreadable.
		if undo := os.Truncate(j.path, size); undo != nil && !errors.Is(undo, fs.ErrNotExist) {
			j.failed = fmt.Errorf("alert review file could not be repaired after a failed write: %w", undo)
		}
		return err
	}
	j.keep(r)
	return nil
}

// Available reports whether new reviews can be saved.
func (j *AlertReviews) Available() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.failed == nil
}

var appendReview = appendSynced // replaced by tests

func appendSynced(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// For returns every saved review of one alert, oldest first.
func (j *AlertReviews) For(alertID string) []AlertReview {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := []AlertReview{}
	for _, r := range j.reviews {
		if r.AlertID == alertID {
			out = append(out, r)
		}
	}
	return out
}

// Recent returns up to limit reviews, newest first.
func (j *AlertReviews) Recent(limit int) []AlertReview {
	j.mu.Lock()
	defer j.mu.Unlock()
	n := min(max(limit, 0), len(j.reviews))
	out := slices.Clone(j.reviews[len(j.reviews)-n:])
	slices.Reverse(out)
	return out
}
