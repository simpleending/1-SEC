package network

import (
	"cmp"
	"path/filepath"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// HasChecksums says whether it is worth reading a file for these feeds.
func (t *threatFeeds) HasChecksums() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, f := range t.feeds {
		if len(f.marks) > 0 {
			return true
		}
	}
	return false
}

// ListedFile compares the checksums of one file with the feeds.
func (t *threatFeeds) ListedFile(sums []string) (core.ListedFile, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	match, expired := t.find(now, func(f *threatFeed, hit func(string, []validity)) {
		for _, sum := range sums {
			lookupMark(sum)(f, hit)
		}
	})
	switch {
	case match == nil:
		if expired {
			t.expiredMatches++
		}
		return core.ListedFile{}, false
	case match.stale:
		t.staleMatches++
	default:
		t.matches++
	}
	name := filepath.Base(match.feed.path)
	if match.feed.from != nil {
		name = cmp.Or(match.feed.from.host, name)
	}
	return core.ListedFile{Feed: name, Dated: match.feed.fileTime, Stale: match.stale}, true
}
