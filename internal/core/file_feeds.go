package core

import (
	"sync/atomic"
	"time"
)

// ListedFile is what a threat feed says about a file.
type ListedFile struct {
	Feed  string // the name of the list, or the computer that it came from
	Dated time.Time
	Stale bool // older than the operator allows
}

// FileFeeds looks up checksums in the threat feeds.
type FileFeeds interface {
	HasChecksums() bool
	ListedFile(sums []string) (ListedFile, bool)
}

// fileFeeds is set by the network module, which reads the feeds. The process
// check asks it, because modules do not know each other.
var fileFeeds atomic.Pointer[FileFeeds]

// OfferFileFeeds makes the feeds known until the returned function is called.
func OfferFileFeeds(f FileFeeds) (end func()) {
	mine := &f
	fileFeeds.Store(mine)
	return func() { fileFeeds.CompareAndSwap(mine, nil) }
}

// CurrentFileFeeds is nil when no feed is set up.
func CurrentFileFeeds() FileFeeds {
	if f := fileFeeds.Load(); f != nil {
		return *f
	}
	return nil
}
