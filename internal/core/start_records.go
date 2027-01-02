package core

import (
	"context"
	"sync/atomic"
	"time"
)

// StartRecord is what the system itself wrote down about one program start.
type StartRecord struct {
	PID, Parent      uint32
	At               time.Time // a moment after the start
	Path, ParentPath string
	CommandLine      string
	User             string
}

// Reasons why a system writes no such records, or why they cannot be read.
const (
	StartRecordsOff      = "auditing_off"
	StartRecordsNoRights = "no_rights"
	StartRecordsBroken   = "records_interrupted"
)

// FollowStartRecords hands over each new record until ctx ends. state tells
// with "" that they arrive, and otherwise why not. It is nil where the system
// keeps no such records.
var FollowStartRecords func(ctx context.Context, each func(StartRecord), state func(reason string))

// startsReadSince is the time from which the process check of this engine reads
// these records, or 0, so that no other part reports the same start again.
var startsReadSince atomic.Int64

// ReadStartRecords says from when on the process check reads the records. The
// zero time means that it does not.
func ReadStartRecords(since time.Time) {
	if since.IsZero() {
		startsReadSince.Store(0)
		return
	}
	startsReadSince.Store(since.UnixNano())
}

// StartRecordTaken tells whether the process check reads a record of that time.
func StartRecordTaken(at time.Time) bool {
	since := startsReadSince.Load()
	return since != 0 && at.UnixNano() >= since
}
