package runtime

import (
	"context"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

type polledStarts = lru.Cache[uint32, processEntry]

func newPolledStarts() *polledStarts {
	starts, _ := lru.New[uint32, processEntry](4096)
	return starts
}

// Windows writes a program start down a moment after it happened.
const recordDelay = 3 * time.Second

// recordedStart tells whether a record written at that time can be about a program
// that started then.
func recordedStart(started, written time.Time) bool {
	return !started.IsZero() && !started.After(written.Add(100*time.Millisecond)) && written.Sub(started) < recordDelay
}

// watchRecords reads each program start that the system wrote down, so that
// programs which end between two polls are seen too.
func (s *processSensor) watchRecords(ctx context.Context) {
	defer core.ReadStartRecords(time.Time{})
	began := s.now().Add(-recordDelay)
	core.FollowStartRecords(ctx, func(r core.StartRecord) {
		if r.PID == 0 || r.Path == "" || r.At.Before(began) {
			return
		}
		s.mu.Lock()
		s.status.Kernel.Execs++
		s.mu.Unlock()
		select {
		case s.caught <- s.fromRecord(r):
		default: // the checks are behind; the next poll still finds what is left
			s.tooMany.Add(1)
		}
	}, func(reason string) {
		switch reason {
		case "":
			core.ReadStartRecords(began)
		case core.StartRecordsOff, core.StartRecordsNoRights: // after an interruption reading goes on where it was
			core.ReadStartRecords(time.Time{})
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		k := s.status.Kernel
		switch {
		case reason != "":
			if reason == core.StartRecordsBroken {
				k.LossSignals++
			}
			k.State, k.Reason = "unavailable", reason
		case k.LossSignals > 0:
			k.State, k.Reason = "degraded", "incomplete_stream"
		default:
			k.State, k.Reason = "observed", ""
		}
	})
}

// recordsComing reports whether the system writes program starts down now.
func (s *processSensor) recordsComing() bool {
	if s.polled == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.Kernel.State == "observed" || s.status.Kernel.State == "degraded"
}

// fromRecord takes the program itself as the source while it still runs, and
// the record when it has ended.
func (s *processSensor) fromRecord(r core.StartRecord) caughtStart {
	name := func(path string) string {
		base := path[strings.LastIndexAny(path, `\/`)+1:]
		if n := len(base) - 4; n > 0 && strings.EqualFold(base[n:], ".exe") {
			base = base[:n]
		}
		return base
	}
	c := caughtStart{recorded: true, entry: processEntry{pid: r.PID, ppid: r.Parent, started: r.At, name: name(r.Path)}}
	if source, ok := s.source.(interface{ created(uint32) time.Time }); ok {
		if started := source.created(r.PID); recordedStart(started, r.At) {
			c.entry.started = started
			c.detail = s.source.detail(c.entry)
		}
	}
	if c.detail.path == "" {
		c.detail.path = r.Path
	}
	if c.detail.commandLine == "" {
		c.detail.commandLine = r.CommandLine
		if len(r.CommandLine) > maxCommandLineBytes {
			c.detail.commandLine, c.detail.cut = strings.ToValidUTF8(r.CommandLine[:maxCommandLineBytes], ""), true
		}
	}
	c.detail.user = r.User
	if r.ParentPath != "" {
		c.parent = processEntry{pid: r.Parent, name: name(r.ParentPath)}
	}
	return c
}

// sawStart reports whether a poll already told about the program of a record.
// One report answers for one record only: numbers are used again quickly.
func (s *processSensor) sawStart(entry processEntry) bool {
	old, found := s.polled.Get(entry.pid)
	if !found || !strings.EqualFold(old.name, entry.name) || !old.started.Equal(entry.started) && !recordedStart(old.started, entry.started) {
		return false
	}
	s.polled.Remove(entry.pid)
	return true
}
