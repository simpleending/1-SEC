package auth

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// eventClock is the time at which the current event happened. After a pause our
// readers bring the events of hours or days at once. Judged by the time of
// reading, every flight would be impossible and a few typing mistakes an attack.
// A nil clock is the clock of the computer.
type eventClock struct {
	events sync.Mutex // one event at a time
	at     atomic.Pointer[moment]
	// sources had such a time so far. One brings its events after seconds and
	// another after minutes, so times of two sources cannot be compared closely.
	sources atomic.Pointer[[]string]
}

type moment struct {
	at     time.Time
	source string
}

const maxClockSources = 16

// during runs handle with the time of this event. Only the time from our own
// readers counts: anybody else could write one to stay under a limit.
func (c *eventClock) during(event *core.SecurityEvent, handle func() error) error {
	c.events.Lock()
	defer c.events.Unlock()
	if strings.HasPrefix(event.Source, "collector:") {
		now := time.Now()
		if at, fromSource := reportedTime(event, now); fromSource && at.Before(now) {
			c.at.Store(&moment{at, c.known(event.Source)})
			defer c.at.Store(nil)
		}
	}
	return handle()
}

func (c *eventClock) now() time.Time {
	if c != nil {
		if at := c.at.Load(); at != nil {
			return at.at
		}
	}
	return time.Now()
}

// known is the source, or "" when there are too many of them.
func (c *eventClock) known(source string) string {
	all := c.all()
	switch {
	case slices.Contains(all, source):
		return source
	case len(all) >= maxClockSources:
		return ""
	}
	all = append(slices.Clone(all), source)
	c.sources.Store(&all)
	return source
}

// source is where the time of the current event comes from: "" is this computer.
func (c *eventClock) source() string {
	if c != nil {
		if at := c.at.Load(); at != nil {
			return at.source
		}
	}
	return ""
}

// all is every source with a time of its own.
func (c *eventClock) all() []string {
	if c != nil {
		if all := c.sources.Load(); all != nil {
			return *all
		}
	}
	return nil
}

func (c *eventClock) since(at time.Time) time.Duration { return c.now().Sub(at) }
