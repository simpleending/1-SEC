package auth

import (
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
	at     atomic.Pointer[time.Time]
}

// during runs handle with the time of this event. Only the time from our own
// readers counts: anybody else could write one to stay under a limit.
func (c *eventClock) during(event *core.SecurityEvent, handle func() error) error {
	c.events.Lock()
	defer c.events.Unlock()
	if strings.HasPrefix(event.Source, "collector:") {
		now := time.Now()
		if at, fromSource := reportedTime(event, now); fromSource && at.Before(now) {
			c.at.Store(&at)
			defer c.at.Store(nil)
		}
	}
	return handle()
}

func (c *eventClock) now() time.Time {
	if c != nil {
		if at := c.at.Load(); at != nil {
			return *at
		}
	}
	return time.Now()
}

func (c *eventClock) since(at time.Time) time.Duration { return c.now().Sub(at) }
