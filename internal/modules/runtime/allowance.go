package runtime

import (
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const maxAccountAlerts = 30 // a minute

var heldBack = fileFinding{core.SeverityMedium, "More Alerts From One Account Were Held Back",
	"This account caused so many of these alerts within a minute that the rest are only counted. Look at what it is running.", "alerts_held_back"}

// allowance limits how much each account may use in a minute, so that one busy
// account cannot use up what the others need.
type allowance struct {
	mu     sync.Mutex
	minute time.Time
	used   map[string]int
	told   map[string]time.Time
}

// take reports whether the account has something left. When it has not, tell is
// true once an hour.
func (a *allowance) take(now time.Time, account string, cost, limit int) (ok, tell bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used == nil || now.Sub(a.minute) >= time.Minute || now.Before(a.minute) {
		a.minute, a.used = now, map[string]int{}
		for who, at := range a.told {
			if now.Sub(at) >= time.Hour || now.Before(at) {
				delete(a.told, who)
			}
		}
	}
	if a.used[account] += cost; a.used[account] <= limit {
		return true, false
	}
	if _, already := a.told[account]; already {
		return false, false
	}
	if a.told == nil {
		a.told = map[string]time.Time{}
	}
	a.told[account] = now
	return false, true
}
