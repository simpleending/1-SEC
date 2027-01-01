package core

import (
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// ManyWatch notices when somebody touches many different things in a short
// time. Programs that do it every day are reported the first time only.
type ManyWatch struct {
	limit  int
	window time.Duration
	learns bool
	mu     sync.Mutex
	seen   *lru.Cache[string, *manyRecord]
}

type manyRecord struct {
	since, reached time.Time // reached is the last time that the limit was reached
	items          map[string]struct{}
}

// NewManyWatch reports the limit-th different thing within the window. With
// learns it stays silent for those who reached the limit within the last month.
func NewManyWatch(limit int, window time.Duration, learns bool) *ManyWatch {
	seen, _ := lru.New[string, *manyRecord](4096)
	return &ManyWatch{limit: limit, window: window, learns: learns, seen: seen}
}

// Add is true once in each window, when who reaches the limit.
func (w *ManyWatch) Add(who, item string) bool {
	if who == "" || item == "" {
		return false
	}
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.seen.Get(who)
	if !ok {
		r = &manyRecord{since: now, items: map[string]struct{}{}}
		w.seen.Add(who, r)
	}
	if now.Sub(r.since) > w.window {
		r.since, r.items = now, map[string]struct{}{}
	}
	if len(r.items) >= w.limit {
		return false
	}
	r.items[item] = struct{}{}
	if len(r.items) < w.limit {
		return false
	}
	usual := now.Sub(r.reached) < 30*24*time.Hour
	r.reached = now
	return !w.learns || !usual
}

// WorthTelling keeps one activity that goes on from filling the alert list and
// pushing other alerts out. It is true the first time and when the number is
// ten times as high. told holds the number in the latest alert.
func WorthTelling(n int, told *int) bool {
	if *told > 0 && n < 10**told {
		return false
	}
	*told = n
	return true
}

// Full reports whether who reached the limit in the current window.
func (w *ManyWatch) Full(who string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.seen.Get(who)
	return ok && len(r.items) >= w.limit && time.Since(r.since) <= w.window
}
