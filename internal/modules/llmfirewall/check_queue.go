package llmfirewall

import (
	"context"
	"runtime"
	"sync"
)

// The checks share a few places, one for each processor. Nobody may take all of
// them: long texts get half of the places, and one person three quarters.

const (
	checkWaiting = 64       // callers that may wait for a free place, a quarter of them from one person
	checkLong    = 64 << 10 // bytes of a long request
	checkBytes   = 64 << 20 // text of all requests together
)

type checkQueue struct {
	places, long chan struct{}

	mu             sync.Mutex
	callers, bytes int
	people         map[string]*checkPerson
}

type checkPerson struct {
	callers int
	places  chan struct{}
}

func newCheckQueue() *checkQueue {
	n := max(2, runtime.GOMAXPROCS(0))
	return &checkQueue{places: make(chan struct{}, n), long: make(chan struct{}, n/2), people: map[string]*checkPerson{}}
}

// enter waits for a place. It returns false when too many wait or the time is
// over. Without a name there is no limit for one person.
func (q *checkQueue) enter(ctx context.Context, who string, size int) (leave func(), ok bool) {
	var wanted []chan struct{}
	q.mu.Lock()
	person := q.people[who]
	if q.callers >= cap(q.places)+checkWaiting || q.bytes+size > checkBytes || person != nil && person.callers >= cap(q.places)+checkWaiting/4 {
		q.mu.Unlock()
		return nil, false
	}
	if who != "" {
		if person == nil {
			person = &checkPerson{places: make(chan struct{}, cap(q.places)*3/4)}
			q.people[who] = person
		}
		person.callers++
		wanted = append(wanted, person.places)
	}
	q.callers++
	q.bytes += size
	q.mu.Unlock()
	if size > checkLong {
		wanted = append(wanted, q.long)
	}
	wanted = append(wanted, q.places)
	taken := 0
	leave = func() {
		for _, places := range wanted[:taken] {
			<-places
		}
		q.mu.Lock()
		defer q.mu.Unlock()
		q.callers--
		q.bytes -= size
		if person != nil {
			if person.callers--; person.callers == 0 {
				delete(q.people, who)
			}
		}
	}
	for _, places := range wanted {
		select {
		case places <- struct{}{}:
			taken++
		case <-ctx.Done():
			leave()
			return nil, false
		}
	}
	return leave, true
}
