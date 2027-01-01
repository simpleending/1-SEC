package collect

import (
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	maxAzureOpen    = 1024      // operations that began and did not end yet
	maxAzureRequest = 256 << 10 // the request of one of them
	maxAzureBytes   = 16 << 20  // the requests of all of them
	azureOpenTime   = 24 * time.Hour
)

// azureRequests remembers what an operation in Azure was asked to do, from its
// first record until its last one. What does not fit is forgotten, oldest
// first; the change is then reported as one whose contents are not known.
type azureRequests struct {
	once  sync.Once
	kept  *lru.Cache[string, *azureOpen]
	bytes int
}

type azureOpen struct {
	body    string
	at      time.Time
	calls   int
	unclear bool // two requests that differ are open under the same number
}

func (q *azureRequests) began(key, body string) {
	q.once.Do(func() {
		q.kept, _ = lru.NewWithEvict(maxAzureOpen, func(_ string, o *azureOpen) { q.bytes -= len(o.body) })
	})
	if key == "" {
		return
	}
	if len(body) > maxAzureRequest {
		body = ""
	}
	// The caller chooses the number. Somebody could send a harmless request
	// beside the real one, so the last one does not simply win.
	if o := q.open(key); o != nil {
		o.calls++
		o.unclear = o.unclear || o.body != body
		return
	}
	if body == "" {
		return
	}
	q.bytes += len(body)
	q.kept.Add(key, &azureOpen{body: body, at: time.Now(), calls: 1})
	for q.bytes > maxAzureBytes {
		q.kept.RemoveOldest()
	}
}

// ended gives the request of a call that ended now, or nothing.
func (q *azureRequests) ended(key string) (body string, unclear bool) {
	o := q.open(key)
	if o == nil {
		return "", false
	}
	if o.calls--; o.calls <= 0 {
		q.kept.Remove(key)
	}
	if o.unclear {
		return "", true
	}
	return o.body, false
}

func (q *azureRequests) open(key string) *azureOpen {
	if q.kept == nil {
		return nil
	}
	o, ok := q.kept.Get(key)
	if ok && time.Since(o.at) > azureOpenTime {
		q.kept.Remove(key)
		return nil
	}
	return o
}
