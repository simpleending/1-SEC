package core

import (
	"hash/maphash"
	"strings"
	"sync"
	"time"
)

// DoorMemory knows for two minutes which requests the door has reported. The web
// server writes the same request into its log a moment later, and that must not
// become a second alert.
type DoorMemory struct {
	mu   sync.Mutex
	seed maphash.Seed
	seen map[uint64]time.Time
}

const (
	doorMemoryTime = 2 * time.Minute
	doorMemorySize = 20000
)

func (m *DoorMemory) key(event *SecurityEvent) uint64 {
	target := DetailText(event, "path")
	if query := DetailText(event, "query"); query != "" {
		target += "?" + query
	}
	// The door hides the keys in an address, and a log may hold them.
	target = HideSecretsInAddress(target, func(string) bool { return false })
	return maphash.String(m.seed, event.SourceIP+"\n"+strings.ToUpper(DetailText(event, "method"))+"\n"+target)
}

// Again remembers a request of the door, and is true for the log line about it.
func (m *DoorMemory) Again(event *SecurityEvent) bool {
	fromDoor := DetailText(event, WebDoorMark) != ""
	if !fromDoor && (DetailText(event, LogKind) != "nginx" || event.SourceIP == "") {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if !fromDoor {
		if len(m.seen) == 0 {
			return false
		}
		at, ok := m.seen[m.key(event)]
		return ok && now.Sub(at) < doorMemoryTime
	}
	if m.seen == nil {
		m.seed, m.seen = maphash.MakeSeed(), map[uint64]time.Time{}
	}
	if len(m.seen) >= doorMemorySize {
		for key, at := range m.seen {
			if now.Sub(at) >= doorMemoryTime {
				delete(m.seen, key)
			}
		}
		if len(m.seen) >= doorMemorySize { // a flood: two alerts are better than none
			return false
		}
	}
	m.seen[m.key(event)] = now
	return false
}
