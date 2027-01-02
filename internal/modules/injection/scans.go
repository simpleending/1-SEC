package injection

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// A program that tests a web site for holes sends thousands of attacks. Nobody
// reads a thousand alerts, and the one that matters drowns in them.
const (
	scanAlerts = 10 // alerts for one address before only new kinds are told
	scanKinds  = 40
	scanWindow = time.Hour
	scanPause  = 5 * time.Minute // also what a block of the address looks like when it ends
)

const moreAttacksText = " This address sends many attacks. For up to an hour, 1-SEC raises an alert for it only when it sees another kind of attack, a higher severity or the first one that was answered. Every attack stays in the events as injection_detected or web_shell_command."

type scan struct {
	since, last time.Time
	told        int
	kinds       map[string]bool
	texts       map[uint64]bool
}

// scanWatch decides which attacks of one address become alerts.
type scanWatch struct {
	mu   sync.Mutex
	seed maphash.Seed
	seen *lru.Cache[string, *scan]
}

func newScanWatch() *scanWatch {
	seen, _ := lru.New[string, *scan](4096)
	return &scanWatch{seed: maphash.MakeSeed(), seen: seen}
}

// tell is true for an attack that gets an alert, and last for the one that says
// that fewer follow. An address inside the network can be the proxy of everybody,
// so nothing is held back there.
func (w *scanWatch) tell(event *core.SecurityEvent, kind, text string) (tell, last bool) {
	if w == nil {
		return true, false
	}
	from, err := netip.ParseAddr(event.SourceIP)
	if err != nil || from.IsLoopback() || from.Unmap().IsPrivate() {
		return true, false
	}
	if status := core.DetailText(event, "status_code"); len(status) == 3 && status[0] == '2' {
		kind += " answered"
	}
	who, now := core.AddressKey(event.SourceIP), time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	s, ok := w.seen.Get(who)
	if !ok || now.Sub(s.since) > scanWindow || now.Sub(s.last) > scanPause {
		s = &scan{since: now, kinds: map[string]bool{}, texts: map[uint64]bool{}}
		w.seen.Add(who, s)
	}
	s.last = now
	same := maphash.String(w.seed, kind+"\n"+text)
	if s.texts[same] {
		return false, false
	}
	if s.told >= scanAlerts && (s.kinds[kind] || len(s.kinds) >= scanKinds) {
		return false, false
	}
	s.told++
	s.kinds[kind], s.texts[same] = true, true
	return true, s.told == scanAlerts
}
