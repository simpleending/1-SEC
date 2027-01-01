package core

// A timed block must end even if the engine stops first. Each block's expiry is
// written to disk; on start, expired rules are removed and the rest rescheduled.

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

const (
	unblockRetryDelay = time.Minute
	unblockAttempts   = 5
	unblockLateDelay  = time.Hour // after that many failures, keep trying slowly
)

type blockRecord struct {
	IP      string    `json:"ip"`
	Expires time.Time `json:"expires"`
	Times   int       `json:"times,omitempty"` // how often it was blocked
	Ended   bool      `json:"ended,omitempty"` // kept only for the count
	// Alone is a range that is not blocked again without a person before Expires.
	Alone bool `json:"alone,omitempty"`
}

type pastBlock struct {
	times int
	last  time.Time // the end of the last block
}

// blockLedger tracks timed blocks. An empty path keeps them in memory only.
type blockLedger struct {
	rules  sync.Mutex // held while firewall rules change; taken before mu
	mu     sync.Mutex
	path   string
	logger zerolog.Logger
	remove func(ip string) error
	active map[string]time.Time // ip -> expiry
	timers map[string]*time.Timer
	closed bool
	known  bool // the blocks of an earlier run were read

	remember time.Duration // 0: blocks are not counted
	past     map[string]pastBlock

	alone  map[string]time.Time     // ranges whose block a person ended, and until when that counts
	unsafe func(target string) bool // true for a saved range that may not be blocked any more
}

func newBlockLedger(path string, logger zerolog.Logger, remove func(ip string) error) *blockLedger {
	return &blockLedger{path: path, logger: logger, remove: remove, active: map[string]time.Time{}, timers: map[string]*time.Timer{},
		past: map[string]pastBlock{}, alone: map[string]time.Time{}, known: path == ""}
}

func (l *blockLedger) has(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.active[ip]
	return ok
}

// list returns what is blocked now. It is not ok before the state was read.
func (l *blockLedger) list(now time.Time) (blocked []string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip, expires := range l.active {
		if now.Before(expires) {
			blocked = append(blocked, ip)
		}
	}
	slices.Sort(blocked)
	return blocked, l.known
}

// ends says until when a target is blocked.
func (l *blockLedger) ends(target string) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	expires, ok := l.active[target]
	return expires, ok
}

// blockedIn counts the single addresses of a range that are blocked now, without one.
func (l *blockLedger) blockedIn(r netip.Prefix, without netip.Addr) (count int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for target, expires := range l.active {
		if addr, err := netip.ParseAddr(target); err == nil && addr != without && r.Contains(addr) && now.Before(expires) {
			count++
		}
	}
	return count
}

func (l *blockLedger) leftAlone(target string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Now().Before(l.alone[target])
}

// earlier says how often ip was blocked before.
func (l *blockLedger) earlier(ip string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if past := l.past[ip]; l.remember > 0 && time.Since(past.last) < l.remember {
		return past.times
	}
	return 0
}

// count notes a new block that is in place.
func (l *blockLedger) count(ip string, earlier int, ends time.Time) error {
	if l.remember == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, known := l.past[ip]; !known && len(l.past) >= rememberedBlocks {
		oldest := ""
		for other, past := range l.past {
			if oldest == "" || past.last.Before(l.past[oldest].last) {
				oldest = other
			}
		}
		delete(l.past, oldest)
	}
	l.past[ip] = pastBlock{earlier + 1, ends}
	return l.save()
}

// pardon forgets earlier blocks: an operator ended one, so it was a mistake.
// Otherwise the next attack from a range would block the whole range again.
func (l *blockLedger) pardon(ip string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.past, ip)
	if validBlockRange(ip) {
		l.alone[ip] = time.Now().Add(rangeLeftAlone)
	}
	return l.save()
}

// summary counts the active blocks and says when the first one ends.
func (l *blockLedger) summary() (count int, next time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, expires := range l.active {
		if next.IsZero() || expires.Before(next) {
			next = expires
		}
	}
	return len(l.active), next
}

// add records a block and schedules its removal. A repeat block only extends.
func (l *blockLedger) add(ip string, expires time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if current, ok := l.active[ip]; ok && current.After(expires) {
		expires = current
	}
	l.active[ip] = expires
	l.schedule(ip, time.Until(expires), 1)
	return l.save()
}

// forget drops a block that was removed early, so its expiry does not later
// report a missing rule or delete one an operator added by hand.
func (l *blockLedger) forget(ip string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.active[ip]; !ok {
		return nil
	}
	if timer := l.timers[ip]; timer != nil {
		timer.Stop()
	}
	delete(l.active, ip)
	delete(l.timers, ip)
	return l.save()
}

// restore loads blocks left by an earlier run.
func (l *blockLedger) restore() error {
	if l.path == "" {
		return nil
	}
	data, err := os.ReadFile(l.path)
	if errors.Is(err, fs.ErrNotExist) {
		data, err = []byte("[]"), nil
	}
	if err != nil {
		return err
	}
	var records []blockRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range records {
		if !validBlockTarget(r.IP) {
			continue
		}
		if r.Alone {
			l.alone[r.IP] = r.Expires
			continue
		}
		// The allow list or the address of this computer can have changed since.
		if l.unsafe != nil && !r.Ended && l.unsafe(r.IP) {
			l.logger.Warn().Str("target", r.IP).Msg("the block of a range ends now, because it holds an address that must not be blocked")
			r.Expires = time.Now()
		}
		if r.Times > 0 && l.remember > 0 && len(l.past) < rememberedBlocks {
			l.past[r.IP] = pastBlock{r.Times, r.Expires}
		}
		if r.Ended {
			continue
		}
		l.active[r.IP] = r.Expires
		l.schedule(r.IP, time.Until(r.Expires), 1)
	}
	l.known = true
	return nil
}

// schedule must be called with the lock held.
func (l *blockLedger) schedule(ip string, after time.Duration, attempt int) {
	if l.closed {
		return
	}
	if timer := l.timers[ip]; timer != nil {
		timer.Stop()
	}
	l.timers[ip] = time.AfterFunc(max(after, 0), func() { l.expire(ip, attempt) })
}

func (l *blockLedger) expire(ip string, attempt int) {
	l.rules.Lock()
	defer l.rules.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	expires, ok := l.active[ip]
	if !ok || l.closed {
		return
	}
	if wait := time.Until(expires); wait > 0 {
		l.schedule(ip, wait, 1)
		return
	}
	// The firewall can take a while. Everything that changes a block holds rules,
	// so others may read the list in the meantime.
	l.mu.Unlock()
	err := l.remove(ip)
	l.mu.Lock()
	if err != nil {
		wait := unblockRetryDelay
		if attempt >= unblockAttempts {
			l.logger.Error().Err(err).Str("ip", ip).Msg("could not remove an expired block; check the firewall by hand")
			wait = unblockLateDelay
		}
		l.schedule(ip, wait, attempt+1)
		return
	}
	delete(l.active, ip)
	delete(l.timers, ip)
	if err := l.save(); err != nil {
		l.logger.Warn().Err(err).Msg("could not save block expiry state")
	}
}

// save must be called with the lock held.
func (l *blockLedger) save() error {
	if l.path == "" {
		return nil
	}
	records := make([]blockRecord, 0, len(l.active))
	for ip, expires := range l.active {
		records = append(records, blockRecord{IP: ip, Expires: expires.UTC(), Times: l.past[ip].times})
	}
	for ip, past := range l.past {
		if _, active := l.active[ip]; active {
			continue
		}
		if time.Since(past.last) >= l.remember {
			delete(l.past, ip)
			continue
		}
		records = append(records, blockRecord{IP: ip, Expires: past.last.UTC(), Times: past.times, Ended: true})
	}
	for target, until := range l.alone {
		if !time.Now().Before(until) {
			delete(l.alone, target)
			continue
		}
		records = append(records, blockRecord{IP: target, Expires: until.UTC(), Ended: true, Alone: true}) // Ended: what 0.7.2 knows
	}
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	return writeSynced(l.path, data)
}

// close stops timers. Records stay on disk for the next start.
func (l *blockLedger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, timer := range l.timers {
		timer.Stop()
	}
}

// closeOn stops the ledger with the engine.
func (l *blockLedger) closeOn(ctx context.Context) {
	go func() {
		<-ctx.Done()
		l.close()
	}()
}
