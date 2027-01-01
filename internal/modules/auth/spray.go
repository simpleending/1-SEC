package auth

import (
	"context"
	"sync"
	"time"
)

const (
	sprayWindow  = 10 * time.Minute
	sprayRecords = 10000 // the latest failures that are looked at
	sprayUsers   = 20    // accounts tried from one address
)

// PasswordSprayDetector keeps running counts of the latest sign-in failures, so
// that a flood of them costs the same per event as a single one.
type PasswordSprayDetector struct {
	clock    *eventClock
	mu       sync.Mutex
	attempts map[string][]sprayAttempt // oldest first, by the source of their time
	kept     int                       // in all of them
	users    map[string]int
	pairs    int                       // different accounts per address, summed up
	byIP     map[string]map[string]int // address -> account -> failures
	wide     map[string]bool           // addresses with sprayUsers accounts or more
	told     time.Time                 // of the latest report of a spread-out attack
	toldIP   map[string]time.Time      // of the latest report of an address in wide
}

type sprayAttempt struct {
	ip, username string
	time, read   time.Time
}

func NewPasswordSprayDetector() *PasswordSprayDetector {
	return &PasswordSprayDetector{attempts: map[string][]sprayAttempt{}, users: map[string]int{}, byIP: map[string]map[string]int{}, wide: map[string]bool{}, toldIP: map[string]time.Time{}}
}

func (ps *PasswordSprayDetector) RecordFailure(ip, username string) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	source := ps.clock.source()
	if ps.kept == sprayRecords {
		full := source
		for s, list := range ps.attempts {
			if len(list) > len(ps.attempts[full]) {
				full = s
			}
		}
		ps.dropOldest(full)
	}
	ps.attempts[source] = append(ps.attempts[source], sprayAttempt{ip: ip, username: username, time: ps.clock.now(), read: time.Now()})
	ps.kept++
	ps.users[username]++
	if ps.byIP[ip] == nil {
		ps.byIP[ip] = map[string]int{}
	}
	if ps.byIP[ip][username]++; ps.byIP[ip][username] == 1 {
		ps.pairs++
	}
	if len(ps.byIP[ip]) >= sprayUsers {
		ps.wide[ip] = true
	}
}

func (ps *PasswordSprayDetector) dropOldest(source string) {
	a := ps.attempts[source][0]
	ps.attempts[source] = ps.attempts[source][1:] // append moves the rest to a new array now and then
	ps.kept--
	if ps.users[a.username]--; ps.users[a.username] == 0 {
		delete(ps.users, a.username)
	}
	tried := ps.byIP[a.ip]
	if tried[a.username]--; tried[a.username] == 0 {
		delete(tried, a.username)
		ps.pairs--
	}
	if len(tried) < sprayUsers {
		delete(ps.wide, a.ip)
		delete(ps.toldIP, a.ip)
	}
	if len(tried) == 0 {
		delete(ps.byIP, a.ip)
	}
}

// age is how long ago a failure was. Only its own source can tell by the time
// of the events; for the others the time of reading counts.
func (ps *PasswordSprayDetector) age(source string, a sprayAttempt) time.Duration {
	if source == ps.clock.source() {
		return ps.clock.since(a.time)
	}
	return time.Since(a.read)
}

func (ps *PasswordSprayDetector) dropExpired() {
	for source := range ps.attempts {
		for len(ps.attempts[source]) > 0 && ps.age(source, ps.attempts[source][0]) >= sprayWindow {
			ps.dropOldest(source)
		}
		if len(ps.attempts[source]) == 0 {
			delete(ps.attempts, source)
		}
	}
}

// fromOne returns how many accounts this address failed to open, or 0 when
// they are few or were reported within the last ten minutes.
func (ps *PasswordSprayDetector) fromOne(ip string) int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.dropExpired()
	if !ps.wide[ip] || ps.clock.since(ps.toldIP[ip]) < sprayWindow {
		return 0
	}
	ps.toldIP[ip] = ps.clock.now()
	return len(ps.byIP[ip])
}

// spread reports an attack from many addresses, once per window. No single
// address is to blame for it.
func (ps *PasswordSprayDetector) spread() SprayResult {
	result := ps.Check()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	result.Detected = result.Detected && result.UniqueIPs >= 5 && ps.clock.since(ps.told) >= sprayWindow
	if result.Detected {
		ps.told = ps.clock.now()
	}
	return result
}

func (ps *PasswordSprayDetector) Check() SprayResult {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.dropExpired()

	result := SprayResult{}
	if ps.pairs < 20 {
		return result
	}
	result.UniqueIPs = len(ps.byIP)
	result.UniqueUsers = len(ps.users)
	result.UniquePasswords = 1 // the reports never hold passwords
	longest := time.Duration(0)
	for source, list := range ps.attempts {
		longest = max(longest, ps.age(source, list[0]))
	}
	result.TimeWindow = longest.Round(time.Second).String()

	// Many addresses and many accounts, with few tries from each address or, in
	// a larger attack, few for each account. Repeated tries count once, so noise
	// on one account does not hide the rest.
	if len(ps.byIP) >= 5 && (len(ps.users) >= 10 && ps.pairs <= 3*len(ps.byIP) ||
		len(ps.users) >= 2*sprayUsers && ps.pairs <= 3*len(ps.users)) {
		result.Detected = true
	}
	// One address going through many accounts.
	for ip := range ps.wide {
		result.Detected = true
		result.UniqueUsers = len(ps.byIP[ip])
		break
	}
	return result
}

func (ps *PasswordSprayDetector) CleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ps.mu.Lock()
			ps.dropExpired()
			ps.mu.Unlock()
		}
	}
}
