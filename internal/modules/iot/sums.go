package iot

// One sender can give the same order to forty controllers. The first one is
// reported at once. Those that follow soon are put into one more alert, which
// names them, so that nobody has to read forty messages and none is hidden.

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	sumAfter     = time.Minute
	slowSumAfter = 10 * time.Minute // for what is below HIGH
	soonAlerts   = 3                // so many at once within an hour, then the sums take ten times as long
	mostNamed    = 50               // names in one alert; the rest is counted
	mostSummed   = 1000
	mostSums     = 4096 // open at the same time; above that every alert goes out alone
)

// sum is what came after an alert that is already out.
type sum struct {
	first    string // the place that the alert named
	severity core.Severity
	open     bool
	last     time.Time
	alerts   int

	more                     []string
	have                     map[string]bool
	event                    *core.SecurityEvent // of the last one
	title, description, kind string
	most                     core.Severity
	places                   string
}

// raiseEach raises the alert, or adds its place to the sum that is open for key.
// places is what the places are, such as "controllers".
func (s *Shield) raiseEach(event *core.SecurityEvent, severity core.Severity, title, description, kind, key, place, places string) {
	w := s.plant
	key = fmt.Sprint(kind, " ", key, " ", severity >= core.SeverityHigh) // the serious ones have a shorter wait
	w.mu.Lock()
	m, ok := w.sums.Get(key)
	if !ok {
		m = &sum{}
		w.sums.Add(key, m)
	}
	// Something worse never waits. The callers decide when the same place is news again.
	if m.open && severity <= m.severity && place != m.first {
		if !m.have[place] && len(m.have) < mostSummed {
			if m.have == nil {
				m.have = map[string]bool{}
			}
			m.have[place] = true
			if len(m.more) < mostNamed {
				m.more = append(m.more, core.PlainText(orUnknown(place), 64))
			}
			m.event, m.title, m.description, m.kind, m.places, m.most = event, title, description, kind, places, max(m.most, severity)
		}
		w.mu.Unlock()
		return
	}
	now := time.Now()
	if now.Sub(m.last) > time.Hour {
		m.alerts = 0
	}
	m.last, m.first, m.severity = now, place, severity
	if !m.open && w.openSums < mostSums {
		wait := slowSumAfter
		if severity >= core.SeverityHigh {
			wait = w.sumAfter
		}
		if m.alerts >= soonAlerts {
			wait *= 10
		}
		m.open = true
		w.openSums++
		time.AfterFunc(wait, func() { s.tellSum(m) })
	}
	m.alerts++
	w.mu.Unlock()
	s.raiseAlert(event, severity, title, description, kind)
}

// tellSum closes a sum and reports what it holds.
func (s *Shield) tellSum(m *sum) {
	w := s.plant
	w.mu.Lock()
	if !m.open {
		w.mu.Unlock()
		return
	}
	w.openSums--
	told := *m
	m.open, m.more, m.have, m.event, m.most = false, nil, nil, nil, 0
	if len(told.have) > 0 {
		m.alerts++
		m.last = time.Now()
	}
	w.mu.Unlock()

	switch n := len(told.have); {
	case n == 0:
	case n == 1:
		s.raiseAlert(told.event, told.most, told.title, told.description, told.kind)
	default:
		count, names := fmt.Sprint(n), strings.Join(told.more, ", ")
		if n == mostSummed {
			count += " or"
		}
		if n > len(told.more) {
			names += fmt.Sprintf(" and %d not named here", n-len(told.more))
		}
		// A place is an address, or the name of a device without one.
		var hosts []string
		for _, place := range append(told.more, told.first) {
			address, _, _ := strings.Cut(place, " ")
			if _, err := netip.ParseAddr(address); err != nil {
				hosts = append(hosts, place)
			}
		}
		event := told.event.WithNames("host", hosts...)
		event.DestIP = "" // it is about all of them
		s.raiseAlert(event, told.most, told.title+" (Sum)",
			fmt.Sprintf("After the alert for %s the same came for %s more %s: %s. The last one: %s", orUnknown(told.first), count, told.places, names, told.description), told.kind)
	}
}

// tellSums reports all open sums now, as the engine does before it stops.
func (s *Shield) tellSums() {
	s.plant.mu.Lock()
	open := s.plant.sums.Values()
	s.plant.mu.Unlock()
	for _, m := range open {
		s.tellSum(m)
	}
}
