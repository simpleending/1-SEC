package core

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// PersonRisk adds up the open alerts of the last seven days for each person. It
// says who to look at first. It starts no action.
//
// Accounts are joined only by the ID that one source gives, or by a user name on
// one host. The same name in two systems can be two people.
type PersonRisk struct {
	mu      sync.Mutex
	people  *lru.Cache[string, *personAlerts]
	admins  map[string]bool // from the settings
	evicted int64
	closed  func() func(alertID string) bool // somebody settled or deleted it
}

const (
	riskPeople  = 10000
	riskReasons = 50
	riskWindow  = 7 * 24 * time.Hour
	riskHalf    = 84 * time.Hour // after this time a reason counts half
)

type personAlerts struct {
	kind, id, name string
	admin          bool
	reasons        map[string]*RiskReason // one for each rule and day
}

// RiskReason is one rule on one day.
type RiskReason struct {
	Module   string    `json:"module"`
	Type     string    `json:"type"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Last     time.Time `json:"last"`
	Alerts   int       `json:"alerts"`
	AlertID  string    `json:"alert_id"` // the strongest one
	Points   int       `json:"points"`

	severity Severity
}

// PersonScore is the answer for one person.
type PersonScore struct {
	Kind    string       `json:"kind"` // user, account or host_user
	ID      string       `json:"id"`
	Name    string       `json:"name,omitempty"`
	Admin   bool         `json:"admin"` // false can also mean unknown
	Score   int          `json:"score"` // 0 to 100
	Level   string       `json:"level"` // high, medium or low
	Reasons []RiskReason `json:"reasons"`
}

var riskPoints = map[Severity]float64{SeverityLow: 5, SeverityMedium: 20, SeverityHigh: 40, SeverityCritical: 60}

func newPersonRisk(admins map[string]bool, closed func() func(string) bool) *PersonRisk {
	r := &PersonRisk{admins: admins, closed: closed}
	r.people, _ = lru.NewWithEvict(riskPeople, func(string, *personAlerts) { r.evicted++ })
	return r
}

func (r *PersonRisk) add(alert *Alert) {
	if riskPoints[alert.Severity] == 0 {
		return
	}
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range alert.entities {
		if e.kind != "user" && e.kind != "account" && e.kind != "host_user" {
			continue
		}
		key := alert.correlationTenant + "\x00" + e.key()
		p, ok := r.people.Get(key)
		if !ok {
			p = &personAlerts{kind: e.kind, id: e.value, reasons: map[string]*RiskReason{}}
			if host, user, ok := strings.Cut(e.value, "\x00"); ok {
				p.id, p.name = user+" on "+host, user
			}
			r.people.Add(key, p)
		}
		p.name = cmp.Or(e.name, p.name)
		p.admin = p.admin || alert.Type == "privilege_escalation" || r.admins[strings.ToLower(p.name)] || r.admins[strings.ToLower(e.value)]
		rule := alert.Module + "\x00" + alert.Type + "\x00" + now.Format(time.DateOnly)
		reason := p.reasons[rule]
		if reason == nil {
			p.prune(now)
			reason = &RiskReason{Module: alert.Module, Type: alert.Type, severity: -1}
			p.reasons[rule] = reason
		}
		reason.Alerts++
		reason.Last = now
		if alert.Severity > reason.severity {
			reason.severity, reason.Severity, reason.Title, reason.AlertID = alert.Severity, alert.Severity.String(), alert.Title, alert.ID
		}
		return // the first ID names the person; a second one would count twice
	}
}

// prune makes room for one more reason.
func (p *personAlerts) prune(now time.Time) {
	weakest, points := "", math.Inf(1)
	for rule, reason := range p.reasons {
		if now.Sub(reason.Last) > riskWindow {
			delete(p.reasons, rule)
		} else if value := reason.value(now); value < points {
			weakest, points = rule, value
		}
	}
	if len(p.reasons) >= riskReasons {
		delete(p.reasons, weakest)
	}
}

func (r *RiskReason) value(now time.Time) float64 {
	return riskPoints[r.severity] * math.Exp2(-max(0, now.Sub(r.Last)).Hours()/riskHalf.Hours())
}

// PeopleToReview returns the persons with the highest scores first.
func (r *PersonRisk) PeopleToReview(limit int) (people []PersonScore, total int, evicted int64) {
	now := time.Now().UTC()
	people = []PersonScore{}
	r.mu.Lock()
	for _, p := range r.people.Values() {
		s := PersonScore{Kind: p.kind, ID: p.id, Name: p.name, Admin: p.admin}
		for _, reason := range p.reasons {
			if now.Sub(reason.Last) <= riskWindow {
				s.Reasons = append(s.Reasons, *reason)
			}
		}
		people = append(people, s)
	}
	evicted = r.evicted
	r.mu.Unlock()

	closed := r.closed()
	for i := range people {
		people[i].judge(now, closed)
	}
	people = slices.DeleteFunc(people, func(s PersonScore) bool { return len(s.Reasons) == 0 })
	slices.SortFunc(people, func(a, b PersonScore) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	total = len(people)
	return people[:min(max(limit, 0), total)], total, evicted
}

// Look counts the persons with a high score.
func (r *PersonRisk) Look() (high int) {
	people, _, _ := r.PeopleToReview(riskPeople)
	for _, p := range people {
		if p.Level != "high" {
			break
		}
		high++
	}
	return high
}

func (s *PersonScore) judge(now time.Time, closed func(string) bool) {
	s.Reasons = slices.DeleteFunc(s.Reasons, func(r RiskReason) bool { return closed(r.AlertID) })
	slices.SortFunc(s.Reasons, func(a, b RiskReason) int {
		return cmp.Or(cmp.Compare(b.value(now), a.value(now)), b.Last.Compare(a.Last))
	})
	sum, share := 0.0, 1.0
	if s.Admin {
		share = 1.5
	}
	for i := range s.Reasons {
		points := s.Reasons[i].value(now) * share
		s.Reasons[i].Points = int(math.Round(points))
		sum += points
		share /= 2
	}
	s.Score = int(math.Round(min(sum, 100)))
	switch {
	case s.Score >= 60:
		s.Level = "high"
	case s.Score >= 30:
		s.Level = "medium"
	default:
		s.Level = "low"
	}
}
