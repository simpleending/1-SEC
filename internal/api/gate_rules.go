package api

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	blockedAge    = 2 * time.Second
	maxCounted    = 50000
	maxTold       = 10000
	tellAgain     = 10 * time.Minute
	limitExceeded = "web_request_limit"
)

// doorRules refuses by address, by number of requests and by the owner's own
// rules. None of them needs a search.
type doorRules struct {
	mu        sync.Mutex
	own       *core.AddressSet
	blocked   *core.AddressSet
	read      time.Time              // when blocked was read
	places    *core.AddressCountries // nil: no entry asks for a country
	visits    map[string]*visits
	told      map[string]told
	visitsCut time.Time // when old entries were last thrown away
	toldCut   time.Time
}

type visits struct {
	count int
	until time.Time
}

// told is the event that stands for all refusals of one visitor for one reason.
type told struct {
	number string
	until  time.Time
}

// ruled says why a request is refused without a search.
type ruled struct {
	key, text string
	limit     *core.WebDoorLimit
	person    string // what stands for a signed-in person, such as "cookie sid"; never its value
	count     *atomic.Int64
	check     bool // the visitor gets the human check in place of a refusal
}

// rule is nil when none of the owner's rules refuses the request.
func (d *door) rule(event *core.SecurityEvent) *ruled {
	who := core.AddressKey(event.SourceIP)
	if d.refusesAddress(event.SourceIP) {
		return &ruled{key: "address " + who, text: "the address is blocked", count: &d.byAddress}
	}
	country := ""
	if d.rules.places != nil && !d.enforcement.Allows(event.SourceIP) {
		country = d.rules.places.Country(event.SourceIP)
	}
	for i, deny := range d.cfg.Deny {
		if deny.Fits(event, country) {
			return &ruled{key: "deny " + strconv.Itoa(i) + " " + who, text: fmt.Sprintf("entry %d of web_door.deny", i+1), count: &d.byRule}
		}
	}
	var over *ruled
	reached := func(i int, who, person string) {
		// Each limit counts, also when another one is reached.
		limit := &d.cfg.Limits[i]
		if key := "limit " + strconv.Itoa(i) + " " + who; d.tooMany(event, limit, key) && over == nil {
			over = &ruled{key: key, limit: limit, person: person, count: &d.byLimit, text: fmt.Sprintf("more than %d requests in %s", limit.Requests, limit.Per)}
		}
	}
	values := make([]string, len(d.cfg.Limits))
	places := make([]string, len(d.cfg.Limits))
	for i := range d.cfg.Limits {
		if values[i], places[i] = d.cfg.Limits[i].Person(event); places[i] == "" {
			reached(i, who, "")
		}
	}
	for i, value := range values {
		// An address over its own limit may be inventing names, which would fill the table.
		if places[i] != "" && value != "" && over == nil {
			reached(i, d.personKey(value), places[i])
		}
	}
	return over
}

// personKey stands for a session or a name. The key is new at each start, so
// nobody can work out the value later.
func (d *door) personKey(value string) string {
	mac := hmac.New(sha256.New, d.checkKey)
	_, _ = mac.Write([]byte("person\n" + value))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (d *door) refusesAddress(ip string) bool {
	if ip == "" || len(d.cfg.RefuseAddresses) == 0 {
		return false
	}
	r := d.rules
	r.mu.Lock()
	if now := time.Now(); d.blockedNow != nil && now.Sub(r.read) > blockedAge {
		r.read = now
		if list, err := d.blockedNow(); err == nil {
			r.blocked = core.ReadAddressSet(list)
		} else { // the last list stays
			d.note("web_door.refuse_addresses: " + err.Error())
		}
	}
	blocked := r.blocked
	r.mu.Unlock()
	return (r.own.Has(ip) || blocked.Has(ip)) && !d.enforcement.Allows(ip)
}

// tooMany counts a request. The time begins with the first request of a visitor.
func (d *door) tooMany(event *core.SecurityEvent, limit *core.WebDoorLimit, key string) bool {
	if event.SourceIP == "" && limit.ByAddress() { // these are many visitors
		return false
	}
	covers := false
	for _, page := range core.PagesOf(event) {
		covers = covers || limit.Covers(page)
	}
	if !covers {
		return false
	}
	r, now := d.rules, time.Now()
	r.mu.Lock()
	v := r.visits[key]
	if v == nil && len(r.visits) >= maxCounted && now.Sub(r.visitsCut) > time.Second {
		r.visitsCut = now
		for other, old := range r.visits {
			if now.After(old.until) {
				delete(r.visits, other)
			}
		}
	}
	if v == nil && len(r.visits) >= maxCounted {
		r.mu.Unlock()
		d.uncounted.Add(1)
		return false
	}
	if v == nil || now.After(v.until) {
		v = &visits{until: now.Add(limit.Window())}
		r.visits[key] = v
	}
	v.count++
	over := v.count > limit.Requests
	r.mu.Unlock()
	return over && !d.enforcement.Allows(event.SourceIP)
}

// tell stores one event for a visitor and a reason, and gives its number, so that
// each refused visitor has a number that can be found.
func (d *door) tell(event *core.SecurityEvent, hit *ruled, number string, refused bool) string {
	again := tellAgain
	if hit.limit != nil {
		again = max(again, hit.limit.Window())
	}
	r, now := d.rules, time.Now()
	r.mu.Lock()
	if old, ok := r.told[hit.key]; ok && now.Before(old.until) {
		r.mu.Unlock()
		return old.number
	}
	if len(r.told) >= maxTold && now.Sub(r.toldCut) > time.Second {
		r.toldCut = now
		for key, old := range r.told {
			if now.After(old.until) {
				delete(r.told, key)
			}
		}
	}
	if len(r.told) >= maxTold {
		r.mu.Unlock()
		d.lost.Add(1)
		return number
	}
	r.told[hit.key] = told{number, now.Add(again)}
	r.mu.Unlock()

	path := core.DetailText(event, "path")
	page := core.HideSecretsInAddress(path[:min(len(path), 2<<10)], func(string) bool { return false })
	mark, what, status := "reported", "would have refused, without enforcement.dry_run,", 0
	if refused {
		mark, what, status = "refused", "refused", 403
	}
	out := core.NewSecurityEvent("web_door", "web_door_refused", core.SeverityInfo, fmt.Sprintf("The web door %s a request: %s. More requests like this get the same number", what, hit.text))
	out.Source, out.SourceIP, out.RequestID = core.WebDoorSource, event.SourceIP, number
	out.Details = map[string]any{"method": event.Details["method"], "path": page, "host": event.Details["host"], "reason": hit.text, core.WebDoorMark: mark}
	if status != 0 {
		out.Details["status_code"] = status
	}
	if hit.limit != nil {
		out.Type, out.Severity = limitExceeded, core.SeverityMedium
	}
	if hit.person != "" {
		out.Details["counted_by"] = hit.person
		out.ObservationOnly = true // other people may share the address
	}
	d.work.Go(func() {
		d.store(out)
		if hit.limit == nil || d.alert == nil {
			return
		}
		who := event.SourceIP
		advice := []string{"If these are attempts to sign in, look for accounts that were opened from this address", "If many people share this address, raise requests in web_door.limits or add the address to enforcement.global_allow_list"}
		if hit.person != "" {
			who = "One signed-in person (counted by the " + hit.person + "), last seen at " + cmp.Or(event.SourceIP, "an unknown address") + ","
			advice = []string{"Find the person in the log of your application by the time and the address, and ask whether a program uses the account", "If that is normal for your application, raise requests in web_door.limits"}
		}
		text := fmt.Sprintf("%s sent more than %d requests in %s to %s. ", who, hit.limit.Requests, hit.limit.Per, hit.limit.Path)
		if refused {
			text += "The web door refuses more of them until this time is over."
		} else {
			text += "The web door only reports it, because enforcement.dry_run is true."
		}
		alert := core.NewAlert(out, "Too Many Requests From One Visitor", text)
		alert.Mitigations = advice
		d.alert(alert)
	})
	return number
}

func newDoorRules(cfg core.WebDoorConfig) *doorRules {
	return &doorRules{own: core.ReadAddressSet(cfg.RefuseAddresses), visits: map[string]*visits{}, told: map[string]told{}}
}
