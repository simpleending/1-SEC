package api

import (
	"context"
	"encoding/json"
	"hash/maphash"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	shortAsk    = 8 << 10 // address line, head lines and body together
	doorReport  = 150 << 10
	maxFindings = 100
)

// search is the look at one request. It cannot be stopped in the middle, so the
// door answers with what is found so far, and the rest is reported afterwards.
type search struct {
	mu      sync.Mutex
	found   []core.WebFinding
	problem string
	done    chan struct{}
	answer  chan doorAnswer
}

// doorAnswer is what the web server was told.
type doorAnswer struct {
	number, problem string
	seen            int  // findings at that moment
	wanted, refused bool // they differ while dry_run is on
}

func (s *search) add(f core.WebFinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.found) < maxFindings && !slices.Contains(s.found, f) {
		s.found = append(s.found, f)
	}
}

func (s *search) unsure(problem string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.problem = problem
}

func (s *search) wait(ctx context.Context, limit time.Duration) ([]core.WebFinding, string) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	late := "no complete answer within web_door.time_limit_ms"
	select {
	case <-s.done:
		late = ""
	case <-timer.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if late != "" {
		return slices.Clone(s.found), late
	}
	return slices.Clone(s.found), s.problem
}

// search starts the look at a request and reports what it finds.
func (d *door) search(event *core.SecurityEvent) *search {
	s := &search{done: make(chan struct{}), answer: make(chan doorAnswer, 1)}
	judges := d.judges // read here: a slow search goes on after the answer
	d.work.Go(func() {
		d.look(s, judges, event)
		close(s.done)
		a := <-s.answer
		if len(s.found) > 0 {
			d.hideSecrets(event, judges)
		}
		d.report(event, s.found, a)
	})
	return s
}

// look checks a large request twice: the address line at once, and all of it in
// a second line, where large requests wait only for each other.
func (d *door) look(s *search, judges []core.WebJudge, event *core.SecurityEvent) {
	line := len(core.DetailText(event, "path")) + len(core.DetailText(event, "query"))
	all := line + len(core.DetailText(event, "body")) + len(core.DetailText(event, besideBody))
	core.VisitHTTPHeaders(event.Details["headers"], func(name, value string) { all += len(name) + len(value) })
	who := core.AddressKey(event.SourceIP)
	const full = "one visitor, or all together, sent more than the web door can check"
	if line <= shortAsk {
		first := event
		if all > shortAsk {
			first = &core.SecurityEvent{Type: event.Type, Source: event.Source, SourceIP: event.SourceIP, Details: map[string]any{"headers_truncated": true, "body_truncated": true}}
			for _, name := range []string{"method", "path", "query", "host"} {
				first.Details[name] = event.Details[name]
			}
		}
		partly := false
		if !d.short.do(who, min(all, shortAsk), func() { partly = d.ask(s, judges, first) }) {
			d.unchecked.Add(1)
			s.unsure(full)
			return
		}
		if all <= shortAsk {
			if partly {
				s.unsure("a request was too odd to read completely")
			}
			return
		}
	}
	partly := false
	if !d.long.do(who, all, func() { partly = d.ask(s, judges, event) }) {
		d.unchecked.Add(1)
		s.unsure(full)
	} else if partly {
		s.unsure("a request was too long or too odd to read completely")
	}
}

func (d *door) ask(s *search, judges []core.WebJudge, event *core.SecurityEvent) (partly bool) {
	defer func() {
		if broken := recover(); broken != nil {
			partly = true
			d.logger.Error().Interface("error", broken).Msg("web door check broke; please report this")
		}
	}()
	for _, j := range judges {
		partly = j.JudgeWeb(event, s.add) || partly
	}
	return partly
}

// report writes the event from which the modules raise their alert.
func (d *door) report(event *core.SecurityEvent, found []core.WebFinding, a doorAnswer) {
	event.RequestID = a.number
	path := core.DetailText(event, "path")
	mark := "reported"
	switch {
	case a.refused:
		mark = "refused"
	case len(found) == 0:
		return
	case !a.wanted && (a.seen == 0 || d.refuses(core.PagesOf(event), found)):
		mark = "late"
	}
	if len(found) == 0 { // refused, because it is unsure
		// Somebody may come with the number of this refusal. What the request held
		// was not understood, so it is not kept.
		event.Type, event.Summary = "web_door_unsure", "The web door refused a request that it could not check completely"
		event.Severity, event.UserAgent = core.SeverityLow, ""
		event.Details = map[string]any{"method": event.Details["method"], "path": core.HideSecretsInAddress(path[:min(len(path), 2<<10)], func(string) bool { return false }), "host": event.Details["host"]}
	} else {
		event.Details[core.WebDoorFound] = found
	}
	event.Details[core.WebDoorMark] = mark
	if a.problem != "" {
		event.Details["web_door_unsure"] = a.problem
	}
	if a.refused {
		event.Details["status_code"] = http.StatusForbidden
	}
	if !a.refused && d.again(event) {
		return
	}
	core.CutLongDetails(event, doorReport)
	if !a.refused {
		d.reported.Add(1)
	}
	if mark == "late" {
		d.late.Add(1)
	}
	d.store(event)
}

func (d *door) store(event *core.SecurityEvent) {
	select {
	case d.writers <- struct{}{}:
		defer func() { <-d.writers }()
	default:
		d.lost.Add(1)
		d.note("reports wait for the event store and some were lost")
		return
	}
	if err := core.PublishShortened(d.publish, event); err != nil {
		d.lost.Add(1)
		d.logger.Error().Err(err).Msg("failed to publish a request of the web door")
	}
}

// again is true when the very same request was reported a second ago. nginx asks
// twice about one request when it passes it on to index.php inside itself.
func (d *door) again(event *core.SecurityEvent) bool {
	text, err := json.Marshal([]any{event.SourceIP, event.Details})
	if err != nil {
		return false
	}
	key, now := maphash.Bytes(d.seed, text), time.Now()
	d.recentLock.Lock()
	defer d.recentLock.Unlock()
	if now.Sub(d.recent[key]) < time.Second {
		return true
	}
	if len(d.recent) >= 1000 {
		clear(d.recent)
	}
	d.recent[key] = now
	return false
}

// hideSecrets keeps what opens an account out of the event. Only a cookie or a
// value that holds an attack itself stays.
func (d *door) hideSecrets(event *core.SecurityEvent, judges []core.WebJudge) {
	delete(event.Details, besideBody)
	headers := event.Details["headers"].(map[string]any)
	path, query, body := core.DetailText(event, "path"), core.DetailText(event, "query"), core.DetailText(event, "body")
	hide := func(attack func(details map[string]any) bool) {
		keep := func(value string) bool {
			if strings.HasPrefix(value, `"`) {
				return attack(map[string]any{"body": value, "content_type": "application/json"})
			}
			return attack(map[string]any{"query": value})
		}
		event.Details["path"] = core.HideSecretsInAddress(path, keep)
		event.Details["query"] = strings.TrimPrefix(core.HideSecretsInAddress("?"+query, keep), "?")
		if body != "" {
			event.Details["body"] = core.HideSecretValues(body, core.DetailText(event, "content_type"), keep)
		}
		for name, value := range headers {
			var lines []any
			list, several := value.([]any)
			if !several {
				list = []any{value}
			}
			if name == "Cookie" {
				for _, line := range list {
					for pair := range strings.SplitSeq(line.(string), ";") {
						if attack(map[string]any{"headers": map[string]any{"Cookie": pair}}) {
							lines = append(lines, strings.TrimSpace(pair))
						}
					}
				}
			} else if !core.SecretHeader(name) {
				for _, line := range list { // the page before this one may have had a key in its address
					lines = append(lines, core.HideSecretsInAddress(line.(string), keep))
				}
			}
			switch {
			case len(lines) == 0:
				headers[name] = "REDACTED"
			case len(lines) == 1:
				headers[name] = lines[0]
			default:
				headers[name] = lines
			}
		}
	}
	tries := 100
	if !d.long.do(core.AddressKey(event.SourceIP), len(path)+len(query)+len(body), func() {
		hide(func(details map[string]any) bool {
			if tries--; tries < 0 {
				return false
			}
			s := &search{}
			details["path"] = "/"
			d.ask(s, judges, &core.SecurityEvent{Type: "http_request", Details: details})
			// A signed token is a finding of its own kind, and the very thing to hide.
			return slices.ContainsFunc(s.found, func(f core.WebFinding) bool { return f.Field != "" && f.Group != "canary" })
		})
	}) {
		hide(func(map[string]any) bool { return false })
	}
}

// lanes share the work of the door out. Who used the least time in the last
// minute comes first, so a few busy visitors do not take the turn of the others.
type lanes struct {
	workers, each int // searches at the same time: of all, and of one visitor

	mu           sync.Mutex
	of           map[string]*lane
	waiting      []*turn
	running      int
	count, bytes int
	used         map[string]time.Duration
	usedSince    time.Time
}

type lane struct {
	count, bytes, running, each int
	used                        time.Duration
}

type turn struct {
	lane  *lane
	start chan struct{}
}

func newLanes(workers, each int) *lanes {
	return &lanes{workers: workers, each: each, of: map[string]*lane{}, used: map[string]time.Duration{}}
}

// do waits for a turn. It is false when too much waits already.
func (l *lanes) do(who string, size int, work func()) bool {
	l.mu.Lock()
	one := l.of[who]
	if one == nil {
		one = &lane{each: l.each, used: l.used[who]}
		if who == "" { // nobody knows who it is, so these are many visitors
			one.each = l.workers
		}
	}
	if who != "" && (one.count >= 256 || one.bytes+size > 2<<20) || l.count >= 4096 || l.bytes+size > 64<<20 {
		l.mu.Unlock()
		return false
	}
	add := func(n, size int) {
		one.count, one.bytes, l.count, l.bytes = one.count+n, one.bytes+size, l.count+n, l.bytes+size
	}
	add(1, size)
	l.of[who] = one
	t := &turn{one, make(chan struct{})}
	l.waiting = append(l.waiting, t)
	l.next()
	l.mu.Unlock()
	<-t.start
	began := time.Now()
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if now := time.Now(); now.Sub(l.usedSince) > time.Minute || len(l.used) >= 10000 {
			clear(l.used)
			for _, other := range l.of {
				other.used = 0
			}
			l.usedSince = now
		}
		if who != "" {
			one.used += time.Since(began)
			l.used[who] = one.used
		}
		one.running--
		l.running--
		if add(-1, -size); one.count == 0 {
			delete(l.of, who)
		}
		l.next()
	}()
	work()
	return true
}

// next starts the turns for which there is room. A few milliseconds make no
// difference between visitors: then the first who came is the first who goes.
func (l *lanes) next() {
	for l.running < l.workers {
		best := -1
		for i, t := range l.waiting {
			if t.lane.running < t.lane.each && (best < 0 || t.lane.used/(10*time.Millisecond) < l.waiting[best].lane.used/(10*time.Millisecond)) {
				best = i
			}
		}
		if best < 0 {
			return
		}
		t := l.waiting[best]
		l.waiting = slices.Delete(l.waiting, best, best+1)
		t.lane.running++
		l.running++
		close(t.start)
	}
}
