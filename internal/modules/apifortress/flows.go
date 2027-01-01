package apifortress

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxFlowSteps  = 50
	maxFlowPeople = 50_000
)

// flowStep is one step of the owner's business that has a limit, or that may
// only follow another one: five sign-ups an hour, or pay after the basket.
type flowStep struct {
	name, method, after string
	path                []string // {x} stands for any one part, * at the end for all that follow
	person              bool     // count for each person instead of each address
	all                 bool     // count refused tries too
	max                 int
	window              time.Duration
	needed              bool // another step comes after this one
}

type flows struct {
	steps []*flowStep
	now   func() time.Time
	start time.Time

	mu      sync.Mutex
	done    map[string][]time.Time // step and who
	told    map[string]time.Time
	fullAt  time.Time // when the table last had no room
	unknown map[string]int64
}

func readFlows(settings map[string]any) (*flows, error) {
	raw, set := settings["flows"]
	if !set {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 || len(list) > maxFlowSteps {
		return nil, fmt.Errorf("flows must be a list of 1 to %d steps", maxFlowSteps)
	}
	f := &flows{now: time.Now, start: time.Now(), done: map[string][]time.Time{}, told: map[string]time.Time{}, unknown: map[string]int64{}}
	for i, entry := range list {
		step, err := readFlowStep(entry)
		if err != nil {
			return nil, fmt.Errorf("flows, entry %d: %w", i+1, err)
		}
		if f.step(step.name) != nil {
			return nil, fmt.Errorf("flows: two steps are named %q", step.name)
		}
		f.steps = append(f.steps, step)
	}
	for _, step := range f.steps {
		if step.after == "" {
			continue
		}
		before := f.step(step.after)
		if before == nil || before == step {
			return nil, fmt.Errorf("flows: step %q comes after %q, which is no other step of the list", step.name, step.after)
		}
		before.needed = true
	}
	return f, nil
}

func (f *flows) step(name string) *flowStep {
	for _, s := range f.steps {
		if s.name == name {
			return s
		}
	}
	return nil
}

func readFlowStep(entry any) (*flowStep, error) {
	fields, ok := entry.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("needs name, path and max or after")
	}
	text := map[string]string{}
	for name, value := range fields {
		switch name {
		case "name", "method", "path", "per", "count", "after":
			if text[name], ok = value.(string); !ok || strings.TrimSpace(text[name]) == "" {
				return nil, fmt.Errorf("%s must be text", name)
			}
		case "max", "window_minutes":
			if n, ok := core.PositiveSetting(fields, name); !ok || n != math.Trunc(n) || name == "window_minutes" && n > 1440 || n > 10_000 {
				return nil, fmt.Errorf("max must be a whole number from 1 to 10000, and window_minutes from 1 to 1440")
			}
		default:
			return nil, fmt.Errorf("%q is not known here; use name, method, path, per, max, window_minutes, count and after", core.PlainText(name, 60))
		}
	}
	s := &flowStep{name: core.PlainText(text["name"], 60), method: strings.ToUpper(text["method"]), after: core.PlainText(text["after"], 60), window: time.Hour}
	if s.method == "" {
		s.method = "POST"
	}
	if s.name == "" || !strings.HasPrefix(text["path"], "/") || strings.ContainsAny(text["path"], "?#") {
		return nil, fmt.Errorf("needs a name and a path such as /signup or /orders/{id}/pay")
	}
	s.path = strings.Split(strings.Trim(text["path"], "/"), "/")
	for i, part := range s.path {
		if strings.Contains(part, "*") && (part != "*" || i != len(s.path)-1 || i == 0) {
			return nil, fmt.Errorf("* may only stand alone at the end of a path, as in /cart/*")
		}
	}
	switch text["per"] {
	case "", "address":
	case "person":
		s.person = true
	default:
		return nil, fmt.Errorf("per must be address or person")
	}
	switch text["count"] {
	case "", "success":
	case "all":
		s.all = true
	default:
		return nil, fmt.Errorf("count must be success or all")
	}
	if n, ok := core.PositiveSetting(fields, "max"); ok {
		s.max = int(n)
	}
	if n, ok := core.PositiveSetting(fields, "window_minutes"); ok {
		s.window = time.Duration(n) * time.Minute
	}
	return s, nil
}

func (s *flowStep) fits(method string, parts []string) bool {
	if method != s.method {
		return false
	}
	for i, want := range s.path {
		if want == "*" {
			return len(parts) > i
		}
		if i >= len(parts) || !strings.EqualFold(parts[i], want) && (!strings.HasPrefix(want, "{") || !strings.HasSuffix(want, "}") || parts[i] == "") {
			return false
		}
	}
	return len(parts) == len(s.path)
}

// add remembers that somebody did a step, and gives how often within the window.
// 0 means that the table has no room for a new person.
func (f *flows) add(key string, window time.Duration, keep int, now time.Time) int {
	times := f.done[key]
	if times == nil && len(f.done) >= maxFlowPeople {
		for other, seen := range f.done {
			if now.Sub(seen[len(seen)-1]) > 24*time.Hour {
				delete(f.done, other)
			}
		}
		if len(f.done) >= maxFlowPeople {
			f.fullAt = now
			return 0
		}
	}
	times = slices.DeleteFunc(times, func(at time.Time) bool { return now.Sub(at) >= window })
	times = append(times, now)
	if len(times) > keep {
		times = times[len(times)-keep:]
	}
	f.done[key] = times
	return len(times)
}

func (f *flows) tell(key string, window time.Duration, now time.Time) bool {
	if at, ok := f.told[key]; ok && now.Sub(at) < window {
		return false
	}
	if len(f.told) >= maxFlowPeople {
		clear(f.told)
	}
	f.told[key] = now
	return true
}

// flowFinding is a broken rule of the owner.
type flowFinding struct {
	alertType, title, text string
}

// see looks at one request. person is "" when nobody knows who sent it.
func (f *flows) see(method, path, address, person string, status int) (found []flowFinding) {
	parts := strings.Split(strings.Trim(plainPath(path), "/"), "/")
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.steps {
		if !s.fits(method, parts) {
			continue
		}
		if status == 0 && !s.all {
			f.unknown["status"]++
			continue
		}
		success := status >= 200 && status < 400
		if !success && !s.all {
			continue
		}
		if s.max > 0 {
			who, label := address, "address "+address
			if s.person {
				who, label = person, "person "+core.PlainText(person, 100)
			}
			if who == "" {
				f.unknown["who"]++
			} else if n := f.add("max\n"+s.name+"\n"+who, s.window, s.max+1, now); n == 0 {
				f.unknown["full"]++
			} else if n > s.max && f.tell("max\n"+s.name+"\n"+who, s.window, now) {
				found = append(found, flowFinding{"flow_limit", "Business Step Used Too Often",
					fmt.Sprintf("The %s did the step %q more than %d times within %s. That is the limit you set. A program may be behind it. This is reported once in that time.", label, s.name, s.max, span(s.window))})
			}
		}
		// Who shares an address also shares its steps, so the order counts only for
		// a person or a session.
		if s.needed && person != "" && success {
			window := 24 * time.Hour
			if f.add("did\n"+s.name+"\n"+person, window, 1, now) == 0 {
				f.unknown["full"]++
			}
		}
		if s.after == "" || !success {
			continue
		}
		switch times := f.done["did\n"+s.after+"\n"+person]; {
		case person == "":
			f.unknown["who"]++
		case len(times) > 0 && now.Sub(times[len(times)-1]) < s.window:
		case now.Sub(f.start) < s.window: // the earlier step may lie before the start of 1-SEC
			f.unknown["start"]++
		case !f.fullAt.IsZero() && now.Sub(f.fullAt) < s.window:
			f.unknown["full"]++
		case f.tell("after\n"+s.name+"\n"+person, s.window, now):
			found = append(found, flowFinding{"flow_skipped", "Business Step Without The One Before",
				fmt.Sprintf("Person %s did the step %q from %s, and the step %q did not happen in the %s before. Look whether the application itself checks the order.", core.PlainText(person, 100), s.name, address, s.after, span(s.window))})
		}
	}
	return found
}

func span(d time.Duration) string {
	if d%time.Hour == 0 && d > time.Hour {
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return fmt.Sprintf("%d minutes", d/time.Minute)
}

// status says how many requests could not be judged, and why.
func (f *flows) status() any {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return map[string]any{"steps": len(f.steps), "people_remembered": len(f.done),
		"not_judged": map[string]int64{"no_status": f.unknown["status"], "sender_unknown": f.unknown["who"], "table_full": f.unknown["full"], "soon_after_start": f.unknown["start"]}}
}

func (f *Fortress) checkFlows(event *core.SecurityEvent, method, path string, status int) {
	if f.flows == nil || path == "" {
		return
	}
	address := ""
	if event.SourceIP != "" {
		address = core.AddressKey(event.SourceIP)
	}
	person := ""
	for _, key := range []string{"user_id", "session_id"} {
		if value := strings.TrimSpace(getStringDetail(event, key)); person == "" && !nobody.MatchString(value) {
			person = truncateStr(value, 200)
		}
	}
	for _, found := range f.flows.see(method, path, address, person, status) {
		f.raiseAlert(event, core.SeverityMedium, found.title, found.text, found.alertType)
	}
}
