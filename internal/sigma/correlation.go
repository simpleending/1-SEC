package sigma

import (
	"errors"
	"fmt"
	"hash/maphash"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxGroups    = 10000 // per rule; a full table forgets the oldest group
	maxPerGroup  = 10000
	maxSightings = 200000 // per rule, over all groups
	maxTimespan  = 24 * time.Hour
	groupDivider = "\x00"
)

// correlation counts events that fit other rules within a time.
type correlation struct {
	Type      string         `yaml:"type"`
	Rules     any            `yaml:"rules"`
	GroupBy   []string       `yaml:"group-by"`
	Timespan  string         `yaml:"timespan"`
	Generate  bool           `yaml:"generate"`
	Condition map[string]any `yaml:"condition"`
	Aliases   any            `yaml:"aliases"`
}

type loadedCorrelation struct {
	file string
	doc  document
}

type linkedRule struct {
	rule     *Rule
	uses     []*Rule
	groupBy  []string
	distinct string // counts different values of this field; empty counts events
	span     time.Duration
	how      string
	limit    float64
	shows    bool // the base rules alert too

	mu     sync.Mutex
	groups map[uint64]*group
	oldest []uint64
	total  int // sightings in all groups
}

type group struct {
	seen  []sighting
	quiet time.Time
}

type sighting struct {
	at    time.Time
	value uint64
}

// Long names and values are kept as numbers, because an attacker chooses them.
var seed = maphash.MakeSeed()

var timespan = regexp.MustCompile(`^(\d{1,6})([smhd])$`)

func (s *Set) addCorrelation(c loadedCorrelation) error {
	rule, err := describe(c.file, c.doc)
	if err != nil {
		return err
	}
	k := c.doc.Correlation
	r := &linkedRule{rule: rule, groupBy: k.GroupBy, shows: k.Generate, groups: map[uint64]*group{}}
	switch {
	case k.Type != "event_count" && k.Type != "value_count":
		return fmt.Errorf("correlation type %q is not supported; event_count and value_count are", k.Type)
	case k.Aliases != nil:
		return errors.New("correlation aliases are not supported")
	}
	names, isList := k.Rules.([]any)
	if !isList {
		names = []any{k.Rules}
	}
	for _, name := range names {
		used := s.byID[fmt.Sprint(name)]
		if used == nil {
			return fmt.Errorf("uses the unknown rule %q", fmt.Sprint(name))
		}
		r.uses = append(r.uses, used)
	}
	m := timespan.FindStringSubmatch(k.Timespan)
	if m == nil {
		return fmt.Errorf("timespan %q is not like 30s, 5m, 2h or 1d", k.Timespan)
	}
	n, _ := strconv.Atoi(m[1])
	r.span = time.Duration(n) * map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
	if r.span <= 0 || r.span > maxTimespan {
		return errors.New("timespan must be between a second and a day")
	}
	for key, value := range k.Condition {
		if key == "field" {
			r.distinct = asText(value)
			continue
		}
		if r.how != "" || !slices.Contains([]string{"gt", "gte", "eq"}, key) {
			return errors.New("condition needs exactly one of gt, gte and eq")
		}
		r.how = key
		if r.limit, err = strconv.ParseFloat(asText(value), 64); err != nil || r.limit < 1 || r.limit > maxPerGroup-1 {
			return fmt.Errorf("the count must be between 1 and %d", maxPerGroup-1)
		}
	}
	if r.how == "" || (k.Type == "value_count") != (r.distinct != "") {
		return errors.New("condition needs a count, and value_count also needs a field")
	}
	if len(s.rules)+len(s.linked) >= maxRules {
		return fmt.Errorf("more than %d rules", maxRules)
	}
	s.linked = append(s.linked, r)
	return nil
}

// hidden reports a rule that only feeds a correlation.
func (s *Set) hidden(rule *Rule) bool {
	used := false
	for _, c := range s.linked {
		if slices.Contains(c.uses, rule) {
			if c.shows {
				return false
			}
			used = true
		}
	}
	return used
}

func (c *linkedRule) forgetOldest() {
	c.total -= len(c.groups[c.oldest[0]].seen)
	delete(c.groups, c.oldest[0])
	c.oldest = c.oldest[1:]
}

func (c *linkedRule) observe(event *Event, matched []*Rule, at time.Time) bool {
	if !slices.ContainsFunc(c.uses, func(r *Rule) bool { return slices.Contains(matched, r) }) {
		return false
	}
	first := func(name string) string {
		if values := event.values(name); len(values) > 0 {
			return asText(values[0])
		}
		return ""
	}
	var parts []string
	for _, name := range c.groupBy {
		value := first(name)
		if value == "" {
			return false // an event without the field belongs to no group
		}
		parts = append(parts, value)
	}
	var value uint64
	if c.distinct != "" {
		text := first(c.distinct)
		if text == "" {
			return false
		}
		value = maphash.String(seed, text)
	}
	key := maphash.String(seed, strings.Join(parts, groupDivider))
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.groups[key]
	if g == nil {
		if len(c.oldest) >= maxGroups {
			c.forgetOldest()
		}
		g = &group{}
		c.groups[key] = g
		c.oldest = append(c.oldest, key)
	}
	c.total -= len(g.seen)
	g.seen = slices.DeleteFunc(g.seen, func(s sighting) bool {
		return at.Sub(s.at) > c.span || (c.distinct != "" && s.value == value)
	})
	// One more than the limit is enough to know that it was passed.
	if g.seen = append(g.seen, sighting{at, value}); len(g.seen) > int(c.limit)+1 {
		g.seen = slices.Delete(g.seen, 0, 1)
	}
	c.total += len(g.seen)
	for c.total > maxSightings && c.oldest[0] != key {
		c.forgetOldest()
	}
	if at.Before(g.quiet) || !compare(float64(len(g.seen)), c.how, c.limit) {
		return false
	}
	g.quiet = at.Add(c.span) // one alert for each group and timespan
	return true
}
