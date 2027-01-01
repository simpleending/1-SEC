package aicontainment

// Rules of the role policy on argument values, calls per hour and sending after
// reading outside text.

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	maxPerHour       = 1000
	maxRoleArguments = 100 // for one tool
	maxPatternBytes  = 2000
	maxArgumentBytes = 64 << 10
	outsideTextKept  = 24 * time.Hour
)

// argRule limits one argument. An empty rule allows any value.
type argRule struct {
	Equals    []string `yaml:"equals"`
	Pattern   string   `yaml:"pattern"` // must match the whole value
	MaxLength int      `yaml:"max_length"`
	Hosts     []string `yaml:"hosts"`
	Paths     []string `yaml:"paths"`
	pattern   *regexp.Regexp
}

func (a *argRule) any() bool {
	return a == nil || len(a.Equals)+len(a.Hosts)+len(a.Paths)+a.MaxLength == 0 && a.Pattern == ""
}

func (s *roleSpec) has(wanted func(*toolScope) bool) bool {
	for _, scope := range s.Tools {
		if scope != nil && wanted(scope) {
			return true
		}
	}
	return false
}

func normalizeArguments(rules map[string]*argRule) error {
	if len(rules) > maxRoleArguments {
		return fmt.Errorf("limited to %d arguments", maxRoleArguments)
	}
	for name, rule := range rules {
		if err := policyLabel("argument", name); err != nil {
			return err
		}
		if rule.any() {
			continue
		}
		if len(rule.Equals) > maxRolePolicyScopes || rule.MaxLength < 0 || len(rule.Pattern) > maxPatternBytes {
			return fmt.Errorf("argument %s: limited to %d values and a pattern of %d bytes, and max_length must be positive", quoteLabel(name), maxRolePolicyScopes, maxPatternBytes)
		}
		if err := normalizeTargets(rule.Hosts, rule.Paths); err != nil {
			return fmt.Errorf("argument %s: %w", quoteLabel(name), err)
		}
		if rule.Pattern != "" {
			if _, err := regexp.Compile(rule.Pattern); err != nil { // first alone, so a loose bracket cannot open the frame
				return fmt.Errorf("argument %s: %w", quoteLabel(name), err)
			}
			rule.pattern = regexp.MustCompile(`\A(?:` + rule.Pattern + `)\z`)
		}
	}
	return nil
}

// judgeArguments returns why the call is refused, or "". It names the argument
// and never its value, which could be a secret.
func (s *toolScope) judgeArguments(call roleCall) string {
	if len(s.Arguments) == 0 {
		return ""
	}
	if call.arguments == nil {
		return "its arguments are limited, but the report holds none"
	}
	if len(call.arguments) > 1000 {
		return "it has too many arguments"
	}
	names := make([]string, 0, len(call.arguments))
	for name := range call.arguments {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		rule, listed := s.Arguments[name]
		if !listed {
			return "argument " + quoteLabel(name) + " is not in the rule"
		}
		if rule.any() {
			continue
		}
		if slices.Contains(call.shortened, name) {
			return "argument " + quoteLabel(name) + " is too long to check"
		}
		if !rule.allows(call.arguments[name]) {
			return "the value of argument " + quoteLabel(name) + " is not allowed"
		}
	}
	return ""
}

func (a *argRule) allows(value any) bool {
	if list, ok := value.([]any); ok {
		return len(list) <= 1000 && !slices.ContainsFunc(list, func(item any) bool {
			_, nested := item.([]any)
			return nested || !a.allows(item)
		})
	}
	text, ok := plainValue(value)
	if !ok || len(text) > maxArgumentBytes || !utf8.ValidString(text) {
		return false
	}
	return (len(a.Equals) == 0 || slices.Contains(a.Equals, text)) &&
		(a.MaxLength == 0 || utf8.RuneCountInString(text) <= a.MaxLength) &&
		(a.pattern == nil || a.pattern.MatchString(text)) &&
		(len(a.Hosts)+len(a.Paths) == 0 || targetAllowed(a.Hosts, a.Paths, text))
}

func plainValue(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case json.Number:
		return v.String(), true
	case int:
		return strconv.Itoa(v), true
	}
	return "", false
}

// reportedArguments finds the arguments of a call in a reported event.
func reportedArguments(event *core.SecurityEvent) map[string]any {
	for _, key := range []string{"arguments", "args", "tool_input", "input", "parameters"} {
		switch v := event.Details[key].(type) {
		case map[string]any:
			return v
		case string:
			if m, err := jsonObject(v); err == nil {
				return m
			}
		}
	}
	return nil
}

func jsonObject(text string) (map[string]any, error) {
	if len(text) > maxArgumentBytes {
		return nil, errors.New("too long")
	}
	var m map[string]any
	err := json.Unmarshal([]byte(text), &m)
	if err == nil && m == nil {
		err = errors.New("not an object")
	}
	return m, err
}

// roleUse remembers what the rules over several calls need. It starts empty
// with the engine.
type roleUse struct {
	mu      sync.Mutex
	calls   map[[2]string][]time.Time // agent and tool, both named in the policy
	outside *lru.Cache[[2]string, time.Time]
	now     func() time.Time // for tests
}

func (u *roleUse) reset() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls = map[[2]string][]time.Time{}
	u.outside, _ = lru.New[[2]string, time.Time](10000)
	u.now = time.Now
}

// count takes one place of the last hour, if one is free.
func (u *roleUse) count(call roleCall, limit int) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	key, now := [2]string{call.agent, call.tool}, u.now()
	times := u.calls[key]
	for len(times) > 0 && now.Sub(times[0]) >= time.Hour {
		times = times[1:]
	}
	free := len(times) < limit
	if free {
		times = append(slices.Clip(times), now)
	}
	u.calls[key] = times
	return free
}

func (u *roleUse) markOutside(call roleCall) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.outside.Add([2]string{call.agent, call.session}, u.now())
}

// readOutside: without a session ID, the last day of the agent counts.
func (u *roleUse) readOutside(call roleCall) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	at, read := u.outside.Get([2]string{call.agent, call.session})
	return read && u.now().Sub(at) < outsideTextKept
}
