package core

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxWebExceptions    = 200
	maxWebExceptionLife = 366 * 24 * time.Hour
)

// WebExceptions keep named web rules quiet for one path, and where that makes
// sense for one parameter. The owner writes them in the settings of a module,
// each with a reason and an end date. What they covered is counted.
type WebExceptions struct {
	list []*webException
	now  func() time.Time
}

type webException struct {
	path, parameter, reason string
	prefix                  bool // the path ended in /*
	rules                   []string
	until                   time.Time

	mu      sync.Mutex
	hits    int64
	lastHit time.Time
}

// WebExceptionStatus is what an owner sees of one exception.
type WebExceptionStatus struct {
	Path      string     `json:"path"`
	Parameter string     `json:"parameter,omitempty"`
	Rules     []string   `json:"rules"`
	Reason    string     `json:"reason"`
	Until     string     `json:"until"`
	State     string     `json:"state"` // active or expired
	Hits      int64      `json:"hits"`  // findings that this exception kept quiet since start
	LastHit   *time.Time `json:"last_hit,omitempty"`
}

// ReadWebExceptions reads the list under settings.exceptions. rules are the
// names and groups that may stand there. A mistake stops the start: a hole or a
// flood that nobody meant is worse.
func ReadWebExceptions(settings map[string]any, rules []string, parameters bool) (*WebExceptions, error) {
	x := &WebExceptions{now: time.Now}
	raw, set := settings["exceptions"]
	if !set {
		return x, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > maxWebExceptions {
		return nil, fmt.Errorf("exceptions must be a list of at most %d entries", maxWebExceptions)
	}
	for i, entry := range list {
		e, err := readWebException(entry, rules, parameters)
		if err != nil {
			return nil, fmt.Errorf("exceptions, entry %d: %w", i+1, err)
		}
		x.list = append(x.list, e)
	}
	return x, nil
}

func readWebException(entry any, known []string, parameters bool) (*webException, error) {
	fields, ok := entry.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("needs path, rules, until and reason")
	}
	text := func(name string) (string, error) {
		raw, set := fields[name]
		if !set {
			return "", nil
		}
		value, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("%s must be text in quotes", name)
		}
		return strings.TrimSpace(value), nil
	}
	allowed := []string{"path", "rules", "until", "reason"}
	if parameters {
		allowed = append(allowed, "parameter")
	}
	for name := range fields {
		if !slices.Contains(allowed, name) {
			return nil, fmt.Errorf("%q is not known here; use %s", PlainText(name, 60), strings.Join(allowed, ", "))
		}
	}
	e := &webException{}
	var err error
	if e.path, err = text("path"); err != nil {
		return nil, err
	}
	if rest, ok := strings.CutSuffix(e.path, "/*"); ok {
		e.path, e.prefix = rest, true
	}
	if !strings.HasPrefix(e.path, "/") || strings.ContainsAny(e.path, "*?#;\\%") || e.path != path.Clean(e.path) && e.path != path.Clean(e.path)+"/" {
		return nil, fmt.Errorf("path must be one page such as /posts/new, or a folder such as /posts/*, never everything")
	}
	if e.parameter, err = text("parameter"); err != nil {
		return nil, err
	}
	if parameters && e.parameter == "" {
		return nil, fmt.Errorf("parameter is missing: name the one field that may hold such text")
	}
	if e.reason, err = text("reason"); err != nil {
		return nil, err
	}
	if len(e.reason) < 3 || len(e.reason) > 500 {
		return nil, fmt.Errorf("reason must say in a few words why this is harmless")
	}
	if e.rules, err = TextListSetting(fields, "rules"); err != nil {
		return nil, err
	}
	if len(e.rules) == 0 {
		return nil, fmt.Errorf("rules is missing: name the rules or groups that the alert showed")
	}
	for _, rule := range e.rules {
		if !slices.Contains(known, rule) {
			return nil, fmt.Errorf("there is no rule or group %q", PlainText(rule, 60))
		}
	}
	switch until := fields["until"].(type) { // YAML reads 2027-03-01 as a date
	case time.Time:
		e.until = until
	case string:
		if e.until, err = time.Parse("2006-01-02", strings.TrimSpace(until)); err != nil {
			return nil, fmt.Errorf("until must be a date such as 2027-03-01")
		}
	default:
		return nil, fmt.Errorf("until is missing: every exception needs an end date such as 2027-03-01")
	}
	e.until = e.until.Add(24 * time.Hour) // the day itself still counts
	if time.Until(e.until) > maxWebExceptionLife+24*time.Hour {
		return nil, fmt.Errorf("until must be within a year; look again at that time")
	}
	return e, nil
}

// PlainWebPath gives the page that a request names, or false when the address is
// written in a way that two programs may read differently. An exception must not
// open another page that way.
func PlainWebPath(raw string) (string, bool) {
	if at := strings.Index(raw, "://"); at > 0 && at < 8 {
		_, rest, _ := strings.Cut(raw[at+3:], "/")
		raw = "/" + rest
	}
	raw, _, _ = strings.Cut(raw, "?")
	raw, _, _ = strings.Cut(raw, "#")
	plain, err := url.PathUnescape(raw)
	if err != nil || !strings.HasPrefix(plain, "/") || strings.ContainsAny(plain, "\\;%\x00\r\n") {
		return "", false
	}
	if clean := path.Clean(plain); plain != clean && plain != clean+"/" || strings.Count(raw, "/") != strings.Count(plain, "/") {
		return "", false
	}
	return plain, true
}

// For gives the exceptions in force for the page of a request.
func (x *WebExceptions) For(rawPath string) (found []*WebException) {
	if x == nil || len(x.list) == 0 {
		return nil
	}
	page, ok := PlainWebPath(rawPath)
	if !ok {
		return nil
	}
	now := x.now()
	for _, e := range x.list {
		if now.Before(e.until) && (page == e.path || e.prefix && strings.HasPrefix(page, e.path+"/")) {
			found = append(found, &WebException{e})
		}
	}
	return found
}

// WebException is one exception that fits the page of a request.
type WebException struct{ e *webException }

func (w *WebException) Parameter() string { return w.e.parameter }

// Covers tells whether the exception names the rule. A critical finding needs
// the exact name of its rule; the name of the group is not enough.
func (w *WebException) Covers(rule, group string, severity Severity) bool {
	return slices.Contains(w.e.rules, rule) || severity < SeverityCritical && group != "" && slices.Contains(w.e.rules, group)
}

// Hit counts one finding that stays quiet.
func (w *WebException) Hit() {
	w.e.mu.Lock()
	defer w.e.mu.Unlock()
	w.e.hits++
	w.e.lastHit = time.Now().UTC()
}

// Status lists all exceptions, the ended ones too.
func (x *WebExceptions) Status() []WebExceptionStatus {
	out := []WebExceptionStatus{}
	if x == nil {
		return out
	}
	now := x.now()
	for _, e := range x.list {
		e.mu.Lock()
		row := WebExceptionStatus{Path: e.path, Parameter: e.parameter, Rules: slices.Clone(e.rules), Reason: e.reason,
			Until: e.until.Add(-24 * time.Hour).Format("2006-01-02"), State: "active", Hits: e.hits}
		if e.prefix {
			row.Path += "/*"
		}
		if !now.Before(e.until) {
			row.State = "expired"
		}
		if !e.lastHit.IsZero() {
			at := e.lastHit
			row.LastHit = &at
		}
		e.mu.Unlock()
		out = append(out, row)
	}
	return out
}

// Notice gives one line for the log at start, or "" without exceptions.
func (x *WebExceptions) Notice() string {
	active, expired := 0, 0
	for _, row := range x.Status() {
		if row.State == "active" {
			active++
		} else {
			expired++
		}
	}
	if active+expired == 0 {
		return ""
	}
	return fmt.Sprintf("%d web exceptions keep findings quiet; %d others have ended and do nothing", active, expired)
}
