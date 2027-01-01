package core

// Alert exceptions keep one known false alarm quiet. An alert that fits is still
// stored, marked and counted, and attack chains still see it. But no message
// goes out and no response starts. Every exception ends by itself.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	alertExceptionsFile  = "alert-exceptions.json"
	maxAlertExceptions   = 200
	maxEndedExceptions   = 200 // the newest ones stay in the file as a record
	maxExceptionsFile    = 4 << 20
	defaultExceptionLife = 30 * 24 * time.Hour
	maxExceptionLife     = 365 * 24 * time.Hour
	minExceptionLife     = time.Minute
	// A wider range is no exact condition any more.
	minExceptionBits4, minExceptionBits6 = 24, 64
)

var (
	ErrExceptionRequest = errors.New("this exception is not possible")
	ErrExceptionRisk    = errors.New("an outsider could make events that fit this exception")
	ErrNoException      = errors.New("there is no active exception with this ID")
)

// AlertException names one kind of alert and who or what it may be about. All
// conditions that are set must fit exactly.
type AlertException struct {
	ID      string `json:"id"`
	Module  string `json:"module"`
	Type    string `json:"type"`
	Title   string `json:"title,omitempty"`
	Address string `json:"address,omitempty"` // or a small range
	User    string `json:"user,omitempty"`
	Path    string `json:"path,omitempty"`
	Host    string `json:"host,omitempty"`   // always compared when Address is empty
	Sensor  string `json:"sensor,omitempty"` // always compared
	// Resource is always compared when Address is empty, so that an exception for
	// one package or namespace never covers another.
	Resource string `json:"resource,omitempty"`

	IncludeCritical bool       `json:"include_critical,omitempty"`
	RiskAccepted    bool       `json:"risk_accepted,omitempty"`
	Reason          string     `json:"reason"`
	Author          string     `json:"author"`
	AuthorKind      string     `json:"author_kind"` // operator, or reported: the name came with a shared key
	FromAlert       string     `json:"from_alert"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	Hits            int64      `json:"hits"`
	LastHit         *time.Time `json:"last_hit,omitempty"`
	EndedAt         *time.Time `json:"ended_at,omitempty"`
	EndedBy         string     `json:"ended_by,omitempty"` // empty when its time was over
}

// ExceptionRequest asks for an exception like one stored alert.
type ExceptionRequest struct {
	AlertID string `json:"alert_id"`
	// Match lists what must be the same: address, user, path, title. Empty means
	// the title and the address, or without an address everything that is known.
	Match           []string `json:"match,omitempty"`
	Range           string   `json:"range,omitempty"` // instead of the one address
	For             string   `json:"for,omitempty"`   // 30d, 12h
	IncludeCritical bool     `json:"include_critical,omitempty"`
	AcceptRisk      bool     `json:"accept_risk,omitempty"`
	Reason          string   `json:"reason"`
	Author          string   `json:"author"`
	AuthorKind      string   `json:"-"`
}

// ExceptionCondition explains one condition to the person who decides.
type ExceptionCondition struct {
	Name              string `json:"name"`
	Value             string `json:"value"`
	OutsiderCanChoose bool   `json:"outsider_can_choose"`
	Why               string `json:"why"`
}

// These alerts add up what many addresses did and name only the latest one. An
// exception for that one would hide the others with it.
var manySourceTitles = []string{
	"One Account Attacked From Many Addresses",
	"Password Spraying From Many Addresses",
	"One Model Key Used From Many Places",
	distributedTitle,
}

func addsUpManySources(a *Alert) bool {
	return slices.Contains(manySourceTitles, a.Title) || strings.HasPrefix(a.Title, "Many Port Scans ")
}

// Different findings share these types, so the title belongs to the kind.
var sharedAlertTypes = []string{"custom_rule_match", "rust_pattern_match"}

type AlertExceptions struct {
	mu      sync.Mutex
	path    string
	active  []*AlertException
	ended   []AlertException // oldest first
	dirty   bool             // counts that are not in the file yet
	problem error            // the file cannot be used: nothing is excepted, nothing can be added
	now     func() time.Time
}

type exceptionFile struct {
	Version int               `json:"version"`
	Active  []*AlertException `json:"active"`
	Ended   []AlertException  `json:"ended"`
}

// OpenAlertExceptions never fails as a whole: without a readable file every
// alert goes out, and Status says why.
func OpenAlertExceptions(dir string) *AlertExceptions {
	x := &AlertExceptions{path: filepath.Join(dir, alertExceptionsFile), now: time.Now}
	if dir == "" {
		x.problem = errors.New("exceptions need bus.data_dir")
		return x
	}
	info, err := os.Stat(x.path)
	if errors.Is(err, fs.ErrNotExist) {
		return x
	}
	var data []byte
	if err == nil && info.Size() > maxExceptionsFile {
		err = errors.New("the file is too large")
	} else if err == nil {
		data, err = os.ReadFile(x.path)
	}
	var file exceptionFile
	if err == nil {
		err = json.Unmarshal(data, &file)
	}
	if err == nil && file.Version != 1 {
		err = fmt.Errorf("version %d is unknown", file.Version)
	}
	for _, e := range file.Active {
		if err == nil && (e == nil || !e.complete()) {
			err = errors.New("an entry is not complete")
		}
	}
	if err != nil {
		x.problem = fmt.Errorf("%s cannot be used: %w", x.path, err)
		return x
	}
	x.active, x.ended = file.Active, file.Ended
	return x
}

// complete keeps an entry that would fit everything from being used, also when
// somebody edited the file.
func (e *AlertException) complete() bool {
	if network, err := netip.ParsePrefix(e.Address); err == nil && !exactEnough(network) {
		return false
	}
	return e.ID != "" && e.Module != "" && e.Type != "" && !e.ExpiresAt.IsZero() &&
		(e.Address != "" || e.RiskAccepted && e.User+e.Path+e.Title != "")
}

func exactEnough(network netip.Prefix) bool {
	if network.Addr().Is4() {
		return network.Bits() >= minExceptionBits4
	}
	return network.Bits() >= minExceptionBits6
}

func (e *AlertException) fits(a *Alert, about AlertSubject, address, sensor string) bool {
	if e.Module != a.Module || e.Type != a.Type || e.Title != "" && e.Title != a.Title || e.Sensor != sensor ||
		e.User != "" && e.User != about.User || e.Path != "" && e.Path != about.Path {
		return false
	}
	if e.Address == "" {
		// An outsider who picks a fitting name has an address, so it stays loud.
		return address == "" && e.Host == about.Host && e.Resource == about.Resource
	}
	if e.Address == address {
		return true
	}
	network, err := netip.ParsePrefix(e.Address)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(address)
	return err == nil && network.Contains(ip)
}

func (x *AlertExceptions) find(a *Alert) *AlertException {
	if len(x.active) == 0 || addsUpManySources(a) {
		return nil
	}
	about, address, sensor, now := a.About(), a.Address(), alertSensor(a), x.now()
	for _, e := range x.active {
		if now.Before(e.ExpiresAt) && (a.Severity < SeverityCritical || e.IncludeCritical) && e.fits(a, about, address, sensor) {
			return e
		}
	}
	return nil
}

func alertSensor(a *Alert) string {
	if a.Sensor == nil {
		return ""
	}
	return a.Sensor.SensorID
}

// apply counts the alert for the first exception that it fits.
func (x *AlertExceptions) apply(a *Alert) string {
	if x == nil {
		return ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	e := x.find(a)
	if e == nil {
		return ""
	}
	now := x.now().UTC()
	e.Hits++
	e.LastHit, x.dirty = &now, true
	return e.ID
}

// fitting is apply without the count, for a copy that is stored earlier.
func (x *AlertExceptions) fitting(a *Alert) string {
	if x == nil {
		return ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if e := x.find(a); e != nil {
		return e.ID
	}
	return ""
}

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrExceptionRequest, fmt.Sprintf(format, args...))
}

// Propose builds the exception that a request asks for and explains it. It does
// not check reason and author, so that a person can look first.
func (x *AlertExceptions) Propose(a *Alert, r ExceptionRequest) (AlertException, []ExceptionCondition, error) {
	e := AlertException{Module: a.Module, Type: a.Type, Sensor: alertSensor(a), FromAlert: a.ID, IncludeCritical: r.IncludeCritical,
		RiskAccepted: r.AcceptRisk, AuthorKind: r.AuthorKind}
	if addsUpManySources(a) {
		return e, nil, refused("this alert adds up what many addresses did; an exception would hide all of them")
	}
	if a.Type == "escalation" {
		return e, nil, refused("this is a reminder of another alert; use the first one")
	}
	if a.Severity >= SeverityCritical && !r.IncludeCritical {
		return e, nil, refused("the alert is critical; an exception covers critical alerts only when you say so")
	}
	life, err := exceptionLife(r.For)
	if err != nil {
		return e, nil, err
	}
	e.CreatedAt = x.now().UTC()
	e.ExpiresAt = e.CreatedAt.Add(life)

	about, address := a.About(), a.Address()
	match := slices.Clone(r.Match)
	if len(match) == 0 {
		match = []string{"title"}
		if address != "" {
			match = append(match, "address")
		} else {
			if about.User != "" {
				match = append(match, "user")
			}
			if about.Path != "" {
				match = append(match, "path")
			}
		}
	}
	if slices.Contains(sharedAlertTypes, a.Type) && !slices.Contains(match, "title") {
		match = append(match, "title")
	}
	for _, name := range match {
		value := ""
		switch name {
		case "address":
			value = address
			e.Address = value
		case "user":
			value = about.User
			e.User = value
		case "path":
			value = about.Path
			e.Path = value
		case "title":
			value = a.Title
			e.Title = value
		default:
			return e, nil, refused("%q is no condition (use address, user, path or title)", PlainText(name, 40))
		}
		if value == "" {
			return e, nil, refused("the alert names no %s", name)
		}
	}
	if address != "" && e.Address == "" {
		return e, nil, refused("the alert came from %s, so the exception must name this address; anybody could pick a fitting name from another one", PlainText(address, 60))
	}
	if r.Range != "" {
		if e.Address, err = exceptionRange(r.Range, address); err != nil {
			return e, nil, err
		}
	}
	if e.Address == "" {
		e.Host, e.Resource = about.Host, about.Resource
	} else if _, err := netip.ParseAddr(address); err != nil {
		return e, nil, refused("the address of the alert cannot be read")
	}
	conditions := e.conditions()
	if !r.AcceptRisk && !slices.ContainsFunc(conditions, func(c ExceptionCondition) bool { return c.Name == "address" && !c.OutsiderCanChoose }) {
		return e, conditions, ErrExceptionRisk
	}
	return e, conditions, nil
}

func exceptionLife(text string) (time.Duration, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return defaultExceptionLife, nil
	}
	life, err := ParseLongDuration(text)
	if err != nil || life < minExceptionLife || life > maxExceptionLife {
		return 0, refused("%q is no time between one minute and 365 days (write 30d or 12h)", PlainText(text, 40))
	}
	return life, nil
}

// ParseLongDuration also reads days, such as 30d.
func ParseLongDuration(text string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(text, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 16)
		return time.Duration(n) * 24 * time.Hour, err
	}
	return time.ParseDuration(text)
}

func exceptionRange(text, address string) (string, error) {
	network, err := netip.ParsePrefix(strings.TrimSpace(text))
	if err != nil {
		return "", refused("range %q is no network such as 192.0.2.0/28", PlainText(text, 60))
	}
	network = network.Masked()
	if !exactEnough(network) {
		return "", refused("the range %s is too wide; the widest are /%d for IPv4 and /%d for IPv6", network, minExceptionBits4, minExceptionBits6)
	}
	if ip, err := netip.ParseAddr(address); err != nil || !network.Contains(ip) {
		return "", refused("the alert did not come from %s", network)
	}
	return network.String(), nil
}

// Conditions explains who can make events that fit.
func (e AlertException) Conditions() []ExceptionCondition { return e.conditions() }

func (e *AlertException) conditions() []ExceptionCondition {
	out := []ExceptionCondition{{"kind", e.Module + " / " + e.Type, true, "anybody can cause this kind of alert"}}
	add := func(name, value string, choose bool, why string) {
		if value != "" {
			out = append(out, ExceptionCondition{name, value, choose, why})
		}
	}
	add("title", e.Title, true, "everybody who causes this finding gets this title")
	if network, err := netip.ParsePrefix(e.Address); err == nil {
		choose, why := addressChoice(network.Addr())
		add("address", e.Address, choose, "every computer in this range fits; "+why)
	} else if ip, err := netip.ParseAddr(e.Address); err == nil {
		choose, why := addressChoice(ip)
		add("address", e.Address, choose, why)
	}
	add("user", e.User, true, "anybody can type this name when they try to sign in")
	add("path", e.Path, true, "whoever can upload, create or change files can choose this name")
	add("computer", e.Host, true, "the source of the event reports this name; it says where, not who")
	add("resource", e.Resource, true, "only this one is covered; whoever can create such a thing can choose its name")
	add("sensor", e.Sensor, false, "1-SEC checks the sensor's own key")
	return out
}

func addressChoice(ip netip.Addr) (bool, string) {
	switch {
	case ip.IsLoopback():
		return true, "everybody who comes through a proxy or tunnel on this computer has this address"
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return false, "only your own network has it, but everybody behind a proxy or router with this address fits too"
	default:
		return false, "an outsider cannot pick it, unless your program reads the address from a request header"
	}
}

func exceptionText(name, text string, least, most int) (string, error) {
	text = strings.TrimSpace(text)
	if n := utf8.RuneCountInString(text); !utf8.ValidString(text) || n < least || n > most ||
		strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", refused("the %s is required: %d to %d printable characters", name, least, most)
	}
	return text, nil
}

// Add saves an exception and then uses it.
func (x *AlertExceptions) Add(a *Alert, r ExceptionRequest) (AlertException, []ExceptionCondition, error) {
	e, conditions, err := x.Propose(a, r)
	if err != nil {
		return e, conditions, err
	}
	if e.Reason, err = exceptionText("reason", r.Reason, 3, 300); err != nil {
		return e, conditions, err
	}
	if e.Author, err = exceptionText("author", r.Author, 1, 128); err != nil {
		return e, conditions, err
	}
	var id [5]byte
	if _, err := rand.Read(id[:]); err != nil {
		return e, conditions, err
	}
	e.ID = "ex-" + hex.EncodeToString(id[:])

	x.mu.Lock()
	defer x.mu.Unlock()
	if x.problem != nil {
		return e, conditions, x.problem
	}
	x.sweepLocked()
	for _, old := range x.active {
		if old.sameConditions(&e) {
			return e, conditions, refused("%s covers the same until %s; remove it first", old.ID, old.ExpiresAt.Format(time.RFC3339))
		}
	}
	if len(x.active) >= maxAlertExceptions {
		return e, conditions, refused("there are %d exceptions already; remove some", len(x.active))
	}
	x.active = append(x.active, &e)
	if err := x.saveLocked(); err != nil {
		x.active = x.active[:len(x.active)-1]
		return e, conditions, fmt.Errorf("the exception could not be saved: %w", err)
	}
	return e, conditions, nil
}

func (e *AlertException) sameConditions(o *AlertException) bool {
	return e.Module == o.Module && e.Type == o.Type && e.Title == o.Title && e.Address == o.Address && e.User == o.User &&
		e.Path == o.Path && e.Host == o.Host && e.Resource == o.Resource && e.Sensor == o.Sensor && e.IncludeCritical == o.IncludeCritical
}

// Remove ends an exception. It works at once, also when the file cannot be
// written; the error then says that a restart would bring it back.
func (x *AlertExceptions) Remove(id, by string) (AlertException, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.sweepLocked()
	i := slices.IndexFunc(x.active, func(e *AlertException) bool { return e.ID == id })
	if i < 0 {
		return AlertException{}, ErrNoException
	}
	now := x.now().UTC()
	e := *x.active[i]
	e.EndedAt, e.EndedBy = &now, PlainText(by, 128)
	x.active = slices.Delete(x.active, i, i+1)
	x.endLocked(e)
	if err := x.saveLocked(); err != nil {
		x.dirty = true // tried again each minute
		return e, fmt.Errorf("the exception is off, but this could not be saved yet: %w", err)
	}
	return e, nil
}

func (x *AlertExceptions) endLocked(e AlertException) {
	x.ended = append(x.ended, e)
	if extra := len(x.ended) - maxEndedExceptions; extra > 0 {
		x.ended = slices.Delete(x.ended, 0, extra)
	}
}

// sweepLocked moves exceptions whose time is over to the record.
func (x *AlertExceptions) sweepLocked() {
	now := x.now()
	x.active = slices.DeleteFunc(x.active, func(e *AlertException) bool {
		if now.Before(e.ExpiresAt) {
			return false
		}
		over := *e
		over.EndedAt = &over.ExpiresAt
		x.endLocked(over)
		x.dirty = true
		return true
	})
}

func (x *AlertExceptions) saveLocked() error {
	data, err := json.Marshal(exceptionFile{1, x.active, x.ended})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(x.path), 0o700); err != nil {
		return err
	}
	if err := WritePrivateFile(x.path, data); err != nil {
		return err
	}
	x.dirty = false
	return nil
}

// Flush writes counts that changed. The engine calls it each minute and at its
// end, because a write for each alert would slow detection down.
func (x *AlertExceptions) Flush() error {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.sweepLocked()
	if !x.dirty || x.problem != nil {
		return nil
	}
	return x.saveLocked()
}

// List returns the active exceptions and the ended ones, newest first.
func (x *AlertExceptions) List() (active, ended []AlertException) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.sweepLocked()
	active = make([]AlertException, 0, len(x.active))
	for _, e := range x.active {
		active = append(active, *e)
	}
	slices.Reverse(active)
	ended = append([]AlertException{}, x.ended...)
	slices.Reverse(ended)
	return active, ended
}

// AlertExceptionsStatus is the short form for the status.
type AlertExceptionsStatus struct {
	Active          int        `json:"active"`
	CoverCritical   int        `json:"cover_critical"`
	KeptQuiet       int64      `json:"alerts_kept_quiet"` // by the active ones
	NextEnd         *time.Time `json:"next_end,omitempty"`
	EndedLast7Days  int        `json:"ended_last_7_days"`
	Problem         string     `json:"problem,omitempty"`
	WithRiskAllowed int        `json:"risk_accepted"`
}

func (x *AlertExceptions) Status() *AlertExceptionsStatus {
	if x == nil {
		return nil
	}
	active, ended := x.List()
	s := &AlertExceptionsStatus{Active: len(active)}
	for _, e := range active {
		s.KeptQuiet += e.Hits
		if e.IncludeCritical {
			s.CoverCritical++
		}
		if e.RiskAccepted {
			s.WithRiskAllowed++
		}
		if s.NextEnd == nil || e.ExpiresAt.Before(*s.NextEnd) {
			s.NextEnd = &e.ExpiresAt
		}
	}
	for _, e := range ended {
		if e.EndedAt != nil && x.now().Sub(*e.EndedAt) < 7*24*time.Hour {
			s.EndedLast7Days++
		}
	}
	if err := x.Problem(); err != nil {
		s.Problem = err.Error()
	}
	return s
}

// Problem says why the saved exceptions cannot be used, or nil.
func (x *AlertExceptions) Problem() error {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.problem
}
