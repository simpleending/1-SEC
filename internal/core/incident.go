package core

// An incident keeps an attack chain and what follows it together: its alerts, the
// people, computers and addresses, and whether somebody looked at it. It changes
// no alert, sends nothing and starts no response.

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	IncidentOpen     = "open"
	IncidentClosed   = "closed"
	IncidentReopened = "reopened"

	incidentsFile       = "incidents.json"
	maxIncidentsFile    = 64 << 20
	maxIncidents        = 200
	maxIncidentAlerts   = 200
	maxIncidentSubjects = 20
	defaultIncidentJoin = 24 * time.Hour
	minIncidentJoin     = time.Hour
	maxIncidentJoin     = 7 * 24 * time.Hour
	// An incident that gets a new alert each day would else never end.
	maxIncidentAge = 30 * 24 * time.Hour
)

var (
	ErrNoIncident    = errors.New("there is no incident with this ID")
	ErrIncidentState = errors.New("the incident has this state already")
	ErrIncidentNote  = errors.New("the note must be at most 300 printable characters")
)

// IncidentConfig has the settings of incidents.
type IncidentConfig struct {
	Off bool `yaml:"off,omitempty"`
	// JoinFor is how long after its last alert an incident takes more: 1h to 7d.
	JoinFor string `yaml:"join_for,omitempty"`
	// SharedAddresses are public addresses that many people use, such as an office
	// or a VPN. Nothing joins an incident by such an address alone.
	SharedAddresses []string `yaml:"shared_addresses,omitempty"`
}

func (c IncidentConfig) read() (join time.Duration, shared TrustedProxies, err error) {
	join = defaultIncidentJoin
	if c.JoinFor != "" {
		if join, err = ParseLongDuration(c.JoinFor); err != nil || join < minIncidentJoin || join > maxIncidentJoin {
			return 0, nil, fmt.Errorf("incidents.join_for must be 1h to 7d")
		}
	}
	if shared, err = ReadTrustedProxies(c.SharedAddresses); err != nil {
		return 0, nil, fmt.Errorf("incidents.shared_addresses: %s", strings.TrimPrefix(err.Error(), "trusted_proxies: "))
	}
	return join, shared, nil
}

// IncidentSubject is a person, a host or an address of an incident. The sources
// reported these names; nobody verified them.
type IncidentSubject struct {
	Kind  string `json:"kind"` // person, host or address
	Value string `json:"value"`
	Name  string `json:"name,omitempty"` // of a person whose value is an ID
	On    string `json:"on,omitempty"`   // the host of a login name
	// Joins says whether later alerts about it come in, and Why not.
	Joins bool   `json:"joins"`
	Why   string `json:"why,omitempty"`

	known bool // the source gave an ID, a computer or a mail address
}

func (s IncidentSubject) same(o IncidentSubject) bool {
	return s.Kind == o.Kind && s.Value == o.Value && s.On == o.On
}

// IncidentAlert is a copy, because the alert list forgets old alerts.
type IncidentAlert struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Severity  string    `json:"severity"`
	Module    string    `json:"module"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Person    string    `json:"person,omitempty"`
	Host      string    `json:"host,omitempty"`
	Address   string    `json:"address,omitempty"`
	// Link says why it is here: chain, part of a chain, person, host or address.
	Link string `json:"link"`
	// Repeats counts later ones like it, so that one loud alert fills no list.
	Repeats int        `json:"repeats,omitempty"`
	Last    *time.Time `json:"last,omitempty"`
	// Status is the present one of the first, or empty when the alert list no longer has it.
	Status string `json:"status,omitempty"`
}

// IncidentChange is one change of the state.
type IncidentChange struct {
	At    time.Time `json:"at"`
	State string    `json:"state"`
	By    string    `json:"by"`
	Note  string    `json:"note,omitempty"`
}

// Incident is one attack chain with what belongs to it.
type Incident struct {
	ID        string            `json:"id"`
	State     string            `json:"state"`
	Severity  string            `json:"severity"` // of its worst alert
	Title     string            `json:"title"`
	Chains    []string          `json:"chains"`
	Steps     []string          `json:"steps"` // MITRE ATT&CK
	OpenedAt  time.Time         `json:"opened_at"`
	LastAlert time.Time         `json:"last_alert"`
	Subjects  []IncidentSubject `json:"subjects"`
	Alerts    []IncidentAlert   `json:"alerts"`
	Changes   []IncidentChange  `json:"changes"`
	// More counts alerts that fit but found no room.
	More int `json:"more_alerts,omitempty"`
	// OtherPeople counts alerts from an address of this incident about somebody
	// else, and AfterClose those about its subjects while it was closed. Both are
	// not in Alerts.
	OtherPeople int    `json:"not_joined_other_people,omitempty"`
	AfterClose  int    `json:"not_joined_after_close,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
}

// AlertCount counts all alerts that belong to it, also those without a row.
func (i Incident) AlertCount() int {
	n := i.More
	for _, a := range i.Alerts {
		n += 1 + a.Repeats
	}
	return n
}

// IncidentStatus says what the engine keeps.
type IncidentStatus struct {
	Enabled bool   `json:"enabled"`
	Open    int    `json:"open"` // also reopened ones
	Closed  int    `json:"closed"`
	Removed int    `json:"removed_for_room"`
	JoinFor string `json:"join_for"`
	// ChainsNotOpened counts chains that opened none: an exception keeps their
	// parts quiet, or only a shared address links them.
	ChainsNotOpened int    `json:"chains_not_opened"`
	Problem         string `json:"problem,omitempty"`
}

// Incidents holds all incidents of this engine.
type Incidents struct {
	mu        sync.Mutex
	path      string // empty keeps them in memory only
	pipeline  *AlertPipeline
	join      time.Duration
	shared    TrustedProxies
	list      []*Incident // oldest first
	removed   int
	notOpened int
	dirty     bool
	problem   error // the file is not used, and not overwritten
	now       func() time.Time
}

type incidentsState struct {
	Version   int         `json:"version"`
	Removed   int         `json:"removed"`
	Incidents []*Incident `json:"incidents"`
}

// OpenIncidents returns nil when the settings switch incidents off.
func OpenIncidents(cfg *Config, p *AlertPipeline) *Incidents {
	if cfg.Incidents.Off {
		return nil
	}
	join, shared, err := cfg.Incidents.read()
	if err != nil { // Validate refuses this before
		join = defaultIncidentJoin
	}
	proxies := slices.Clone(cfg.WebDoor.TrustedProxies)
	for _, source := range cfg.Collectors.Sources {
		proxies = append(proxies, source.TrustedProxies...)
	}
	if len(proxies) <= 200 {
		if more, err := ReadTrustedProxies(proxies); err == nil {
			shared = append(shared, more...)
		}
	}
	x := &Incidents{pipeline: p, join: join, shared: shared, now: time.Now}
	if cfg.Bus.DataDir == "" {
		x.problem = errors.New("incidents end with the engine, because bus.data_dir is empty")
		return x
	}
	x.path = filepath.Join(cfg.Bus.DataDir, incidentsFile)
	if err := x.load(); err != nil {
		x.problem = fmt.Errorf("%s cannot be used, so incidents end with the engine: %w", x.path, err)
		x.path = ""
	}
	return x
}

func (x *Incidents) load() error {
	info, err := os.Stat(x.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Size() > maxIncidentsFile {
		return errors.New("the file is too large")
	}
	data, err := os.ReadFile(x.path)
	if err != nil {
		return err
	}
	var state incidentsState
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.Version != 1 {
		return fmt.Errorf("version %d is unknown", state.Version)
	}
	for _, i := range state.Incidents {
		if i == nil || i.ID == "" || !slices.Contains([]string{IncidentOpen, IncidentClosed, IncidentReopened}, i.State) {
			return errors.New("an entry is not complete")
		}
	}
	x.list, x.removed = state.Incidents, state.Removed
	return nil
}

// Flush saves what changed.
func (x *Incidents) Flush() error {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.flushLocked()
}

func (x *Incidents) flushLocked() error {
	if !x.dirty || x.path == "" {
		return nil
	}
	data, err := json.Marshal(incidentsState{1, x.removed, x.list})
	for err == nil && len(data) > maxIncidentsFile && len(x.list) > 1 {
		x.removeOldest()
		data, err = json.Marshal(incidentsState{1, x.removed, x.list})
	}
	if err == nil {
		err = os.MkdirAll(filepath.Dir(x.path), 0o700)
	}
	if err == nil {
		err = WritePrivateFile(x.path, data)
	}
	x.problem = nil
	if err != nil {
		x.problem = fmt.Errorf("incidents could not be saved: %w", err)
		return x.problem
	}
	x.dirty = false
	return nil
}

func isChain(a *Alert) bool {
	name, _ := a.Metadata["chain_name"].(string)
	return a.Module == "threat_correlator" && name != ""
}

// Take gets each alert that no exception keeps quiet.
func (x *Incidents) Take(a *Alert) {
	if a.ExceptedBy != "" || a.Type == "escalation" || a.correlationTenant == invalidTenant {
		return
	}
	if isChain(a) {
		x.takeChain(a, x.partsOf(a))
		return
	}
	if a.Module == "threat_correlator" {
		return
	}
	about := incidentSubjects(a)
	x.mu.Lock()
	defer x.mu.Unlock()
	now := x.now()
	var open, closed, near *Incident
	link := ""
	for _, i := range slices.Backward(x.list) {
		if i.Tenant != a.correlationTenant || !x.takesMore(i, now) {
			continue
		}
		how, others := i.joins(about, a.Severity)
		switch {
		case how == "":
			if others && near == nil && i.State != IncidentClosed {
				near = i
			}
		case i.State == IncidentClosed:
			if closed == nil {
				closed = i
			}
		case open == nil || i.LastAlert.After(open.LastAlert):
			open, link = i, how
		}
	}
	switch {
	case open != nil:
		open.add(a, link)
	case closed != nil:
		closed.AfterClose++
	case near != nil:
		near.OtherPeople++
	default:
		return
	}
	x.dirty = true
}

func (x *Incidents) takesMore(i *Incident, now time.Time) bool {
	last := i.LastAlert
	if n := len(i.Changes); n > 0 && i.Changes[n-1].At.After(last) {
		last = i.Changes[n-1].At
	}
	return now.Sub(last) <= x.join && now.Sub(i.OpenedAt) <= maxIncidentAge
}

// partsOf finds the alerts that made a chain.
func (x *Incidents) partsOf(chain *Alert) (parts []*Alert) {
	ids := relatedIDs(chain)
	x.pipeline.mu.RLock()
	defer x.pipeline.mu.RUnlock()
	for _, a := range slices.Backward(x.pipeline.alerts) {
		if len(parts) == len(ids) {
			break
		}
		if slices.Contains(ids, a.ID) {
			parts = append(parts, a)
		}
	}
	slices.Reverse(parts)
	return parts
}

func (x *Incidents) takeChain(chain *Alert, parts []*Alert) {
	all := len(parts)
	parts = slices.DeleteFunc(parts, func(a *Alert) bool { return a.ExceptedBy != "" })
	broken := len(parts) < all && !chainStands(chain, parts)
	subjects := x.chainSubjects(chain, parts)
	var since []*Alert
	if len(parts) > 0 && !broken {
		since = x.since(parts[0].Timestamp)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	// Behind a proxy two strangers look like one attacker.
	proxy := chain.Metadata["linked_by"] == "source" && x.proxy(chain.Address()) &&
		!slices.ContainsFunc(subjects, func(s IncidentSubject) bool { return s.Joins && s.Kind != "address" })
	if broken || proxy {
		x.notOpened++
		return
	}
	x.dirty = true
	now := x.now().UTC()
	var into *Incident
	for _, i := range slices.Backward(x.list) {
		if i.Tenant != chain.correlationTenant || !x.takesMore(i, now) {
			continue
		}
		if i.has(parts) || slices.ContainsFunc(subjects, func(s IncidentSubject) bool {
			return s.Joins && slices.ContainsFunc(i.Subjects, func(o IncidentSubject) bool { return o.Joins && o.same(s) })
		}) {
			if into == nil || into.State == IncidentClosed && i.State != IncidentClosed {
				into = i
			}
		}
	}
	if into == nil {
		into = &Incident{ID: newIncidentID(), State: IncidentOpen, Severity: chain.Severity.String(), OpenedAt: now, LastAlert: now, Tenant: chain.correlationTenant,
			Chains: []string{}, Steps: []string{}, Title: chainTitle(chain), Changes: []IncidentChange{{At: now, State: IncidentOpen, By: "1-SEC"}}}
		if len(x.list) >= maxIncidents {
			x.removeOldest()
		}
		x.list = append(x.list, into)
	} else if into.State == IncidentClosed {
		into.change(IncidentReopened, "1-SEC", "a new attack chain about the same subject", now)
	}
	for _, s := range subjects {
		at := slices.IndexFunc(into.Subjects, s.same)
		switch {
		case at >= 0 && s.Joins:
			into.Subjects[at] = s
		case at < 0 && len(into.Subjects) < maxIncidentSubjects:
			into.Subjects = append(into.Subjects, s)
		}
	}
	if name := chainTitle(chain); !slices.Contains(into.Chains, name) {
		into.Chains = append(into.Chains, name)
	}
	for _, step := range chainSteps(chain) {
		if !slices.Contains(into.Steps, step) {
			into.Steps = append(into.Steps, step)
		}
	}
	into.add(chain, "chain")
	for _, a := range parts {
		into.add(a, partOfChain)
	}
	ids := relatedIDs(chain)
	// The correlator works behind the alerts, so some came before the chain.
	for _, a := range since {
		if a.ExceptedBy == "" && a.correlationTenant == into.Tenant && !slices.Contains(ids, a.ID) {
			if link, _ := into.joins(incidentSubjects(a), a.Severity); link != "" {
				into.add(a, link)
			}
		}
	}
	_ = x.flushLocked() // tried again each minute, and the status says it
}

// chainStands tells whether the alerts that are left still make the chain.
func chainStands(chain *Alert, parts []*Alert) bool {
	modules := map[string]bool{}
	for _, a := range parts {
		modules[a.Module] = true
	}
	needed, _ := chain.Metadata["needed_modules"].([]string)
	if len(needed) == 0 {
		return len(modules) >= 3 // any three, see attackChain
	}
	return !slices.ContainsFunc(needed, func(m string) bool { return !modules[m] })
}

// since returns the stored alerts from that time on, without chains.
func (x *Incidents) since(from time.Time) (out []*Alert) {
	x.pipeline.mu.RLock()
	defer x.pipeline.mu.RUnlock()
	for _, a := range slices.Backward(x.pipeline.alerts) {
		if a.Timestamp.Before(from) || len(out) == maxIncidentAlerts*10 {
			break
		}
		if a.Module != "threat_correlator" && a.Type != "escalation" {
			out = append(out, a)
		}
	}
	slices.Reverse(out)
	return out
}

func chainTitle(chain *Alert) string {
	name, _ := chain.Metadata["chain_name"].(string)
	return PlainText(name, 200)
}

func newIncidentID() string {
	var id [6]byte
	_, _ = rand.Read(id[:]) // never fails since Go 1.24
	return "inc-" + hex.EncodeToString(id[:])
}

// removeOldest removes the oldest closed incident, or else the oldest one.
func (x *Incidents) removeOldest() {
	at := max(0, slices.IndexFunc(x.list, func(i *Incident) bool { return i.State == IncidentClosed }))
	x.list = slices.Delete(x.list, at, at+1)
	x.removed++
}

func (i *Incident) has(parts []*Alert) bool {
	return slices.ContainsFunc(parts, func(a *Alert) bool {
		return slices.ContainsFunc(i.Alerts, func(b IncidentAlert) bool { return a.ID == b.ID })
	})
}

const partOfChain = "part of a chain"

func (i *Incident) add(a *Alert, link string) {
	if at := slices.IndexFunc(i.Alerts, func(b IncidentAlert) bool { return b.ID == a.ID }); at >= 0 {
		if link != "chain" && i.Alerts[at].Link != "chain" {
			i.Alerts[at].Link = link
		}
		return
	}
	if a.Timestamp.After(i.LastAlert) {
		i.LastAlert = a.Timestamp.UTC()
	}
	if a.Severity > ParseSeverity(i.Severity) {
		i.Severity = a.Severity.String()
	}
	one := IncidentAlert{ID: a.ID, Timestamp: a.Timestamp.UTC(), Severity: a.Severity.String(), Module: a.Module, Type: PlainText(a.Type, 200),
		Title: PlainText(RedactText(a.Title, nil), 200), Link: link, Address: PlainText(a.Address(), 60)}
	for _, s := range incidentSubjects(a) {
		switch {
		case s.Kind == "person" && one.Person == "":
			one.Person = s.Label()
		case s.Kind == "host" && one.Host == "":
			one.Host = s.Value
		}
	}
	for n := range i.Alerts {
		first := &i.Alerts[n]
		if !first.like(one) {
			continue
		}
		if link == partOfChain {
			first.Link = link
			if last := first.last(); !one.Timestamp.After(last) {
				return // it joined before the chain was known
			}
		}
		first.Repeats++
		if one.Timestamp.After(first.last()) {
			first.Last = &one.Timestamp
		}
		return
	}
	if len(i.Alerts) >= maxIncidentAlerts {
		i.More++
		return
	}
	at, _ := slices.BinarySearchFunc(i.Alerts, one, func(a, b IncidentAlert) int { return cmp.Or(a.Timestamp.Compare(b.Timestamp), -1) })
	i.Alerts = slices.Insert(i.Alerts, at, one)
}

func (a IncidentAlert) last() time.Time {
	if a.Last != nil {
		return *a.Last
	}
	return a.Timestamp
}

func (a IncidentAlert) like(b IncidentAlert) bool {
	return a.Module == b.Module && a.Type == b.Type && a.Title == b.Title && a.Severity == b.Severity && a.Person == b.Person && a.Host == b.Host && a.Address == b.Address
}

// Label is the subject for people.
func (s IncidentSubject) Label() string {
	text := s.Value
	if s.Name != "" && s.Name != s.Value {
		text = s.Name + " (" + s.Value + ")"
	}
	if s.On != "" {
		text += " on " + s.On
	}
	return text
}

// joins says by what an alert belongs to the incident. others is true when only
// the address fits and both name different people.
func (i *Incident) joins(about []IncidentSubject, severity Severity) (link string, others bool) {
	people, named, known := false, false, false
	for _, s := range about {
		if s.Kind == "person" {
			named = true
			known = known || slices.ContainsFunc(i.Subjects, s.same)
		}
	}
	for _, mine := range i.Subjects {
		people = people || mine.Kind == "person"
		if !mine.Joins || !slices.ContainsFunc(about, mine.same) {
			continue
		}
		switch mine.Kind {
		case "person":
			return "person", false
		case "host":
			if severity >= SeverityMedium { // a busy server has many small notes
				link = "host"
			}
		case "address":
			link = cmp.Or(link, "address")
		}
	}
	if link == "address" && people && named && !known {
		return "", true
	}
	return link, false
}

// incidentSubjects lists what an alert is about. A session is left out: its
// value can act as a credential.
func incidentSubjects(a *Alert) []IncidentSubject {
	var out []IncidentSubject
	add := func(s IncidentSubject) {
		s.Joins = true
		if s.Value = PlainText(s.Value, 256); s.Value != "" && !slices.ContainsFunc(out, s.same) {
			out = append(out, s)
		}
	}
	about := a.About()
	host := strings.ToLower(about.Host)
	people := 0
	for _, e := range a.entities {
		switch e.kind {
		case "user", "account", "principal":
			add(IncidentSubject{Kind: "person", Value: e.value, Name: PlainText(e.name, 256), known: true})
			people++
		case "host_user":
			on, user, _ := strings.Cut(e.value, "\x00")
			add(IncidentSubject{Kind: "person", Value: user, On: strings.ToLower(on), known: true})
			people++
		case "host":
			host = strings.ToLower(e.value)
		}
	}
	if people == 0 {
		add(IncidentSubject{Kind: "person", Value: about.User, On: host, known: host != "" || strings.Contains(about.User, "@")})
	}
	add(IncidentSubject{Kind: "host", Value: host})
	if ip := net.ParseIP(a.Address()); ip != nil {
		add(IncidentSubject{Kind: "address", Value: a.Address()})
	}
	return out
}

func (x *Incidents) proxy(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && (ip.IsLoopback() || x.shared.Trusts(address))
}

// chainSubjects lists the subjects of all parts, and decides which of them bring
// later alerts in. A name that only one of many parts has is a victim or a
// stranger behind the same address.
func (x *Incidents) chainSubjects(chain *Alert, parts []*Alert) []IncidentSubject {
	var out []IncidentSubject
	count := map[int]int{}    // how many parts name the subject
	named := map[string]int{} // how many parts name any subject of this kind
	for _, a := range append([]*Alert{chain}, parts...) {
		kinds := map[string]bool{}
		for _, s := range incidentSubjects(a) {
			at := slices.IndexFunc(out, s.same)
			if at < 0 {
				at = len(out)
				out = append(out, s)
			}
			if a == chain {
				continue
			}
			count[at]++
			if !kinds[s.Kind] {
				kinds[s.Kind] = true
				named[s.Kind]++
			}
		}
	}
	for at := range out {
		s := &out[at]
		switch {
		case s.Kind == "address" && x.proxy(s.Value):
			s.Joins, s.Why = false, "a proxy or a shared address"
		case s.Kind == "address" && !publicAddress(net.ParseIP(s.Value)):
			s.Joins, s.Why = false, "a private address, which several computers can share"
		case s.Kind == "person" && !s.known:
			s.Joins, s.Why = false, "a name without an ID or a computer, which several people can have"
		case named[s.Kind] > 1 && count[at] < 2:
			s.Joins, s.Why = false, "only one alert of the chain names it"
		}
	}
	slices.SortStableFunc(out, func(a, b IncidentSubject) int {
		if a.Joins != b.Joins {
			if a.Joins {
				return -1
			}
			return 1
		}
		return 0
	})
	return out[:min(len(out), maxIncidentSubjects)]
}

func (i *Incident) change(state, by, note string, now time.Time) {
	i.State = state
	i.Changes = append(i.Changes, IncidentChange{At: now, State: state, By: by, Note: note})
	if len(i.Changes) > 50 { // the first one stays
		i.Changes = slices.Delete(i.Changes, 1, 2)
	}
}

// Change closes or reopens an incident for a person.
func (x *Incidents) Change(id string, closed bool, by, note string) (Incident, error) {
	note = strings.TrimSpace(note)
	if note != "" {
		if _, err := exceptionText("note", note, 1, 300); err != nil {
			return Incident{}, ErrIncidentNote
		}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, i := range x.list {
		if i.ID != id {
			continue
		}
		if closed == (i.State == IncidentClosed) {
			return x.copyOf(i), ErrIncidentState
		}
		state := IncidentReopened
		if closed {
			state = IncidentClosed
		}
		i.change(state, PlainText(by, 128), note, x.now().UTC())
		x.dirty = true
		err := x.flushLocked()
		return x.copyOf(i), err
	}
	return Incident{}, ErrNoIncident
}

func (x *Incidents) copyOf(i *Incident) Incident {
	out := *i
	out.Alerts, out.Subjects, out.Changes = slices.Clone(i.Alerts), slices.Clone(i.Subjects), slices.Clone(i.Changes)
	out.Chains, out.Steps = slices.Clone(i.Chains), slices.Clone(i.Steps)
	return out
}

// Get returns one incident with the present state of its alerts.
func (x *Incidents) Get(id string) (Incident, bool) {
	x.mu.Lock()
	at := slices.IndexFunc(x.list, func(i *Incident) bool { return i.ID == id })
	if at < 0 {
		x.mu.Unlock()
		return Incident{}, false
	}
	out := x.copyOf(x.list[at])
	x.mu.Unlock()

	places := make(map[string]int, len(out.Alerts))
	for n, a := range out.Alerts {
		places[a.ID] = n
	}
	x.pipeline.mu.RLock()
	defer x.pipeline.mu.RUnlock()
	for _, a := range x.pipeline.alerts {
		if n, ok := places[a.ID]; ok {
			out.Alerts[n].Status = a.Status.String()
		}
	}
	return out, true
}

// List returns the incidents, newest alert first. state is open (also reopened
// ones), closed or empty.
func (x *Incidents) List(state string) []Incident {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []Incident{}
	for _, i := range x.list {
		if state == "" || (i.State == IncidentClosed) == (state == IncidentClosed) {
			out = append(out, x.copyOf(i))
		}
	}
	slices.SortStableFunc(out, func(a, b Incident) int { return b.LastAlert.Compare(a.LastAlert) })
	return out
}

// Status also works when incidents are off.
func (x *Incidents) Status() (s IncidentStatus) {
	if x == nil {
		return s
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	s = IncidentStatus{Enabled: true, Removed: x.removed, ChainsNotOpened: x.notOpened, JoinFor: x.join.String()}
	for _, i := range x.list {
		if i.State == IncidentClosed {
			s.Closed++
		} else {
			s.Open++
		}
	}
	if x.problem != nil {
		s.Problem = x.problem.Error()
	}
	return s
}

// attackNames has the words of MITRE ATT&CK for the steps that chains name.
var attackNames = map[string]string{
	"TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation", "TA0006": "Credential Access",
	"TA0008": "Lateral Movement", "TA0010": "Exfiltration", "TA0040": "Impact", "TA0043": "Reconnaissance",
	"T1059": "Command and Scripting Interpreter", "T1098": "Account Manipulation", "T1110": "Brute Force", "T1190": "Exploit Public-Facing Application",
	"T1195": "Supply Chain Compromise", "T1200": "Hardware Additions", "T1486": "Data Encrypted for Impact", "T1657": "Financial Theft",
}

func chainSteps(chain *Alert) (steps []string) {
	ids, _ := chain.Metadata["mitre_ids"].([]string)
	for _, id := range ids {
		steps = append(steps, strings.TrimSuffix(id+" "+attackNames[id], " "))
	}
	return steps
}
