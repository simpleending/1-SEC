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
	ErrIncidentOwner = errors.New("the name must be at most 128 printable characters")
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

type subjectKey struct{ kind, value, on string }

func (s IncidentSubject) key() subjectKey {
	if s.Kind == "address" {
		return subjectKey{s.Kind, AddressKey(s.Value), ""}
	}
	return subjectKey{s.Kind, s.Value, s.On}
}

func (s IncidentSubject) same(o IncidentSubject) bool { return s.key() == o.key() }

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
	Owner string    `json:"owner,omitempty"` // with the state "assigned"
}

// What is the change in words.
func (c IncidentChange) What() string {
	if c.Owner != "" {
		return c.State + " to " + c.Owner
	}
	return c.State
}

// Incident is one attack chain with what belongs to it.
type Incident struct {
	ID        string            `json:"id"`
	State     string            `json:"state"`
	Owner     string            `json:"owner,omitempty"` // who works on it
	Severity  string            `json:"severity"`        // of its worst alert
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
	saving   sync.Mutex // one save at a time, so that no older state replaces a newer one; taken before mu
	mu       sync.Mutex // never held while the file is written, because alerts wait for it
	path     string     // empty keeps them in memory only
	pipeline *AlertPipeline
	join     time.Duration
	shared   TrustedProxies
	list     []*Incident                   // oldest first
	about    map[tenantSubject][]*Incident // by the subjects that bring alerts in
	// counted and older remember which alerts an incident has counted lately, so
	// that a chain does not count one again that shares its row with others.
	counted, older map[countedAlert]bool
	removed        int
	notOpened      int
	dirty          bool
	opened         chan struct{} // asks for a save now, not within a minute
	problem        error         // the file is not used, and not overwritten
	now            func() time.Time
	write          func(path string, data []byte) error
}

type countedAlert struct {
	id string
	in *Incident
}

type tenantSubject struct {
	tenant string
	subjectKey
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
	x := &Incidents{pipeline: p, join: join, shared: shared, now: time.Now, write: WritePrivateFile, opened: make(chan struct{}, 1), about: map[tenantSubject][]*Incident{}}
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
	for _, i := range x.list {
		x.index(i)
	}
	return nil
}

// Flush saves what changed.
func (x *Incidents) Flush() error {
	if x == nil || x.path == "" {
		return nil
	}
	x.saving.Lock()
	defer x.saving.Unlock()
	data, err := x.encode()
	if data == nil && err == nil {
		return nil
	}
	if err == nil {
		err = os.MkdirAll(filepath.Dir(x.path), 0o700)
	}
	if err == nil {
		err = x.write(x.path, data)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.problem = nil
	if err != nil {
		x.dirty = true
		x.problem = fmt.Errorf("incidents could not be saved: %w", err)
	}
	return x.problem
}

// encode returns the content of the file, or nil when nothing changed.
func (x *Incidents) encode() ([]byte, error) {
	for {
		x.mu.Lock()
		if !x.dirty {
			x.mu.Unlock()
			return nil, nil
		}
		x.dirty = false
		state := incidentsState{1, x.removed, make([]*Incident, len(x.list))}
		for n, i := range x.list {
			one := x.copyOf(i)
			state.Incidents[n] = &one
		}
		x.mu.Unlock()
		data, err := json.Marshal(state)
		if err != nil || len(data) <= maxIncidentsFile || len(state.Incidents) < 2 {
			return data, err
		}
		x.mu.Lock()
		x.removeOldest()
		x.dirty = true
		x.mu.Unlock()
	}
}

// index makes an incident known by its subjects.
func (x *Incidents) index(i *Incident) {
	for _, s := range i.Subjects {
		at := tenantSubject{i.Tenant, s.key()}
		if s.Joins && !slices.Contains(x.about[at], i) {
			x.about[at] = append(x.about[at], i)
		}
	}
}

// near returns the incidents that one of the subjects can bring an alert in to,
// newest first. It looks at no others, so that a full list slows no alert down.
func (x *Incidents) near(tenant string, subjects []IncidentSubject, now time.Time) (out []*Incident) {
	for _, s := range subjects {
		for _, i := range x.about[tenantSubject{tenant, s.key()}] {
			if x.takesMore(i, now) && !slices.Contains(out, i) {
				out = append(out, i)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b *Incident) int { return b.OpenedAt.Compare(a.OpenedAt) })
	return out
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
	var open, closed, other *Incident
	link := ""
	for _, i := range x.near(a.correlationTenant, about, x.now()) {
		how, others := i.joins(about, a.Severity)
		switch {
		case how == "":
			if others && other == nil && i.State != IncidentClosed {
				other = i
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
		x.add(open, a, link)
	case closed != nil:
		closed.AfterClose++
	case other != nil:
		other.OtherPeople++
	default:
		return
	}
	x.dirty = true
}

func (x *Incidents) takesMore(i *Incident, now time.Time) bool {
	last := i.LastAlert
	for _, c := range i.Changes {
		if (c.State == IncidentClosed || c.State == IncidentReopened) && c.At.After(last) {
			last = c.At
		}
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
	if !broken && chain.Metadata["linked_by"] == "source" && x.proxy(chain.Address()) {
		parts = linkedByName(chain, parts)
		broken = len(parts) == 0
	}
	subjects := x.chainSubjects(chain, parts)
	var since []*Alert
	if len(parts) > 0 && !broken {
		since = x.since(parts[0].Timestamp)
	}
	aboutSince := make([][]IncidentSubject, len(since))
	for n, a := range since {
		aboutSince[n] = incidentSubjects(a)
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if broken {
		x.notOpened++
		return
	}
	x.dirty = true
	now := x.now().UTC()
	found := x.near(chain.correlationTenant, slices.DeleteFunc(slices.Clone(subjects), func(s IncidentSubject) bool { return !s.Joins }), now)
	if !slices.ContainsFunc(found, func(i *Incident) bool { return i.State != IncidentClosed }) {
		found = append(found, x.withParts(chain.correlationTenant, parts, now)...)
	}
	var into *Incident
	for _, i := range found {
		if into == nil || into.State == IncidentClosed && i.State != IncidentClosed {
			into = i
		}
	}
	if into == nil {
		into = &Incident{ID: newIncidentID(), State: IncidentOpen, Severity: chain.Severity.String(), OpenedAt: now, LastAlert: now, Tenant: chain.correlationTenant,
			Chains: []string{}, Steps: []string{}, Title: chainTitle(chain), Changes: []IncidentChange{{At: now, State: IncidentOpen, By: "1-SEC"}}}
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
	x.index(into)
	if len(x.list) > maxIncidents {
		x.removeOldest()
	}
	if name := chainTitle(chain); !slices.Contains(into.Chains, name) {
		into.Chains = append(into.Chains, name)
	}
	for _, step := range chainSteps(chain) {
		if !slices.Contains(into.Steps, step) {
			into.Steps = append(into.Steps, step)
		}
	}
	x.add(into, chain, "chain")
	for _, a := range parts {
		x.add(into, a, partOfChain)
	}
	ids := relatedIDs(chain)
	// The correlator works behind the alerts, so some came before the chain.
	for n, a := range since {
		if a.ExceptedBy == "" && a.correlationTenant == into.Tenant && !slices.Contains(ids, a.ID) {
			if link, _ := into.joins(aboutSince[n], a.Severity); link != "" {
				x.add(into, a, link)
			}
		}
	}
	select {
	case x.opened <- struct{}{}:
	default: // asked already
	}
}

// withParts finds an incident that has an alert of the chain, newest first.
func (x *Incidents) withParts(tenant string, parts []*Alert, now time.Time) (out []*Incident) {
	ids := map[string]bool{}
	for _, a := range parts {
		ids[a.ID] = true
	}
	for _, i := range slices.Backward(x.list) {
		if i.Tenant == tenant && x.takesMore(i, now) && slices.ContainsFunc(i.Alerts, func(a IncidentAlert) bool { return ids[a.ID] }) {
			out = append(out, i)
		}
	}
	return out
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

// linkedByName keeps the alerts that a person or a computer links to a chain of
// its own. Behind a proxy two strangers look like one attacker, so nothing else
// of such a chain is known to belong together.
func linkedByName(chain *Alert, parts []*Alert) []*Alert {
	named := map[subjectKey][]*Alert{}
	for _, a := range parts {
		for _, s := range incidentSubjects(a) {
			if s.Kind == "host" || s.known {
				named[s.key()] = append(named[s.key()], a)
			}
		}
	}
	return slices.DeleteFunc(parts, func(a *Alert) bool {
		return !slices.ContainsFunc(incidentSubjects(a), func(s IncidentSubject) bool { return chainStands(chain, named[s.key()]) })
	})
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

// removeOldest makes room: closed incidents go first. Among them, or else among
// the open ones, it takes the oldest of the tenant with the most incidents, and
// of the kind of subject that this tenant has most. So a flood of addresses
// pushes out addresses, and not the incident of a person or of somebody else.
func (x *Incidents) removeOldest() {
	type group struct{ tenant, kind string }
	count := map[group]int{}
	closed := false
	for _, i := range x.list {
		count[group{i.Tenant, ""}]++
		count[group{i.Tenant, i.mainKind()}]++
		closed = closed || i.State == IncidentClosed
	}
	at, tenants, kinds := 0, 0, 0
	for n, i := range x.list {
		if closed && i.State != IncidentClosed {
			continue
		}
		t, k := count[group{i.Tenant, ""}], count[group{i.Tenant, i.mainKind()}]
		if t > tenants || t == tenants && k > kinds {
			at, tenants, kinds = n, t, k
		}
	}
	old := x.list[at]
	for _, s := range old.Subjects {
		key := tenantSubject{old.Tenant, s.key()}
		x.about[key] = slices.DeleteFunc(x.about[key], func(i *Incident) bool { return i == old })
		if len(x.about[key]) == 0 {
			delete(x.about, key)
		}
	}
	x.list = slices.Delete(x.list, at, at+1)
	x.removed++
}

// mainKind is the kind of subject that says most about whom it concerns.
func (i *Incident) mainKind() string {
	for _, kind := range []string{"host", "person"} {
		if slices.ContainsFunc(i.Subjects, func(s IncidentSubject) bool { return s.Kind == kind && s.Joins }) {
			return kind
		}
	}
	return "address"
}

const partOfChain = "part of a chain"

func (x *Incidents) add(i *Incident, a *Alert, link string) {
	this := countedAlert{a.ID, i}
	i.add(a, link, x.counted[this] || x.older[this])
	if len(x.counted) >= 5000 || x.counted == nil {
		x.counted, x.older = map[countedAlert]bool{}, x.counted
	}
	x.counted[this] = true
}

// add gives the alert a row or counts it. counted is true when it did so before.
func (i *Incident) add(a *Alert, link string, counted bool) {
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
		}
		if counted {
			return
		}
		first.Repeats++
		if one.Timestamp.After(first.last()) {
			first.Last = &one.Timestamp
		}
		return
	}
	if counted {
		i.More-- // it had no row, and can get one as part of a chain
	}
	if len(i.Alerts) >= maxIncidentAlerts && !i.makeRoom(one) {
		i.More++
		return
	}
	at, _ := slices.BinarySearchFunc(i.Alerts, one, func(a, b IncidentAlert) int { return cmp.Or(a.Timestamp.Compare(b.Timestamp), -1) })
	i.Alerts = slices.Insert(i.Alerts, at, one)
}

// makeRoom gives up the last of the least important rows, if the new one is more
// important. Many small alerts must not hide a serious one.
func (i *Incident) makeRoom(one IncidentAlert) bool {
	at := 0
	for n := range i.Alerts {
		if i.Alerts[n].rank() <= i.Alerts[at].rank() {
			at = n
		}
	}
	old := i.Alerts[at]
	if old.Link == "chain" || one.rank() <= old.rank() && ParseSeverity(one.Severity) <= ParseSeverity(old.Severity) {
		return false
	}
	i.More += 1 + old.Repeats
	i.Alerts = slices.Delete(i.Alerts, at, at+1)
	return true
}

// rank puts the chain before its parts, and those before the rest.
func (a IncidentAlert) rank() int {
	severity := int(ParseSeverity(a.Severity))
	switch a.Link {
	case "chain":
		return 200 + severity
	case partOfChain:
		return 100 + severity
	}
	return severity
}

func (a IncidentAlert) last() time.Time {
	if a.Last != nil {
		return *a.Last
	}
	return a.Timestamp
}

func (a IncidentAlert) like(b IncidentAlert) bool {
	return a.Module == b.Module && a.Type == b.Type && a.Title == b.Title && a.Severity == b.Severity && a.Person == b.Person && a.Host == b.Host &&
		AddressKey(a.Address) == AddressKey(b.Address)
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
	proxy := chain.Metadata["linked_by"] == "source" && x.proxy(chain.Address())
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
		case (proxy || named[s.Kind] > 1) && count[at] < 2:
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
	i.record(IncidentChange{At: now, State: state, By: by, Note: note})
}

func (i *Incident) record(change IncidentChange) {
	i.Changes = append(i.Changes, change)
	if len(i.Changes) > 50 { // the first one stays
		i.Changes = slices.Delete(i.Changes, 1, 2)
	}
}

// Change closes or reopens an incident for a person.
func (x *Incidents) Change(id string, closed bool, by, note string) (Incident, error) {
	return x.edit(id, by, note, func(i *Incident, by, note string) error {
		if closed == (i.State == IncidentClosed) {
			return ErrIncidentState
		}
		state := IncidentReopened
		if closed {
			state = IncidentClosed
		}
		i.change(state, by, note, x.now().UTC())
		return nil
	})
}

// Assign names the person who works on an incident. An empty name means nobody.
func (x *Incidents) Assign(id, owner, by, note string) (Incident, error) {
	if owner = strings.TrimSpace(owner); owner != "" {
		if _, err := exceptionText("owner", owner, 1, 128); err != nil {
			return Incident{}, ErrIncidentOwner
		}
	}
	return x.edit(id, by, note, func(i *Incident, by, note string) error {
		if owner == i.Owner {
			return ErrIncidentState
		}
		state := "assigned"
		if owner == "" {
			state = "given back"
		}
		i.Owner = owner
		i.record(IncidentChange{At: x.now().UTC(), State: state, Owner: owner, By: by, Note: note})
		return nil
	})
}

func (x *Incidents) edit(id, by, note string, change func(i *Incident, by, note string) error) (Incident, error) {
	note = strings.TrimSpace(note)
	if note != "" {
		if _, err := exceptionText("note", note, 1, 300); err != nil {
			return Incident{}, ErrIncidentNote
		}
	}
	i, err := x.changeKept(id, func(i *Incident) error { return change(i, PlainText(by, 128), note) })
	if err != nil {
		return i, err
	}
	if err = x.Flush(); err == nil && x.path == "" {
		err = errors.New(x.Status().Problem) // it ends with the engine
	}
	return i, err
}

func (x *Incidents) changeKept(id string, change func(i *Incident) error) (Incident, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	at := slices.IndexFunc(x.list, func(i *Incident) bool { return i.ID == id })
	if at < 0 {
		return Incident{}, ErrNoIncident
	}
	i := x.list[at]
	if err := change(i); err != nil {
		return x.copyOf(i), err
	}
	x.dirty = true
	return x.copyOf(i), nil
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
