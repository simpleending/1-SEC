package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// incidentBench is the real way of an alert: pipeline, correlator, incidents.
type incidentBench struct {
	*Incidents
	t    *testing.T
	p    *AlertPipeline
	cfg  *Config
	tc   *ThreatCorrelator
	wait time.Duration // added to the clock of the incidents
}

func newIncidentBench(t *testing.T, change func(*Config)) *incidentBench {
	cfg := DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	if change != nil {
		change(cfg)
	}
	b := &incidentBench{t: t, cfg: cfg}
	b.start()
	return b
}

func (b *incidentBench) start() {
	b.p = NewAlertPipeline(zerolog.Nop(), 1000)
	b.tc = NewThreatCorrelator(zerolog.Nop(), b.p, nil)
	b.Incidents = OpenIncidents(b.cfg, b.p)
	b.now = func() time.Time { return time.Now().Add(b.wait) }
	b.p.AddHandler(b.Take)
}

func (b *incidentBench) alert(module string, severity Severity, ip string, details ...string) *Alert {
	e := NewSecurityEvent(module, module+"_found", severity, "what "+module+" saw")
	e.SourceIP = ip
	for i := 0; i < len(details); i += 2 {
		e.Details[details[i]] = details[i+1]
	}
	a := NewAlert(e, "what "+module+" saw", "")
	a.Timestamp = a.Timestamp.Add(b.wait)
	b.p.Process(a)
	b.tc.Ingest(a)
	return a
}

// chain makes the alerts of "Credential Attack → Lateral Movement".
func (b *incidentBench) chain(ip string, details ...string) {
	b.alert("auth_fortress", SeverityHigh, ip, details...)
	b.alert("network_guardian", SeverityHigh, ip, details...)
}

func (b *incidentBench) only() Incident {
	b.t.Helper()
	list := b.List("")
	if len(list) != 1 {
		b.t.Fatalf("%d incidents, want 1", len(list))
	}
	return list[0]
}

func asJSON(t *testing.T, v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func links(i Incident) string {
	var out []string
	for _, a := range i.Alerts {
		out = append(out, a.Module+":"+a.Link)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestChainNamesItsAlerts(t *testing.T) {
	b := newIncidentBench(t, nil)
	first := b.alert("auth_fortress", SeverityHigh, "203.0.113.7")
	second := b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	chains, _ := b.p.RelatedAlerts(first, time.Hour)
	if len(chains) != 1 || chains[0].Link != "chain" {
		t.Fatal("the alert does not find its chain:", chains)
	}
	parts, _ := b.p.RelatedAlerts(b.p.GetAlertByID(chains[0].ID), time.Hour)
	if len(parts) != 2 || !slices.ContainsFunc(parts, func(r RelatedAlert) bool { return r.ID == second.ID }) {
		t.Fatal("the chain does not find its alerts:", parts)
	}
}

func TestIncidentOpensOnlyForAChain(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.alert("auth_fortress", SeverityCritical, "203.0.113.7")
	b.alert("auth_fortress", SeverityHigh, "203.0.113.7")
	b.alert("network_guardian", SeverityHigh, "203.0.113.8") // somebody else
	if got := b.List(""); len(got) != 0 {
		t.Fatal("no chain, but an incident:", got)
	}
	b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	i := b.only()
	if i.State != IncidentOpen || i.Severity != "CRITICAL" || i.Title != "Credential Attack → Lateral Movement" || !strings.HasPrefix(i.ID, "inc-") ||
		fmt.Sprint(i.Steps) != "[T1110 Brute Force TA0008 Lateral Movement]" {
		t.Errorf("%+v", i)
	}
	if got := links(i); got != "auth_fortress:part of a chain auth_fortress:part of a chain network_guardian:part of a chain threat_correlator:chain" {
		t.Error(got)
	}
	// The severity of no alert changed.
	for _, a := range b.p.GetAlerts(SeverityInfo, 100) {
		if a.Module == "network_guardian" && a.Severity != SeverityHigh {
			t.Error("severity changed:", a.Severity)
		}
	}
}

func TestIncidentJoins(t *testing.T) {
	kim := []string{"user_id", "u-1", "username", "kim"}
	for name, c := range map[string]struct {
		chain   []string // address, then details
		later   []string
		low     bool
		want    string // link of the later alert
		people  int
		shared  []string
		proxies []string
	}{
		"same person elsewhere":              {chain: append([]string{"203.0.113.7"}, kim...), later: append([]string{"198.51.100.9"}, kim...), want: "person"},
		"same login on the same computer":    {chain: []string{"203.0.113.7", "username", "kim", "host_id", "web1"}, later: []string{"", "username", "kim", "host_id", "WEB1"}, want: "person"},
		"same login on another computer":     {chain: []string{"203.0.113.7", "username", "kim", "host_id", "web1"}, later: []string{"", "username", "kim", "host_id", "web2"}},
		"same name without a computer":       {chain: []string{"203.0.113.7", "username", "kim"}, later: []string{"198.51.100.9", "username", "kim"}},
		"same mail address":                  {chain: []string{"203.0.113.7", "username", "kim@example.com"}, later: []string{"198.51.100.9", "username", "kim@example.com"}, want: "person"},
		"same computer":                      {chain: []string{"203.0.113.7", "host_id", "web1"}, later: []string{"", "host_id", "web1"}, want: "host"},
		"small note on the same computer":    {chain: []string{"203.0.113.7", "host_id", "web1"}, later: []string{"", "host_id", "web1"}, low: true},
		"same public address":                {chain: []string{"203.0.113.7"}, later: []string{"203.0.113.7"}, want: "address"},
		"same IPv6 network":                  {chain: []string{"2001:db8:1:2::5"}, later: []string{"2001:db8:1:2:aaaa::9"}, want: "address"},
		"another IPv6 network":               {chain: []string{"2001:db8:1:2::5"}, later: []string{"2001:db8:1:3::5"}},
		"same address as IPv6":               {chain: []string{"203.0.113.7"}, later: []string{"::ffff:203.0.113.7"}, want: "address"},
		"same address, somebody else":        {chain: append([]string{"203.0.113.7"}, kim...), later: []string{"203.0.113.7", "user_id", "u-2"}, people: 1},
		"same private address":               {chain: []string{"10.0.0.5"}, later: []string{"10.0.0.5"}},
		"same address of a provider network": {chain: []string{"100.64.3.4"}, later: []string{"100.64.3.4"}},
		"same private IPv6":                  {chain: []string{"fd00::5"}, later: []string{"fd00::5"}},
		"private address and the person":     {chain: append([]string{"10.0.0.5"}, kim...), later: append([]string{"10.0.0.5"}, kim...), want: "person"},
		"shared address, known person":       {chain: append([]string{"203.0.113.7"}, kim...), later: []string{"203.0.113.7"}, shared: []string{"203.0.113.0/24"}},
		"proxy, known person":                {chain: append([]string{"203.0.113.7"}, kim...), later: []string{"203.0.113.7"}, proxies: []string{"203.0.113.7"}},
		"another tenant":                     {chain: append([]string{"203.0.113.7", "tenant_id", "a"}, kim...), later: append([]string{"203.0.113.7", "tenant_id", "b"}, kim...)},
		"something else":                     {chain: append([]string{"203.0.113.7", "host_id", "web1"}, kim...), later: []string{"198.51.100.9", "user_id", "u-3", "host_id", "web3"}},
		"the same tenant":                    {chain: append([]string{"203.0.113.7", "tenant_id", "a"}, kim...), later: append([]string{"203.0.113.7", "tenant_id", "a"}, kim...), want: "person"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newIncidentBench(t, func(cfg *Config) {
				cfg.Incidents.SharedAddresses, cfg.WebDoor.TrustedProxies = c.shared, c.proxies
			})
			b.chain(c.chain[0], c.chain[1:]...)
			severity := SeverityMedium
			if c.low {
				severity = SeverityLow
			}
			later := b.alert("network_guardian", severity, c.later[0], c.later[1:]...)
			i := b.only()
			got := ""
			for _, a := range i.Alerts {
				if a.ID == later.ID {
					got = a.Link
				}
			}
			if got != c.want || i.OtherPeople != c.people {
				t.Errorf("joined by %q, want %q; %d other people, want %d; %+v", got, c.want, i.OtherPeople, c.people, i.Subjects)
			}
		})
	}
}

// Everybody behind a proxy has its address.
func TestNoIncidentForAProxy(t *testing.T) {
	b := newIncidentBench(t, func(cfg *Config) { cfg.WebDoor.TrustedProxies = []string{"203.0.113.0/24"} })
	b.chain("203.0.113.7")
	b.chain("127.0.0.1")
	if s := b.Status(); s.Open != 0 || s.ChainsNotOpened != 2 {
		t.Errorf("%+v", s)
	}
}

// Two customers can each have a user 7.
func TestTenantsShareNoIncident(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7", "tenant_id", "a", "user_id", "7")
	b.chain("203.0.113.7", "tenant_id", "b", "user_id", "7")
	b.chain("203.0.113.7", "user_id", "7")
	tenants := ""
	for _, i := range b.List("") {
		if len(i.Alerts) != 3 {
			t.Errorf("tenant %q: %d alerts, want 3", i.Tenant, len(i.Alerts))
		}
		tenants += "[" + i.Tenant + "]"
	}
	if len(tenants) != len("[a][b][]") {
		t.Error("incidents of", tenants)
	}
}

// Behind a proxy two strangers look like one attacker.
func TestProxyChainNamesNoStranger(t *testing.T) {
	type alert struct {
		module  string
		details []string
	}
	kim, web1 := []string{"user_id", "kim"}, []string{"host_id", "web1"}
	for name, c := range map[string]struct {
		alerts []alert
		want   string // subjects of the incident
	}{
		"one person and a stranger":      {alerts: []alert{{"auth_fortress", kim}, {"network_guardian", nil}}},
		"one computer and a stranger":    {alerts: []alert{{"auth_fortress", web1}, {"network_guardian", nil}}},
		"two alerts that make no chain":  {alerts: []alert{{"auth_fortress", kim}, {"auth_fortress", kim}, {"network_guardian", nil}}},
		"two people":                     {alerts: []alert{{"auth_fortress", kim}, {"network_guardian", []string{"user_id", "lee"}}}},
		"the person links it too":        {alerts: []alert{{"auth_fortress", kim}, {"network_guardian", kim}}, want: "person kim true, address 203.0.113.7 false"},
		"the person, and a stranger too": {alerts: []alert{{"auth_fortress", []string{"user_id", "lee"}}, {"auth_fortress", kim}, {"network_guardian", kim}}, want: "person kim true, address 203.0.113.7 false"},
		"a computer of only one alert":   {alerts: []alert{{"auth_fortress", kim}, {"network_guardian", append(web1, kim...)}}, want: "person kim true, address 203.0.113.7 false, host web1 false"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newIncidentBench(t, func(cfg *Config) { cfg.WebDoor.TrustedProxies = []string{"203.0.113.0/24"} })
			for _, a := range c.alerts {
				b.alert(a.module, SeverityHigh, "203.0.113.7", a.details...)
			}
			if c.want == "" {
				if s := b.Status(); s.Open != 0 || s.ChainsNotOpened != 1 {
					t.Errorf("only the proxy links them: %+v %+v", s, b.List(""))
				}
				return
			}
			var got []string
			for _, s := range b.only().Subjects {
				got = append(got, fmt.Sprint(s.Kind, " ", s.Value, " ", s.Joins))
			}
			if strings.Join(got, ", ") != c.want {
				t.Error(got)
			}
		})
	}
}

func TestChainCountsNoAlertTwice(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7", "user_id", "u-1")
	b.alert("auth_fortress", SeverityHigh, "198.51.100.3", "user_id", "u-1")
	b.alert("network_guardian", SeverityHigh, "203.0.113.7", "user_id", "u-1") // shares a row
	b.alert("network_guardian", SeverityHigh, "198.51.100.3", "user_id", "u-1")
	if i := b.only(); i.AlertCount() != 7 || len(i.Alerts) != 6 {
		t.Errorf("%d alerts in %d rows, want 7 in 6", i.AlertCount(), len(i.Alerts))
	}
}

// Two victims of one attacker are not one person.
func TestIncidentOfSeveralPeople(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.alert("auth_fortress", SeverityHigh, "203.0.113.7", "user_id", "u-1")
	b.alert("auth_fortress", SeverityHigh, "203.0.113.7", "user_id", "u-2")
	b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	b.alert("network_guardian", SeverityHigh, "198.51.100.1", "user_id", "u-1")
	i := b.only()
	if i.AlertCount() != 4 || len(i.Subjects) != 3 || !i.Subjects[0].Joins || i.Subjects[1].Joins || i.Subjects[2].Joins {
		t.Errorf("%d alerts, %+v", i.AlertCount(), i.Subjects)
	}
	b.alert("network_guardian", SeverityHigh, "203.0.113.7", "user_id", "u-1") // the address and a known person
	if got := b.only(); got.AlertCount() != 5 || got.OtherPeople != 0 {
		t.Errorf("%d alerts, %d other", got.AlertCount(), got.OtherPeople)
	}
}

func TestExceptedAlertsOpenNoIncident(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.p.UseExceptions(OpenAlertExceptions(t.TempDir()))
	e := NewSecurityEvent("auth_fortress", "auth_fortress_found", SeverityHigh, "")
	e.SourceIP = "203.0.113.9"
	if _, _, err := b.p.Exceptions().Add(NewAlert(e, "what auth_fortress saw", ""), ExceptionRequest{Reason: "our own scanner", Author: "test"}); err != nil {
		t.Fatal(err)
	}
	if quiet := b.alert("auth_fortress", SeverityHigh, "203.0.113.9"); quiet.ExceptedBy == "" {
		t.Fatal("the exception does not work, so this test proves nothing")
	}
	b.alert("network_guardian", SeverityHigh, "203.0.113.9")
	if s := b.Status(); s.Open != 0 || s.ChainsNotOpened != 1 {
		t.Errorf("a quiet alert opened an incident: %+v", s)
	}
	// The same chain from another address opens one.
	b.chain("203.0.113.7")
	if i := b.only(); i.AlertCount() != 3 {
		t.Errorf("%+v", i.Alerts)
	}
}

func TestIncidentTimeLimit(t *testing.T) {
	b := newIncidentBench(t, func(cfg *Config) { cfg.Incidents.JoinFor = "2h" })
	b.chain("203.0.113.7")
	for range 3 { // each alert gives two more hours
		b.wait += 90 * time.Minute
		b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	}
	b.wait += 3 * time.Hour
	b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	if i := b.only(); i.AlertCount() != 6 {
		t.Errorf("%d alerts, want 6", i.AlertCount())
	}
	// Nothing goes on for ever.
	b = newIncidentBench(t, nil)
	b.chain("203.0.113.7")
	for range 35 {
		b.wait += 23 * time.Hour
		b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	}
	if i := b.only(); i.AlertCount() != 3+31 {
		t.Errorf("%d alerts, want 34", i.AlertCount())
	}
}

func TestIncidentCloseAndReopen(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7", "user_id", "u-1")
	id := b.only().ID
	if _, err := b.Change(id, true, "alice", "a planned\ntest"); !errors.Is(err, ErrIncidentNote) {
		t.Error("note with two lines:", err)
	}
	if _, err := b.Change("inc-000000000000", true, "alice", ""); !errors.Is(err, ErrNoIncident) {
		t.Error(err)
	}
	i, err := b.Change(id, true, "alice", "a planned test")
	if err != nil || i.State != IncidentClosed || i.Changes[1].By != "alice" || i.Changes[1].Note != "a planned test" {
		t.Fatalf("%+v %v", i, err)
	}
	if _, err := b.Change(id, true, "alice", ""); !errors.Is(err, ErrIncidentState) {
		t.Error("closed twice:", err)
	}
	// An ordinary alert neither joins nor reopens, and is counted.
	b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	if i := b.only(); i.State != IncidentClosed || i.AlertCount() != 3 || i.AfterClose != 1 {
		t.Errorf("%+v", i)
	}
	if i, err = b.Change(id, false, "alice", ""); err != nil || i.State != IncidentReopened {
		t.Fatal(i, err)
	}
	if _, err = b.Change(id, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	// A new chain about the same person does. It comes from another address, so
	// the correlator reports it.
	b.chain("198.51.100.3", "user_id", "u-1")
	i = b.only()
	last := i.Changes[len(i.Changes)-1]
	if i.State != IncidentReopened || last.By != "1-SEC" {
		t.Errorf("%+v", i)
	}
	if len(b.List("open")) != 1 || len(b.List("closed")) != 0 {
		t.Error("a reopened incident is an open one")
	}
}

func TestIncidentOwner(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7", "user_id", "u-1")
	id := b.only().ID
	if _, err := b.Assign(id, "anna\nbob", "alice", ""); !errors.Is(err, ErrIncidentOwner) {
		t.Error("name with two lines:", err)
	}
	if _, err := b.Assign(id, " ", "alice", ""); !errors.Is(err, ErrIncidentState) {
		t.Error("nobody works on it already:", err)
	}
	i, err := b.Assign(id, " anna ", "alice", "night shift")
	if err != nil || i.Owner != "anna" || i.State != IncidentOpen || i.Changes[1].What() != "assigned to anna" || i.Changes[1].By != "alice" || i.Changes[1].Note != "night shift" {
		t.Fatalf("%+v %v", i, err)
	}
	if i, err = b.Change(id, true, "anna", ""); err != nil || i.Owner != "anna" {
		t.Errorf("%+v %v", i, err)
	}
	if i, err = b.Assign(id, "", "alice", ""); err != nil || i.Owner != "" || i.State != IncidentClosed || i.Changes[3].What() != "given back" {
		t.Errorf("%+v %v", i, err)
	}
}

func TestIncidentsSurviveARestart(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7", "user_id", "u-1")
	b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	before := b.only()
	if got, _ := b.Get(before.ID); got.Alerts[0].Status != "OPEN" {
		t.Errorf("status of an alert: %q", got.Alerts[0].Status)
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	b.start()
	after := b.only()
	if x, y := asJSON(t, before), asJSON(t, after); x != y {
		t.Errorf("before %+v\nafter %+v", before, after)
	}
	if got, _ := b.Get(before.ID); got.Alerts[0].Status != "" {
		t.Error("an alert that is gone has a status")
	}
	b.alert("network_guardian", SeverityHigh, "198.51.100.9", "user_id", "u-1")
	if got := b.only(); got.AlertCount() != 5 {
		t.Errorf("%d alerts after the restart, want 5", got.AlertCount())
	}
	path := filepath.Join(b.cfg.Bus.DataDir, incidentsFile)
	for _, bad := range []string{"{", `{"version":2}`, `{"version":1,"incidents":[null]}`, `{"version":1,"incidents":[{"id":"inc-1","state":"lost"}]}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		b.start()
		b.chain("203.0.113.7")
		if s := b.Status(); s.Open != 1 || s.Problem == "" {
			t.Errorf("%s: %+v", bad, s)
		}
		if err := b.Flush(); err != nil {
			t.Error(err)
		}
		if data, _ := os.ReadFile(path); string(data) != bad {
			t.Errorf("a file that cannot be read was overwritten: %s", data)
		}
	}
}

// fullIncidents holds as much as it can, each incident about other subjects.
func fullIncidents(t testing.TB) *Incidents {
	cfg := DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	x := OpenIncidents(cfg, NewAlertPipeline(zerolog.Nop(), 1000))
	now := time.Now().UTC()
	for n := range maxIncidents {
		i := &Incident{ID: newIncidentID(), State: IncidentOpen, Severity: "HIGH", OpenedAt: now, LastAlert: now}
		for s := range maxIncidentSubjects {
			i.Subjects = append(i.Subjects, IncidentSubject{Kind: "person", Value: fmt.Sprintf("user-%d-%d@example.com", n, s), Joins: true})
		}
		for a := range maxIncidentAlerts {
			i.Alerts = append(i.Alerts, IncidentAlert{ID: fmt.Sprintf("%036d", n*1000+a), Timestamp: now, Severity: "HIGH", Module: "auth_fortress", Title: fmt.Sprint("a title with some words in it ", a), Link: "person"})
		}
		x.list = append(x.list, i)
		x.index(i)
	}
	return x
}

func alertAbout(ip, user string) *Alert {
	e := NewSecurityEvent("network_guardian", "found", SeverityHigh, "x")
	e.SourceIP = ip
	e.Details["username"] = user
	return NewAlert(e, "x", "")
}

// An alert costs the same with one incident and with 200.
func TestAlertLooksOnlyAtItsIncidents(t *testing.T) {
	x := fullIncidents(t)
	for user, want := range map[string]int{"stranger@example.com": 0, "user-7-3@example.com": 1} {
		a := alertAbout("198.51.100.77", user)
		if got := x.near("", incidentSubjects(a), time.Now()); len(got) != want {
			t.Errorf("%s: looks at %d incidents, want %d", user, len(got), want)
		}
		x.Take(a)
	}
	if got := x.list[7].AlertCount(); got != maxIncidentAlerts+1 {
		t.Error("the alert did not join:", got)
	}
	for range maxIncidents {
		x.removeOldest()
	}
	if len(x.about) != 0 {
		t.Errorf("%d subjects of removed incidents", len(x.about))
	}
}

func BenchmarkIncidentTake(b *testing.B) {
	x := fullIncidents(b)
	for name, user := range map[string]string{"stranger": "stranger@example.com", "joins": "user-7-3@example.com"} {
		a := alertAbout("198.51.100.77", user)
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				x.Take(a)
			}
		})
	}
}

// BenchmarkIncidentCopy is what an alert can wait for while a full list is saved.
func BenchmarkIncidentCopy(b *testing.B) {
	x := fullIncidents(b)
	for b.Loop() {
		for _, i := range x.list {
			_ = x.copyOf(i)
		}
	}
}

// The disk hangs: alerts, chains and questions go on, and the newest state is
// the last one that is written.
func TestIncidentsDoNotWaitForTheDisk(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7")
	writing, goOn := make(chan bool, 9), make(chan bool)
	b.write = func(path string, data []byte) error {
		writing <- true
		<-goOn
		return WritePrivateFile(path, data)
	}
	saved := make(chan error, 2)
	go func() { saved <- b.Flush() }()
	<-writing
	b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	b.chain("198.51.100.9", "user_id", "u-1")
	if s := b.Status(); s.Open != 2 || len(b.List("")) != 2 {
		t.Errorf("%+v", s)
	}
	go func() { saved <- b.Flush() }() // waits for the first one
	close(goOn)
	for range 2 {
		if err := <-saved; err != nil {
			t.Fatal(err)
		}
	}
	before := asJSON(t, b.List(""))
	b.start()
	if after := asJSON(t, b.List("")); before != after {
		t.Errorf("saved %s\nwant %s", after, before)
	}
}

func TestIncidentSaveIsTriedAgain(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7")
	b.write = func(string, []byte) error { return errors.New("disk full") }
	if i, err := b.Change(b.only().ID, true, "alice", ""); err == nil || i.State != IncidentClosed || b.Status().Problem == "" {
		t.Errorf("%v %+v", err, b.Status())
	}
	b.write = WritePrivateFile
	if err := b.Flush(); err != nil || b.Status().Problem != "" {
		t.Errorf("%v %+v", err, b.Status())
	}
	b.start()
	if b.only().State != IncidentClosed {
		t.Error("the change is lost")
	}
}

// The engine writes a new incident at once, in the background.
func TestNewIncidentIsSavedAtOnce(t *testing.T) {
	b := newIncidentBench(t, nil)
	e := &Engine{Incidents: b.Incidents, Logger: zerolog.Nop()}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan bool)
	written := make(chan bool, 9)
	b.write = func(path string, data []byte) error { written <- true; return WritePrivateFile(path, data) }
	go func() { e.saveNewIncidents(ctx); close(done) }()
	b.chain("203.0.113.7")
	select {
	case <-written:
	case <-time.After(20 * time.Second):
		t.Error("not saved within 20 seconds")
	}
	stop()
	<-done
}

func TestIncidentsAreBounded(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7")
	id := b.only().ID
	for range maxIncidentAlerts { // one loud alert takes one row
		b.alert("network_guardian", SeverityHigh, "203.0.113.7")
	}
	i := b.only()
	if len(i.Alerts) != 3 || i.AlertCount() != maxIncidentAlerts+3 || i.Alerts[1].Repeats != maxIncidentAlerts && i.Alerts[2].Repeats != maxIncidentAlerts {
		t.Errorf("%d rows for %d alerts", len(i.Alerts), i.AlertCount())
	}
	for n := range maxIncidentAlerts + 10 {
		e := NewSecurityEvent("network_guardian", "found", SeverityHigh, "x")
		e.SourceIP = "203.0.113.7"
		b.p.Process(NewAlert(e, fmt.Sprint("finding ", n), ""))
	}
	if i := b.only(); len(i.Alerts) != maxIncidentAlerts || i.More != 13 || i.AlertCount() != 2*maxIncidentAlerts+13 {
		t.Errorf("%d rows and %d more", len(i.Alerts), i.More)
	}
	for n := range maxIncidents + 5 {
		if n == 3 {
			if _, err := b.Change(id, true, "alice", ""); err != nil {
				t.Fatal(err)
			}
		}
		b.chain(fmt.Sprintf("198.51.%d.%d", n/200, 1+n%200))
	}
	if _, ok := b.Get(id); ok {
		t.Error("the closed incident should go first")
	}
	if s := b.Status(); s.Open != maxIncidents || s.Removed != 6 {
		t.Errorf("%+v", s)
	}
}

// Somebody can send many small alerts to hide a serious one.
func TestSeriousAlertGetsARow(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7")
	parts := links(b.only())
	flood := func(name string, severity Severity, n int) {
		for i := range n {
			e := NewSecurityEvent("network_guardian", "found", severity, "x")
			e.SourceIP = "203.0.113.7"
			b.p.Process(NewAlert(e, fmt.Sprint(name, i), ""))
		}
	}
	serious := func() (n int) {
		for _, a := range b.only().Alerts {
			if a.Severity == "CRITICAL" && a.Link == "address" {
				n++
			}
		}
		return n
	}
	flood("small ", SeverityLow, 2*maxIncidentAlerts)
	flood("serious ", SeverityCritical, 20)
	flood("small again ", SeverityMedium, maxIncidentAlerts)
	if i := b.only(); serious() != 20 || len(i.Alerts) != maxIncidentAlerts || i.AlertCount() != 3+3*maxIncidentAlerts+20 {
		t.Errorf("%d serious rows of 20; %d rows for %d alerts", serious(), len(i.Alerts), i.AlertCount())
	}
	// A new chain keeps its alerts too, and the first chain never goes.
	flood("serious too ", SeverityCritical, 2*maxIncidentAlerts)
	b.alert("supply_chain", SeverityMedium, "203.0.113.7") // the third module makes another chain
	got := links(b.only())
	for _, part := range strings.Fields(parts + " supply_chain:part") {
		if !strings.Contains(got, part) {
			t.Error("no row for", part)
		}
	}
	if i := b.only(); len(i.Alerts) != maxIncidentAlerts || len(i.Chains) != 2 {
		t.Errorf("%d rows, chains %v", len(i.Alerts), i.Chains)
	}
}

// One customer has a whole /64 and can take another address for each step.
func TestOneNetworkIsOneIncident(t *testing.T) {
	b := newIncidentBench(t, nil)
	for n := range 20 {
		b.chain(fmt.Sprintf("2001:db8:1:2::%x", n+1))
	}
	if i := b.only(); len(i.Alerts) != 2+20 || i.AlertCount() != 60 {
		t.Errorf("%d rows for %d alerts", len(i.Alerts), i.AlertCount())
	}
}

// A flood of one kind takes its own room.
func TestFloodPushesOutNoOtherIncident(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.1", "tenant_id", "quiet")
	b.chain("203.0.113.2", "user_id", "u-1")
	b.chain("203.0.113.3", "host_id", "web1")
	rare := b.List("")
	for n := range maxIncidents + 20 {
		b.chain(fmt.Sprintf("198.51.%d.%d", n/200, 1+n%200))
	}
	for _, i := range rare {
		if _, ok := b.Get(i.ID); !ok {
			t.Errorf("addresses pushed out the incident of tenant %q about %+v", i.Tenant, i.Subjects)
		}
	}
	// One tenant with many subjects does not push out another either.
	b = newIncidentBench(t, nil)
	b.chain("203.0.113.1", "tenant_id", "quiet")
	b.chain("203.0.113.2", "tenant_id", "quiet")
	for n := range maxIncidents + 20 {
		b.chain("10.0.0.1", "tenant_id", "loud", "user_id", fmt.Sprint("u-", n), "host_id", fmt.Sprint("h-", n))
	}
	quiet := 0
	for _, i := range b.List("") {
		if i.Tenant == "quiet" {
			quiet++
		}
	}
	if s := b.Status(); quiet != 2 || s.Open != maxIncidents || s.Removed == 0 {
		t.Errorf("%d incidents of the quiet tenant, want 2: %+v", quiet, s)
	}
}

// The correlator works behind the alerts.
func TestIncidentTakesWhatCameBeforeTheChainAlert(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.alert("auth_fortress", SeverityHigh, "203.0.113.7")
	e := NewSecurityEvent("network_guardian", "x", SeverityHigh, "x")
	e.SourceIP = "203.0.113.7"
	two := NewAlert(e, "x", "")
	b.p.Process(two)
	between := NewAlert(e, "between", "")
	b.p.Process(between)
	b.tc.Ingest(two)
	if i := b.only(); !slices.ContainsFunc(i.Alerts, func(a IncidentAlert) bool { return a.ID == between.ID && a.Link == "address" }) {
		t.Errorf("%+v", i.Alerts)
	}
}

func TestIncidentKeepsNoSecret(t *testing.T) {
	b := newIncidentBench(t, nil)
	b.chain("203.0.113.7", "session_id", "sess-4711", "command_line", "mysql -psecretword")
	e := NewSecurityEvent("network_guardian", "x", SeverityHigh, "x")
	e.SourceIP = "203.0.113.7"
	b.p.Process(NewAlert(e, "key AKIAIOSFODNN7EXAMPLE used", ""))
	_ = b.Flush()
	data, err := os.ReadFile(filepath.Join(b.cfg.Bus.DataDir, incidentsFile))
	if err != nil || !strings.Contains(string(data), "[token]") {
		t.Fatal(string(data), err)
	}
	for _, secret := range []string{"sess-4711", "secretword", "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(string(data), secret) {
			t.Error("stored:", secret)
		}
	}
}

func TestIncidentSettings(t *testing.T) {
	for _, bad := range []IncidentConfig{{JoinFor: "59m"}, {JoinFor: "8d"}, {JoinFor: "soon"}, {JoinFor: "-2h"}, {SharedAddresses: []string{"office"}}, {SharedAddresses: []string{"0.0.0.0/0"}}} {
		cfg := DefaultConfig()
		cfg.Incidents = bad
		if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, " "), "incidents.") || strings.Contains(strings.Join(errs, " "), "trusted_proxies") {
			t.Errorf("%+v: %v", bad, errs)
		}
	}
	cfg := DefaultConfig()
	cfg.Incidents = IncidentConfig{JoinFor: "7d", SharedAddresses: []string{"203.0.113.0/24", "2001:db8::1"}}
	if _, errs := cfg.Validate(); strings.Contains(strings.Join(errs, " "), "incidents") {
		t.Error(errs)
	}
	cfg.Incidents.Off = true
	if x := OpenIncidents(cfg, nil); x != nil || x.Status().Enabled || x.Flush() != nil {
		t.Error("switched off, but there")
	}
	cfg = DefaultConfig()
	cfg.Bus.DataDir = ""
	if s := OpenIncidents(cfg, NewAlertPipeline(zerolog.Nop(), 10)).Status(); !s.Enabled || s.Problem == "" {
		t.Errorf("nothing says that incidents end with the engine: %+v", s)
	}
}
