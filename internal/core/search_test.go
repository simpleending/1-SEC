package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/racetest"
	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

func search(t *testing.T, bus *EventBus, query string) ([]map[string]any, Searched) {
	t.Helper()
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseSearch(q, time.Now(), 50)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	found, s, err := bus.SearchEvents(context.Background(), f, []string{"configured-key"})
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return found, s
}

func storeEvent(t *testing.T, bus *EventBus, address, user, kind, summary string, severity Severity, details map[string]any) string {
	t.Helper()
	e := NewSecurityEvent("auth_fortress", kind, severity, summary)
	e.SourceIP = address
	for k, v := range details {
		e.Details[k] = v
	}
	if user != "" {
		e.Details["username"] = user
	}
	if err := bus.PublishEvent(e); err != nil {
		t.Fatal(err)
	}
	return e.ID
}

func ids(found []map[string]any) string {
	var out []string
	for _, e := range found {
		out = append(out, e["summary"].(string))
	}
	return strings.Join(out, ",")
}

func TestSearchFindsStoredEvents(t *testing.T) {
	bus, _, _ := historyBus(t, &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, 100)
	if found, s := search(t, bus, ""); len(found) != 0 || !s.Complete || s.Records != 0 {
		t.Fatal("an empty store", found, s)
	}
	storeEvent(t, bus, "198.51.100.7", "Backup", "login_failure", "a", SeverityLow, nil)
	storeEvent(t, bus, "::ffff:198.51.100.7", "root", "login_failure", "b", SeverityHigh, map[string]any{"note": `says "hello" <here> Ünal`})
	time.Sleep(30 * time.Millisecond)
	middle := time.Now()
	time.Sleep(30 * time.Millisecond)
	storeEvent(t, bus, "2001:db8::1", "backup", "sudo", "c", SeverityInfo, map[string]any{"target_ip": "203.0.113.5", "pid": 4242})
	storeEvent(t, bus, "", "", "file_change", "d", SeverityInfo, map[string]any{"sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"})

	stamp := url.QueryEscape(middle.Format(time.RFC3339Nano))
	for query, want := range map[string]string{
		"":                   "d,c,b,a",
		"ip=198.51.100.7":    "b,a",
		"ip=198.51.100.0/24": "b,a",
		"ip=198.51.100.70":   "",
		"ip=2001:db8::/64":   "c",
		"ip=203.0.113.5":     "c",
		"user=backup":        "c,a",
		"user=back":          "",
		"type=sudo":          "c",
		"type=auth_failure":  "b,a", // the other name of login_failure
		"type=auth_success":  "",
		"module=auth_fortress&type=sudo&user=backup": "c",
		"module=network_guardian":                    "",
		"min_severity=high":                          "b",
		"min_severity=LOW":                           "b,a",
		"text=HELLO":                                 "b",
		"text=" + url.QueryEscape(`"hello" <HERE>`):  "b",
		"text=%C3%BCnal":                             "b",
		"text=4242":                                  "c",
		"text=9f86d081884c7d659a2feaa0":              "d",
		"text=username":                              "", // a name of a field is no content
		"since=" + stamp:                             "d,c",
		"until=" + stamp:                             "b,a",
		"since=1h":                                   "d,c,b,a",
		"until=1h":                                   "",
		"since=2099-01-01":                           "",
	} {
		if found, s := search(t, bus, query); ids(found) != want || !s.Complete {
			t.Errorf("%q found %q, not %q (%+v)", query, ids(found), want, s)
		}
	}
	if _, s := search(t, bus, "user=root"); s.Records != 4 || s.Bytes == 0 || s.From == nil || s.Oldest == nil || s.To.Before(*s.From) {
		t.Errorf("does not say how much it read: %+v", s)
	}
}

func TestSearchPagesWithoutGapsOrRepeats(t *testing.T) {
	if racetest.Slow > 1 {
		t.Skip("too slow for the time limit of the product; the other builds run it")
	}
	bus, _, _ := historyBus(t, &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, 100)
	old := strings.Repeat("x", 3000)
	var want []string
	for i := range 137 {
		name := fmt.Sprint("n", i)
		storeEvent(t, bus, "198.51.100.7", "", "login_failure", name, SeverityLow, map[string]any{"fill": old})
		want = append([]string{name}, want...)
	}
	var got []string
	before := ""
	for range 30 {
		found, s := search(t, bus, "limit=10&before="+before)
		for _, e := range found {
			got = append(got, e["summary"].(string))
		}
		if s.Complete != (s.Next == "") {
			t.Fatalf("%+v", s)
		}
		if before = s.Next; before == "" {
			break
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%d of %d: %v", len(got), len(want), got)
	}
}

func TestSearchHidesCredentials(t *testing.T) {
	bus, _, _ := historyBus(t, &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, 100)
	e := NewSecurityEvent("api_fortress", "http_request", SeverityInfo, "call with configured-key")
	e.RawData = []byte("password=raw-secret-1")
	e.Details = map[string]any{
		"path": "/login", "headers": map[string]any{"Authorization": "Bearer header-secret-2", "Cookie": "sid=cookie-secret-3", "Accept": "text/html"},
		"body": "user=bob&password=body-secret-4", "command": "mysql -pcmd-secret-5 shop", "password": "field-secret-6", "session_id": "session-secret-7",
	}
	if err := bus.PublishEvent(e); err != nil {
		t.Fatal(err)
	}
	found, _ := search(t, bus, "")
	data, _ := json.Marshal(found)
	for _, secret := range []string{"configured-key", "raw-secret-1", "cmF3LXNlY3JldC0x", "header-secret-2", "cookie-secret-3", "body-secret-4", "cmd-secret-5", "field-secret-6", "session-secret-7"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("shows %s: %s", secret, data)
		}
		if hits, _ := search(t, bus, "text="+url.QueryEscape(secret)); len(hits) != 0 {
			t.Errorf("the search confirms the guess %s", secret)
		}
	}
	if hits, _ := search(t, bus, "text=text/html"); len(hits) != 1 {
		t.Error("ordinary content is hidden too")
	}
}

func TestSearchRefusesWrongQuestions(t *testing.T) {
	for _, query := range []string{"usr=bob", "limit=0", "limit=1001", "limit=x", "ip=bob", "ip=1.2.3.4/99", "min_severity=loud", "text=a", "since=yesterday",
		"since=-5h", "since=0s", "since=2027-02-31", "since=1h&until=2h", "user=a&user=b", "text=" + strings.Repeat("x", 301), "text=%ff%fe"} {
		q, _ := url.ParseQuery(query)
		if _, err := ParseSearch(q, time.Now(), 50); !errors.Is(err, ErrSearchRequest) {
			t.Errorf("%q: %v", query, err)
		}
	}
	bus, _, _ := historyBus(t, &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, 100)
	storeEvent(t, bus, "", "", "x", "x", SeverityInfo, nil)
	if _, _, err := bus.SearchEvents(context.Background(), SearchFilter{Limit: 5, Before: "a"}, nil); !errors.Is(err, ErrSearchRequest) {
		t.Error(err)
	}
	bus.searching.Lock()
	if _, _, err := bus.SearchEvents(context.Background(), SearchFilter{Limit: 5}, nil); !errors.Is(err, ErrSearchBusy) {
		t.Error("two searches at a time:", err)
	}
	bus.searching.Unlock()
}

func TestSearchStopsInTimeAndSaysSo(t *testing.T) {
	bus, _, _ := historyBus(t, &BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, 100)
	for i := range 3 {
		storeEvent(t, bus, "", "", "x", fmt.Sprint("n", i), SeverityInfo, nil)
	}
	old := searchTime
	defer func() { searchTime = old }()
	searchTime = -1
	found, s := search(t, bus, "")
	if len(found) != 0 || s.Complete || s.Stopped != "time" || s.Next == "" {
		t.Fatalf("%v %+v", found, s)
	}
	searchTime = old
	if found, _ := search(t, bus, "before="+s.Next); ids(found) != "n2,n1,n0" {
		t.Fatal("the next page does not go on there", ids(found))
	}
}

func TestSearchAlerts(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 100)
	for i := range 5 {
		a := loginAlert(fmt.Sprintf("198.51.100.%d", i), fmt.Sprint("user", i%2), "brute_force", SeverityHigh)
		a.Description = fmt.Sprint("line ", i)
		p.Process(a)
	}
	ask := func(query string) ([]*Alert, Searched) {
		q, _ := url.ParseQuery(query)
		f, err := ParseSearch(q, time.Now(), 100)
		if err != nil {
			t.Fatal(err)
		}
		found, s, err := p.SearchAlerts(f)
		if err != nil {
			t.Fatal(err)
		}
		return found, s
	}
	for query, want := range map[string]int{"ip=198.51.100.3": 1, "user=USER1": 2, "text=line 4": 1, "since=1h": 5, "until=1h": 0, "type=brute_force": 5,
		"type=x": 0, "min_severity=CRITICAL": 0, "module=auth_fortress&user=user0&ip=198.51.100.0/24": 3} {
		if found, s := ask(strings.ReplaceAll(query, " ", "+")); len(found) != want || !s.Complete {
			t.Errorf("%s: %d %+v", query, len(found), s)
		}
	}
	first, s := ask("user=user0&limit=2")
	if len(first) != 2 || s.Complete || s.Next != first[1].ID {
		t.Fatalf("%d %+v", len(first), s)
	}
	if rest, s := ask("user=user0&limit=2&before=" + s.Next); len(rest) != 1 || !s.Complete {
		t.Fatalf("%d %+v", len(rest), s)
	}
	if _, _, err := p.SearchAlerts(SearchFilter{Limit: 1, Before: "gone"}); !errors.Is(err, ErrSearchRequest) {
		t.Fatal(err)
	}
}

func TestKeepLimitsOfTheEventStore(t *testing.T) {
	dir := t.TempDir()
	limits := func(keep KeepConfig) (events, alerts *nats.StreamInfo) {
		bus, err := NewEventBus(&BusConfig{Embedded: true, Port: -1, DataDir: dir, Keep: keep}, zerolog.Nop())
		if err != nil {
			t.Fatal(err)
		}
		defer bus.Close()
		if keep == (KeepConfig{}) {
			storeEvent(t, bus, "", "", "x", "x", SeverityInfo, nil)
		}
		events, _ = bus.js.StreamInfo(eventStreamName)
		alerts, _ = bus.js.StreamInfo(alertStreamName)
		return events, alerts
	}
	e, a := limits(KeepConfig{})
	if e.Config.MaxAge != 7*24*time.Hour || e.Config.MaxBytes != 1<<30 || a.Config.MaxAge != 30*24*time.Hour || a.Config.MaxBytes != 512<<20 {
		t.Fatal("an update changes what is kept", e.Config, a.Config)
	}
	if (KeepConfig{}).storeLimit() != 4<<30 {
		t.Fatal("the store limit changed")
	}
	e, a = limits(KeepConfig{EventsDays: 90, EventsMB: 20480, AlertsDays: 365})
	if e.Config.MaxAge != 90*24*time.Hour || e.Config.MaxBytes != 20<<30 || a.Config.MaxAge != 365*24*time.Hour || a.Config.MaxBytes != 512<<20 || e.State.Msgs != 1 {
		t.Fatal(e.Config, a.Config, e.State)
	}
	for _, bad := range []KeepConfig{{EventsDays: -1}, {EventsMB: 1}, {AlertsDays: 4000}, {AlertsMB: 2 << 20}} {
		if bad.validate() == nil {
			t.Errorf("%+v is accepted", bad)
		}
	}
}

// A refused visitor knows only a number, and the owner must find the request.
func TestSearchFindsTheNumberOfARefusal(t *testing.T) {
	e := NewSecurityEvent("web_door", "web_door_unsure", SeverityLow, "x")
	e.RequestID = "5f2b8c1d9e0a7b34"
	data, _ := json.Marshal(e)
	msg := &nats.Msg{Subject: "sec.events.web_door.web_door_unsure", Data: data}
	for text, want := range map[string]bool{"5F2B8c1d9e0a7b34": true, "5f2b8c1d9e0a7b35": false} {
		f := SearchFilter{Text: text}
		if got := f.matchEvent(msg, [][]byte{jsonNeedle(text)}, nil); (got != nil) != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}
