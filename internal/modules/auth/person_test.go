package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var historyOn = map[string]map[string]any{ModuleName: {"sign_in_history": map[string]any{"enabled": true}}}

func habit(who string) (s []step) {
	for range 20 {
		s = append(s, signIn(24*time.Hour, atHome, who, "country", "DE", "agent", onWindows))
	}
	return s
}

// A sign-in page takes any case, and often the mail address or the short name.
func TestAnotherSpellingIsTheSamePerson(t *testing.T) {
	far := func(after time.Duration, typed string) step {
		return signIn(after, elsewhere, "ana", "country", "VN", "agent", onLinux, "username", typed)
	}
	reset := factor(0, atWork, "ana", "mfa_factors_reset", "desk")
	wrong := func(more map[string]any, names ...string) (s []step) {
		for i := range 76 {
			d := map[string]any{"username": names[i%len(names)], "reason": "wrong password"}
			for k, v := range more {
				d[k] = v
			}
			s = append(s, step{10 * time.Minute, "auth_failure", elsewhere, d})
		}
		return s
	}
	withID := map[string]any{"user_id": "id-ana"}
	for _, typed := range []string{"ana@corp.example", "Ana@Corp.example", "ana", "ANA"} {
		if got := replay(t, historyOn, slices.Concat(habit("ana"), []step{far(48*time.Hour, typed)})); !slices.Equal(got, []string{"MEDIUM new_sign_in_place"}) {
			t.Errorf("%s: new country and device: %q", typed, got)
		}
		if got := replay(t, historyOn, slices.Concat(habit("ana"), []step{far(time.Hour, typed)})); !slices.Equal(got, []string{"MEDIUM distant_login"}) {
			t.Errorf("%s: too far away: %q", typed, got)
		}
		if got := replay(t, nil, slices.Concat(usual("ana"), []step{reset, far(time.Hour, typed)})); !slices.Contains(got, "HIGH mfa_removed") {
			t.Errorf("%s: after the desk removed a factor: %q", typed, got)
		}
		home := signIn(time.Hour, atHome, "ana", "country", "DE", "agent", onWindows, "username", typed)
		if got := replay(t, historyOn, slices.Concat(habit("ana"), []step{home})); len(got) != 0 {
			t.Errorf("%s: an ordinary sign-in: %q", typed, got)
		}
	}
	for name, steps := range map[string][]step{
		"one spelling":              wrong(withID, "ana"),
		"four spellings, one ID":    wrong(withID, "ana", "Ana", "ana@corp.example", "ANA@corp.example"),
		"four spellings without ID": wrong(nil, "ana", "Ana", "aNA", "ANA"),
	} {
		if got := replay(t, nil, steps); !slices.Contains(got, "MEDIUM slow_brute_force") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// The failures name nobody by ID, the sign-in does.
	steps := slices.Concat(usual("ana"), wrong(nil, "ANA@corp.example", "ana@corp.example"), []step{signIn(time.Minute, elsewhere, "ana", "country", "DE")})
	if got := replay(t, nil, steps); !slices.Contains(got, "HIGH post_bruteforce_login") {
		t.Errorf("guessed after failures without an ID: %q", got)
	}
}

// An app can send only the ID of a person. Old tokens are no guesses, wrong
// passwords are.
func TestFailuresWithAnIDOnly(t *testing.T) {
	for reason, want := range map[string]bool{"token expired": false, "token_expired": false, "The access token is expired": false, "expired JWT": false, "wrong password": true, "": true} {
		var steps []step
		for i := range 60 { // one address of a mobile network, or of one attacker
			steps = append(steps, step{10 * time.Second, "auth_failure", elsewhere, map[string]any{"user_id": fmt.Sprint("u", i), "reason": reason}})
		}
		if got := replay(t, nil, steps); slices.Contains(got, "CRITICAL password_spray") != want || !want && len(got) != 0 {
			t.Errorf("%q: %q", reason, got)
		}
	}
}

func TestTwoPeopleStayTwo(t *testing.T) {
	type who = map[string]any
	on := func(source string, details who) *core.SecurityEvent {
		return &core.SecurityEvent{Type: "auth_success", Source: source, Details: details}
	}
	for name, tc := range map[string]struct {
		same  bool
		first *core.SecurityEvent
		then  []*core.SecurityEvent // the last one is compared
	}{
		"upper and lower case":             {true, on("app", who{"username": "ana"}), []*core.SecurityEvent{on("app", who{"username": "ANA"})}},
		"one ID, two names":                {true, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app", who{"username": "ana@x.example", "user_id": "7"})}},
		"the ID alone":                     {true, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app", who{"user_id": "7"})}},
		"the name alone, after the ID":     {true, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app", who{"username": "Ana"})}},
		"an address at two services":       {true, on("app", who{"username": "ana@x.example", "user_id": "7"}), []*core.SecurityEvent{on("hr", who{"username": "Ana@x.example", "user_id": "k9"})}},
		"two parts of one service":         {true, on("app-login", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app-profile", who{"username": "ana", "user_id": "7"})}},
		"Windows, by its own ID":           {true, on("win", who{"username": "ana", "user_sid": "S-1-5-21-1-2-3-1104"}), []*core.SecurityEvent{on("win", who{"username": "ana@corp.example", "user_sid": "S-1-5-21-1-2-3-1104"})}},
		"Linux knows Ana and ana":          {false, on("host", who{"username": "ana", core.LogKind: "auth"}), []*core.SecurityEvent{on("host", who{"username": "Ana", core.LogKind: "auth"})}},
		"Linux, with the name as ID":       {false, on("host", who{"username": "ana", "user_id": "ana", core.LogKind: "auth"}), []*core.SecurityEvent{on("host", who{"username": "Ana", "user_id": "Ana", core.LogKind: "auth"})}},
		"two domains":                      {false, on("app", who{"username": "ana@x.example"}), []*core.SecurityEvent{on("app", who{"username": "ana@y.example"})}},
		"the same ID at two services":      {false, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("shop", who{"username": "bo", "user_id": "7"})}},
		"the same ID alone at two":         {false, on("app", who{"user_id": "7"}), []*core.SecurityEvent{on("shop", who{"user_id": "7"})}},
		"an admin at each of two":          {false, on("app", who{"username": "admin", "user_id": "1a"}), []*core.SecurityEvent{on("shop", who{"username": "admin", "user_id": "9c"})}},
		"two tenants of one service":       {false, on("idp", who{"username": "ana", "user_id": "7", "tenant_id": "a"}), []*core.SecurityEvent{on("idp", who{"username": "ana", "user_id": "7", "tenant_id": "b"})}},
		"the name went to somebody else":   {false, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app", who{"username": "ana.old", "user_id": "7"}), on("app", who{"username": "ana", "user_id": "8"})}},
		"and then the name alone":          {false, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app", who{"username": "ana", "user_id": "8"}), on("app", who{"username": "ana"})}},
		"the first owner is still himself": {true, on("app", who{"username": "ana", "user_id": "7"}), []*core.SecurityEvent{on("app", who{"username": "ana", "user_id": "8"}), on("app", who{"username": "ana.old", "user_id": "7"})}},
	} {
		f := &Fortress{people: newPersonBook(nil)}
		first, last := f.person(tc.first), ""
		for _, e := range tc.then {
			last = f.person(e)
		}
		if (first == last) != tc.same {
			t.Errorf("%s: want one person: %v", name, tc.same)
		}
	}
	f := &Fortress{people: newPersonBook(nil)}
	for _, id := range []string{"", "x"} { // an attacker can invent names, but not IDs
		f.person(on("app", who{"username": "nobody" + id}))
	}
	if f.people.known.Len() != 0 {
		t.Error("a name that nobody owns is kept")
	}
}

// The history must find a person again after a restart, also in a file that an
// earlier version wrote with the name as it was typed.
func TestHistoryFindsThePersonAgain(t *testing.T) {
	file := filepath.Join(t.TempDir(), "history.json")
	on := map[string]map[string]any{ModuleName: {"sign_in_history": map[string]any{"enabled": true, "state_file": file}}}
	now := func(typed string) []step {
		return []step{signIn(48*time.Hour, elsewhere, "ana", "country", "VN", "agent", onLinux, "username", typed)}
	}
	replay(t, on, habit("ana"))
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	start := []step{{20 * 24 * time.Hour, "logout", "", map[string]any{}}} // fake time starts anew
	for _, typed := range []string{"ana@corp.example", "ANA"} {
		if got := replay(t, on, slices.Concat(start, now(typed))); !slices.Equal(got, []string{"MEDIUM new_sign_in_place"}) {
			t.Errorf("after a restart, typed %s: %q", typed, got)
		}
		if err := os.WriteFile(file, saved, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var stored map[string]any
	if err := json.Unmarshal(saved, &stored); err != nil {
		t.Fatal(err)
	}
	people := stored["people"].(map[string]any)
	if len(people) != 1 {
		t.Fatalf("%d people", len(people))
	}
	e := &core.SecurityEvent{ObservationOnly: true, Details: map[string]any{}}
	for key, p := range people {
		record := p.(map[string]any)
		delete(record, "names")
		delete(record, "ids")
		delete(people, key)
		people[historyKey(core.HistoryKey(e, "Ana@Corp.example", ""))] = record
		break
	}
	old, _ := json.Marshal(stored)
	if err := os.WriteFile(file, old, 0o600); err != nil {
		t.Fatal(err)
	}
	// The first event has the old spelling, as the service keeps it. Later ones may differ.
	steps := slices.Concat(start, []step{signIn(0, atHome, "ana", "country", "DE", "agent", onWindows, "username", "Ana@Corp.example")}, now("ana"))
	if got := replay(t, on, steps); !slices.Equal(got, []string{"MEDIUM new_sign_in_place"}) {
		t.Errorf("a file of an earlier version: %q", got)
	}
}

func TestTwoAccountsWithOneName(t *testing.T) {
	event := func(after time.Duration, kind, from, sid string) step {
		d := map[string]any{"username": "Administrator", "logon_type": "3", "hostname": "SRV1"}
		if sid != "" {
			d["user_sid"] = sid
		}
		return step{after, kind, from, d}
	}
	const local, domain = "S-1-5-21-9-9-9-500", "S-1-5-21-1-2-3-500"
	before := func(last string) []step {
		return []step{event(0, "auth_success", "10.0.0.6", local), event(0, "auth_success", "10.0.0.5", domain), event(time.Hour, "auth_success", "10.0.0.5", last)}
	}
	guess := times(30, event(10*time.Minute, "auth_failure", elsewhere, ""))
	for _, last := range []string{local, domain} {
		for _, opened := range []string{local, domain} {
			if got := replay(t, nil, slices.Concat(before(last), guess, []step{event(time.Minute, "auth_success", elsewhere, opened)})); !slices.Contains(got, "HIGH post_bruteforce_login") {
				t.Errorf("%s signed in last, %s was opened: %q", last, opened, got)
			}
		}
		// The owners go on working from their own computers.
		if got := replay(t, nil, slices.Concat(before(last), guess, []step{event(time.Minute, "auth_success", "10.0.0.6", local), event(0, "auth_success", "10.0.0.5", domain)})); slices.Contains(got, "HIGH post_bruteforce_login") {
			t.Errorf("the owners signed in: %q", got)
		}
	}
}

// Entra may write zeros for a name that does not exist.
func TestZerosAreNobody(t *testing.T) {
	zeros := func(n int, pause time.Duration, from func(int) string) (steps []step) {
		for i := range n {
			steps = append(steps, step{pause, "auth_failure", from(i), map[string]any{"provider": "entra", "username": fmt.Sprintf("guess%d@corp.example", i), "user_id": "00000000-0000-0000-0000-000000000000"}})
		}
		return steps
	}
	if got := replay(t, nil, zeros(60, 8*time.Second, func(int) string { return elsewhere })); !slices.Contains(got, "CRITICAL password_spray") {
		t.Errorf("60 names from one address: %q", got)
	}
	if got := replay(t, nil, zeros(24, 30*time.Minute, func(i int) string { return fmt.Sprintf("198.51.%d.7", i) })); len(got) != 0 {
		t.Errorf("typing mistakes of 24 people: %q", got)
	}
}
