package auth

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	onWindows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	onWinNext = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"
	onIPhone  = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1"
	onLinux   = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
)

func TestSignInFromANewPlace(t *testing.T) {
	habit := func(who string) (steps []step) { // three weeks at home and at work
		for range 10 {
			steps = append(steps, signIn(24*time.Hour, atHome, who, "country", "DE", "agent", onWindows),
				signIn(24*time.Hour, atWork, who, "country", "DE", "agent", onIPhone))
		}
		return steps
	}
	then := func(before []step, more ...step) []step { return slices.Concat(before, more) }
	wrong := func(n int) (steps []step) {
		for range n {
			steps = append(steps, step{10 * time.Minute, "auth_failure", elsewhere, map[string]any{"username": "ana@corp.example", "reason": "wrong password"}})
		}
		return steps
	}
	reset := step{24 * time.Hour, "password_reset", "10.0.0.5", map[string]any{"username": "ana@corp.example", "user_id": "id-ana", "initiated_by": "desk"}}
	listed := step{time.Hour, "provider_warning", elsewhere, map[string]any{"warning": "listed_address", "username": "ana@corp.example"}}
	far := func(after time.Duration, more ...any) step {
		return signIn(after, elsewhere, "ana", append([]any{"country", "VN"}, more...)...)
	}
	const low, medium, high = "LOW new_sign_in_place", "MEDIUM new_sign_in_place", "HIGH new_sign_in_place"
	var group []step
	for range 20 {
		group = append(group, step{24 * time.Hour, "logout", "", map[string]any{}})
		for i := range 12 {
			group = append(group, signIn(0, atHome, fmt.Sprint("p", i), "country", "DE", "agent", onWindows))
		}
	}
	group = append(group, step{48 * time.Hour, "logout", "", map[string]any{}})
	for i := range 12 {
		group = append(group, signIn(time.Minute, elsewhere, fmt.Sprint("p", i), "country", "VN", "agent", onWindows))
	}
	for name, tc := range map[string]struct {
		steps []step
		want  string
	}{
		"new country and device":             {then(habit("ana"), far(48*time.Hour, "agent", onLinux)), medium},
		"the same after wrong passwords":     {then(then(habit("ana"), wrong(4)...), far(48*time.Hour, "agent", onLinux)), medium}, // two days later they are old
		"at once after wrong passwords":      {then(then(then(habit("ana"), step{40 * time.Hour, "logout", "", map[string]any{}}), wrong(4)...), far(time.Minute, "agent", onLinux)), high},
		"after a reset by the help desk":     {then(habit("ana"), reset, far(20*time.Hour, "agent", onLinux)), high},
		"from an address known for attacks":  {then(habit("ana"), step{40 * time.Hour, "logout", "", map[string]any{}}, listed, far(time.Minute, "agent", onLinux)), high + ", LOW provider_warning"},
		"new country only":                   {then(habit("ana"), far(48*time.Hour, "agent", onIPhone)), low},
		"own country, new device, reset":     {then(habit("ana"), reset, signIn(20*time.Hour, elsewhere, "ana", "country", "DE", "agent", onLinux)), medium},
		"twice on one day":                   {then(habit("ana"), far(48*time.Hour, "agent", onLinux), signIn(time.Hour, "100.64.0.1", "ana", "country", "TH", "agent", onLinux)), medium},
		"already told as too far":            {then(habit("ana"), far(time.Hour, "agent", onLinux)), "MEDIUM distant_login"},
		"whole company behind a new exit":    {group, low + ", " + low},
		"new network only":                   {then(habit("ana"), signIn(48*time.Hour, elsewhere, "ana", "country", "DE", "agent", onWindows)), ""},
		"new phone only":                     {then(habit("ana"), signIn(48*time.Hour, atHome, "ana", "country", "DE", "agent", onLinux)), ""},
		"new phone in another network":       {then(habit("ana"), signIn(48*time.Hour, elsewhere, "ana", "country", "DE", "agent", onLinux)), ""},
		"the browser was updated":            {then(habit("ana"), signIn(48*time.Hour, atHome, "ana", "country", "DE", "agent", onWinNext)), ""},
		"back in a country from last month":  {then(habit("ana"), signIn(48*time.Hour, elsewhere, "ana", "country", "DE", "agent", onWindows)), ""},
		"first weeks of a new colleague":     {[]step{signIn(0, atHome, "ana", "country", "DE", "agent", onWindows), far(48*time.Hour, "agent", onLinux)}, ""},
		"rarely seen person":                 {[]step{signIn(0, atHome, "ana", "country", "DE"), signIn(400*time.Hour, atHome, "ana", "country", "DE"), far(48*time.Hour, "agent", onLinux)}, ""},
		"no country and no browser reported": {then(habit("ana"), signIn(48*time.Hour, elsewhere, "ana")), ""},
		"exit of the own VPN":                {then(habit("ana"), signIn(48*time.Hour, "100.127.0.9", "ana", "country", "NL", "agent", onLinux)), ""},
		"two typing mistakes at home":        {then(habit("ana"), step{47 * time.Hour, "auth_failure", atHome, map[string]any{"username": "ana@corp.example"}}, signIn(time.Hour, atHome, "ana", "country", "DE", "agent", onLinux)), ""},
		"another day, the same new country":  {then(habit("ana"), far(48*time.Hour, "agent", onIPhone), far(48*time.Hour, "agent", onIPhone)), low},
	} {
		t.Run(name, func(t *testing.T) {
			settings := map[string]map[string]any{ModuleName: {"sign_in_history": map[string]any{"enabled": true, "trusted_ranges": []any{"100.127.0.0/16"}}}}
			if got := strings.Join(replay(t, settings, tc.steps), ", "); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	// Without the setting nothing is told.
	if got := replay(t, nil, then(habit("ana"), far(48*time.Hour, "agent", onLinux))); len(got) != 0 {
		t.Errorf("switched off: %q", got)
	}
}

func TestSignInHistorySurvivesARestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state", "history.json")
	settings := map[string]map[string]any{ModuleName: {"sign_in_history": map[string]any{"enabled": true, "state_file": file}}}
	var habit []step
	for range 20 {
		habit = append(habit, signIn(24*time.Hour, atHome, "ana", "country", "DE", "agent", onWindows))
	}
	if got := replay(t, settings, habit); len(got) != 0 {
		t.Fatal(got)
	}
	data, err := os.ReadFile(file)
	if err != nil || strings.Contains(string(data), "ana") || strings.Contains(string(data), atHome) {
		t.Fatalf("the file holds a name or a full address: %s %v", data, err)
	}
	// replay starts at the same fake time again, so the days are moved back.
	first := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix() / 86400
	text := strings.ReplaceAll(string(data), fmt.Sprintf(`"first":%d`, first+1), fmt.Sprintf(`"first":%d`, first-30))
	if text == string(data) {
		t.Fatalf("no first day in %s", text)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	// The short memory knows the person again: a factor removed, then a strange network.
	got := replay(t, settings, []step{factor(time.Hour, atWork, "ana", "mfa_factors_reset", "desk"), signIn(20*time.Hour, elsewhere, "ana", "country", "VN", "agent", onLinux)})
	if strings.Join(got, ", ") != "HIGH mfa_removed, MEDIUM mfa_removed" {
		t.Errorf("after a restart: %q", got)
	}

	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := replay(t, settings, nil); strings.Join(got, ", ") != "MEDIUM sign_in_history_state" {
		t.Errorf("damaged file: %q", got)
	}
	if data, _ := os.ReadFile(file); string(data) != "{" {
		t.Error("the damaged file was changed")
	}
}

func TestSignInHistorySettings(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "places.csv")
	if err := os.WriteFile(list, []byte("first,last,country\n198.51.100.0,198.51.100.255,DE\n203.0.113.0,203.0.113.127,VN\n2001:db8::,2001:db8::ffff,FR\n203.0.113.128,203.0.113.255,ZZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.csv")
	if err := os.WriteFile(bad, []byte("198.51.100.0,198.51.100.255,DE\nhello,world,x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]any{
		"no block": true, "no bool": map[string]any{"enabled": "yes"}, "too many people": map[string]any{"enabled": true, "max_people": 50001},
		"no network": map[string]any{"enabled": true, "trusted_ranges": []any{"10.0.0.1"}}, "unknown": map[string]any{"enabled": true, "folder": "x"},
		"no file": map[string]any{"enabled": true, "ip_country_file": filepath.Join(dir, "none.csv")}, "bad file": map[string]any{"enabled": true, "ip_country_file": bad},
		"empty path": map[string]any{"enabled": true, "state_file": " "},
	} {
		if _, err := newSignInHistory(map[string]any{"sign_in_history": block}); err == nil || !strings.Contains(err.Error(), "sign_in_history") {
			t.Errorf("%s: %v", name, err)
		}
	}
	h, err := newSignInHistory(map[string]any{"sign_in_history": map[string]any{"enabled": true, "ip_country_file": list}})
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{"198.51.100.0": "DE", "198.51.100.255": "DE", "203.0.113.9": "VN", "203.0.113.200": "", "2001:db8::5": "FR",
		"::ffff:198.51.100.7": "DE", "192.0.2.1": "", "": "", "1.1.1.1": ""} {
		if got := h.places.country(address); got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
}

func TestSignInHistoryIsBounded(t *testing.T) {
	h, err := newSignInHistory(map[string]any{"sign_in_history": map[string]any{"enabled": true, "max_people": 10}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		h.signedIn("ana", personNames{}, netip.AddrFrom4([4]byte{10, 0, byte(i), 1}).String(), "DE", fmt.Sprint("browser", i), time.Now())
		h.signedIn(fmt.Sprint("p", i), personNames{}, "10.0.0.1", "", "", time.Now())
	}
	p, _ := h.people.Get(historyKey("ana"))
	if h.people.Len() != 10 || h.status.Forgotten == 0 || len(p.Networks) != maxHistoryItems || len(p.Devices) != maxHistoryItems {
		t.Errorf("%d people, %d forgotten, %d networks", h.people.Len(), h.status.Forgotten, len(p.Networks))
	}
}

func TestDeviceName(t *testing.T) {
	for agent, want := range map[string]string{onWindows: "Chrome on Windows", onWinNext: "Chrome on Windows", onIPhone: "Safari on iPhone", onLinux: "Firefox on Linux",
		"": "", "python-requests/2.33": "Python", "OktaVerify/9.1 WindowsUWP": "Windows", "MyApp/3.2": "myapp"} {
		if got := deviceName(agent); got != want {
			t.Errorf("%q: %q, want %q", agent, got, want)
		}
	}
}
