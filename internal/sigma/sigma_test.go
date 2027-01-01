package sigma

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, text string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rule.yml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func load(t *testing.T, text string) (*Set, []Refused) {
	t.Helper()
	set, refused, err := Load([]string{write(t, text)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return set, refused
}

func record(fields map[string]any, text ...string) *Event {
	return &Event{Sources: []LogSource{{Category: "process_creation", Product: "windows"}}, Text: text,
		Lookup: func(name string) []any {
			switch v := fields[name].(type) {
			case nil:
				return nil
			case []any:
				return v
			default:
				return []any{v}
			}
		}}
}

const head = "title: T\nlogsource: {category: process_creation, product: windows}\n"

func fits(t *testing.T, detection string, e *Event) bool {
	t.Helper()
	set, refused := load(t, head+"detection:\n"+detection)
	if len(refused) > 0 {
		t.Fatalf("%s: %+v", detection, refused)
	}
	return len(set.Match(e, time.Now())) == 1
}

func TestValuesAndModifiers(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("xx" + "IEX (New"))
	wide := base64.StdEncoding.EncodeToString([]byte("I\x00E\x00X\x00"))
	e := func() *Event {
		return record(map[string]any{
			"Image": `C:\Windows\System32\cmd.exe`, "CommandLine": `cmd /c whoami * 50%`, "User": "", "Port": float64(4444), "Ip": "10.1.2.3",
			"Other": `c:\windows\system32\CMD.EXE`, "Enc": encoded, "Wide": wide, "List": []any{"a", "b"}, "Path": `C:\a?b`,
		}, "sshd: Failed password for root")
	}
	for detection, want := range map[string]bool{
		`Image: 'c:\windows\system32\CMD.exe'`:         true,
		`Image: 'C:\Windows\System32'`:                 false,
		`Image: '*\cmd.exe'`:                           true,
		`Image: 'C:\\*\System32\c?d.exe'`:              true,
		`Image: 'C:\*\System32\cmd.exe'`:               false, // a backslash makes the star a plain character
		`Image|endswith: '\cmd.exe'`:                   true,
		`Image|endswith|cased: '\CMD.exe'`:             false,
		`Image|startswith: 'C:\Windows\'`:              true,
		`Image|startswith: ['D:\', 'C:\']`:             true,
		`CommandLine|contains|all: [whoami, '/c']`:     true,
		`CommandLine|contains|all: [whoami, '/d']`:     false,
		`CommandLine|contains: '\*'`:                   true,
		`CommandLine|contains: 'o\?'`:                  false,
		`Path: 'C:\a\?b'`:                              true,
		`CommandLine|contains|windash: ' -c '`:         true,
		`CommandLine|contains|windash: ' -c who?mi'`:   true,
		`CommandLine|re: '^cmd\s+/c\s'`:                true,
		`CommandLine|re: '^CMD'`:                       false,
		`CommandLine|re|i: '^CMD'`:                     true,
		`User: null`:                                   false,
		`User: ''`:                                     true,
		`Missing: null`:                                true,
		`Missing: ''`:                                  true,
		`Missing|exists: false`:                        true,
		`Image|exists: true`:                           true,
		`Port: 4444`:                                   true,
		`Port|gt: 4443`:                                true,
		`Port|lte: 4443`:                               false,
		`Ip|cidr: 10.0.0.0/8`:                          true,
		`Ip|cidr: ['192.168.0.0/16', '172.16.0.0/12']`: false,
		`Image|fieldref: Other`:                        true,
		`Image|fieldref: User`:                         false,
		`Enc|base64offset|contains: 'IEX (New'`:        true,
		`Enc|base64offset|contains: 'IEX (Old'`:        false,
		`Wide|wide|base64offset|contains: IEX`:         true,
		`List: b`:                                      true,
		`List: c`:                                      false,
		`Image|neq: 'x'`:                               true,
	} {
		if got := fits(t, "  s:\n    "+detection+"\n  condition: s\n", e()); got != want {
			t.Errorf("%s: %v", detection, got)
		}
	}
	if !fits(t, "  words: ['failed PASSWORD', nothing]\n  condition: words\n", e()) || fits(t, "  words: [accepted]\n  condition: words\n", e()) {
		t.Error("words without a field")
	}
	if !fits(t, "  words:\n    '|all': [failed, root]\n  condition: words\n", e()) || fits(t, "  words:\n    '|all': [failed, guest]\n  condition: words\n", e()) {
		t.Error("all words without a field")
	}
}

func TestConditions(t *testing.T) {
	const parts = "  sel_a: {F: a}\n  sel_b: {F: b}\n  sel_c: {G: c}\n  _hidden: {F: a}\n  filter: {H: h}\n  condition: "
	e := record(map[string]any{"F": "a", "G": "c"})
	for condition, want := range map[string]bool{
		"sel_a": true, "sel_b": false, "sel_a and not filter": true, "not sel_a": false,
		"sel_b or sel_c": true, "sel_b or sel_a and sel_b": false, "(sel_b or sel_a) and sel_c": true,
		"1 of sel_*": true, "2 of sel_*": true, "3 of sel_*": false, "all of sel_*": false, "1 of them": true, "all of them": false,
		"sel_a and not 1 of filter*": true, "not (sel_a and sel_c)": false, "[sel_b, sel_a]": true,
	} {
		if got := fits(t, parts+condition+"\n", e); got != want {
			t.Errorf("%s: %v", condition, got)
		}
	}
}

func TestRefusedRulesSayWhy(t *testing.T) {
	const good = "detection:\n  s: {F: a}\n  condition: s\n"
	for text, want := range map[string]string{
		"logsource: {}\n" + good:         "no title",
		head + "level: extreme\n" + good: "unknown level",
		head:                             "no detection",
		head + "detection: {s: {F: a}}":  "no condition",
		head + "detection: {s: {F: a}, condition: x}":                                                 "not defined",
		head + "detection: {s: {F: a}, condition: s and}":                                             "ends too early",
		head + "detection: {s: {F: a}, condition: (s}":                                                "open bracket",
		head + "detection: {s: {F: a}, condition: s | count() > 5}":                                   "correlation rule",
		head + "detection: {s: {F: a}, timeframe: 5m, condition: s}":                                  "timeframe",
		head + "detection: {s: {'F|re': '(?=x)'}, condition: s}":                                      "expression",
		head + "detection: {s: {'F|expand': '%x%'}, condition: s}":                                    "not supported",
		head + "detection: {s: {'F|cidr': nonsense}, condition: s}":                                   "not a network",
		head + "detection: {s: {F: []}, condition: s}":                                                "empty list",
		head + "detection: {s: {}, condition: s}":                                                     "empty",
		head + "detection: {s: {4625: a}, condition: s}":                                              "not a number",
		head + "detection: {s: [{4625: a}], condition: s}":                                            "not a number",
		head + "detection: {s: {F: {1: a}}, condition: s}":                                            "not a number",
		head + "detection: {s: {F: a}, condition: 1 of other*}":                                       "fits no selection",
		head + "filter: {rules: [x]}\n" + good:                                                        "rules.disable",
		"title: C\ncorrelation: {type: temporal, rules: [x], timespan: 1m}\n":                         "not supported",
		"title: C\ncorrelation: {type: event_count, rules: [x], timespan: 1m, condition: {gte: 2}}\n": "unknown rule",
		"title: [broken\n":              "not valid YAML",
		"":                              "holds no rule",
		strings.Repeat("# x\n", 300000): "larger than",
	} {
		set, refused := load(t, text)
		if set.Len() != 0 || len(refused) != 1 || !strings.Contains(refused[0].Reason, want) {
			t.Errorf("%.80q: %d loaded, %+v", text, set.Len(), refused)
		}
	}
	if _, _, err := Load([]string{filepath.Join(t.TempDir(), "missing")}, nil); err == nil {
		t.Error("a missing folder must be an error")
	}
	dir := write(t, head+"id: one\n"+good+"---\n"+head+"id: one\n"+good+"---\n"+head+"id: two\n"+good)
	set, refused, _ := Load([]string{dir}, []string{"two"})
	if set.Len() != 1 || len(refused) != 1 || set.Skipped != 1 {
		t.Errorf("%d loaded, %d left out, %+v", set.Len(), set.Skipped, refused)
	}
}

// One folder that may not be read must not switch the other rules off.
func TestUnreadableFolderIsNamed(t *testing.T) {
	dir, err := filepath.EvalSymlinks(write(t, head+"detection:\n  s: {F: a}\n  condition: s\n")) // the one of macOS is a link
	if err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(dir, "closed")
	if err := os.Mkdir(closed, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(closed); err == nil {
		t.Skip("this account reads every folder")
	}
	defer os.Chmod(closed, 0o700)
	set, refused, err := Load([]string{dir}, nil)
	if err != nil || set.Len() != 1 || len(refused) != 1 || refused[0].File != closed {
		t.Errorf("%d rules, %+v, %v", set.Len(), refused, err)
	}
}

func TestLogSource(t *testing.T) {
	body := "detection:\n  s: {F: a}\n  condition: s\n"
	for source, want := range map[string]int{
		"{category: process_creation}": 1, "{product: windows}": 1, "{product: linux}": 0, "{category: dns_query}": 0,
		"{product: windows, service: sysmon}": 0, "{category: process_creation, product: windows}": 1,
	} {
		set, _ := load(t, "title: T\nlogsource: "+source+"\n"+body)
		if got := len(set.Match(record(map[string]any{"F": "a"}), time.Now())); got != want {
			t.Errorf("%s: %d", source, got)
		}
	}
}

func TestCorrelationsCountInTime(t *testing.T) {
	const base = "title: Failed\nname: failed\nlogsource: {category: process_creation}\ndetection:\n  s: {F: a}\n  condition: s\n---\n"
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	event := func(ip, user string) *Event { return record(map[string]any{"F": "a", "Ip": ip, "User": user}) }
	titles := func(rules []*Rule) (out string) {
		for _, r := range rules {
			out += r.Title
		}
		return out
	}

	set, refused := load(t, base+"title: Many\ncorrelation: {type: event_count, rules: [failed], group-by: [Ip], timespan: 1m, condition: {gte: 3}}\n")
	if len(refused) > 0 {
		t.Fatal(refused)
	}
	var got []string
	for i, ip := range []string{"1", "1", "2", "1", "1", "2", "2"} {
		got = append(got, titles(set.Match(event(ip, "x"), start.Add(time.Duration(i)*time.Second))))
	}
	if strings.Join(got, ",") != ",,,Many,,,Many" { // one alert for each group; the base rule stays quiet
		t.Fatalf("%q", got)
	}
	if late := titles(set.Match(event("1", "x"), start.Add(10*time.Minute))); late != "" {
		t.Fatal("old events still counted")
	}
	if none := titles(set.Match(record(map[string]any{"F": "a"}), start)); none != "" {
		t.Fatal("an event without the group field counted")
	}

	set, refused = load(t, base+"title: Spread\ncorrelation: {type: value_count, rules: failed, group-by: [Ip], timespan: 1h, generate: true, condition: {field: User, gte: 2}}\n")
	if len(refused) > 0 {
		t.Fatal(refused)
	}
	got = nil
	for _, user := range []string{"x", "x", "y"} {
		got = append(got, titles(set.Match(event("1", user), start)))
	}
	if strings.Join(got, ",") != "Failed,Failed,FailedSpread" {
		t.Fatalf("%q", got)
	}
}

func TestCorrelationMemoryIsBounded(t *testing.T) {
	set, _ := load(t, "title: A\nname: a\nlogsource: {}\ndetection:\n  s: {F: a}\n  condition: s\n---\ntitle: C\ncorrelation: {type: event_count, rules: [a], group-by: [G], timespan: 1h, condition: {gte: 5}}\n")
	now := time.Now()
	for i := range maxGroups + 500 {
		set.Match(record(map[string]any{"F": "a", "G": i}), now)
	}
	if n := len(set.linked[0].groups); n != maxGroups || len(set.linked[0].oldest) != n {
		t.Fatalf("%d groups", n)
	}
}

func FuzzRule(f *testing.F) {
	f.Add(head+"detection:\n  s: {'F|contains|all': [a, 'b*?\\']}\n  condition: 1 of s* and not (s or s)\n", "ab")
	f.Fuzz(func(t *testing.T, rule, value string) {
		docs := write(t, rule)
		set, _, err := Load([]string{docs}, nil)
		if err != nil {
			t.Fatal(err)
		}
		set.Match(record(map[string]any{"F": value}, value), time.Now())
	})
}

func TestCorrelationKeepsNoLongValues(t *testing.T) {
	set, refused := load(t, "title: A\nname: a\nlogsource: {}\ndetection:\n  s: {F: a}\n  condition: s\n---\ntitle: C\ncorrelation: {type: value_count, rules: [a], group-by: [G], timespan: 1d, condition: {field: U, gte: 9000}}\n")
	if len(refused) > 0 {
		t.Fatal(refused)
	}
	now := time.Now()
	c := set.linked[0]
	for g := range 26 {
		for u := range 8000 {
			set.Match(record(map[string]any{"F": "a", "G": g, "U": u}), now)
		}
	}
	kept := 0
	for _, g := range c.groups {
		kept += len(g.seen)
	}
	if kept != c.total || kept > maxSightings || len(c.groups) != len(c.oldest) {
		t.Fatalf("%d kept, %d counted, %d groups", kept, c.total, len(c.groups))
	}
	// Past its limit a group keeps no more than it needs.
	set, _ = load(t, "title: A\nname: a\nlogsource: {}\ndetection:\n  s: {F: a}\n  condition: s\n---\ntitle: C\ncorrelation: {type: event_count, rules: [a], group-by: [G], timespan: 1d, condition: {gte: 5}}\n")
	for range 100 {
		set.Match(record(map[string]any{"F": "a", "G": 1}), now)
	}
	if n := set.linked[0].total; n != 6 {
		t.Fatal(n)
	}
}

func TestDashesInEveryOption(t *testing.T) {
	for text, looks := range map[string][]string{
		"Set-MpPreference -ExclusionPath": {"Set-MpPreference -ExclusionPath", "Set-MpPreference /ExclusionPath", "Set-MpPreference –ExclusionPath"},
		" -s -q":                          {" -s -q", " /s /q", " /s -q", " —s ―q"},
		"-a -b -c -d":                     {"/a /b /c /d", "-a /b -c -d"},
		"plain":                           {"plain"},
	} {
		got := dashes(text)
		for _, want := range looks {
			if !slices.Contains(got, want) {
				t.Errorf("%q: %q is missing", text, want)
			}
		}
		if len(got) > 126 || slices.Contains(got, "Set/MpPreference -ExclusionPath") {
			t.Errorf("%q: %d", text, len(got))
		}
	}
}

func TestLinkedRuleFolders(t *testing.T) {
	const rule = "title: %s\nlogsource: {category: x}\ndetection:\n  s: {F: a}\n  condition: s\n"
	real := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(real, name+".yml"), fmt.Appendf(nil, rule, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mounts := t.TempDir()
	folder, files := filepath.Join(mounts, "link"), filepath.Join(mounts, "files")
	if err := os.Symlink(real, folder); err != nil {
		t.Skip("no right to make links here:", err)
	}
	if err := os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "a.yml"), filepath.Join(files, "a.yml")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		paths []string
		rules int
		empty int
	}{{[]string{folder}, 2, 0}, {[]string{files}, 1, 0}, {[]string{folder, files}, 2, 1}, {[]string{t.TempDir()}, 0, 1}} {
		set, refused, err := Load(c.paths, nil)
		if err != nil || len(set.rules) != c.rules || len(refused) != c.empty {
			t.Errorf("%v: %d rules, %v, %v", c.paths, len(set.rules), refused, err)
		}
	}
}
