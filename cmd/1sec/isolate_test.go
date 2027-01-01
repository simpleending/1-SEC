package main

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/1sec-project/1sec/internal/core"
)

// fakeTools records commands and never starts one.
type fakeTools struct {
	calls  []string
	inputs []string
	answer func(call string) (string, error)
}

func (f *fakeTools) run(input, name string, args ...string) (string, error) {
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	call := strings.Join(append([]string{name}, args...), " ")
	f.calls, f.inputs = append(f.calls, call), append(f.inputs, input)
	if f.answer == nil {
		return "", nil
	}
	return f.answer(call)
}

func (f *fakeTools) at(start string) int {
	return slices.IndexFunc(f.calls, func(call string) bool { return strings.HasPrefix(call, start) })
}

var errTool = errors.New("exit status 1")

func testIsolation(now time.Time) isolation {
	return isolation{
		kept:   withoutNested([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/28"), netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.7/32"), netip.MustParsePrefix("2001:db8:5::/64")}),
		engine: []engineAddress{{netip.MustParseAddrPort("203.0.113.9:6514"), false}, {netip.MustParseAddrPort("[2001:db8:9::1]:514"), true}},
		ends:   now.Add(time.Hour),
	}
}

func TestIsolationPlanNeverLocksOut(t *testing.T) {
	now := time.Now()
	plan := func(isolate *core.IsolateConfig, wish isolateWish) error {
		cfg := core.DefaultConfig()
		cfg.Enforcement = &core.EnforcementConfig{Isolate: isolate}
		if wish.length == 0 {
			wish.length = time.Hour
		}
		_, err := planIsolation(cfg, wish, now)
		return err
	}
	on := &core.IsolateConfig{Allowed: true, Management: []string{"192.0.2.0/24", "2001:db8::7"}}
	alone := &core.IsolateConfig{Allowed: true}
	inside, outsider := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("203.0.113.1")
	for name, c := range map[string]struct {
		isolate *core.IsolateConfig
		wish    isolateWish
		problem string
	}{
		"a good plan":                    {on, isolateWish{}, ""},
		"over SSH":                       {on, isolateWish{seat: inside}, ""},
		"remote desktop with an address": {on, isolateWish{remoteDesktop: true, from: "::ffff:192.0.2.9"}, ""},
		"at the machine":                 {alone, isolateWish{atMachine: true}, ""},
		"no setting":                     {nil, isolateWish{}, "do not allow"},
		"not allowed":                    {&core.IsolateConfig{Management: []string{"192.0.2.9"}}, isolateWish{}, "do not allow"},
		"no address":                     {alone, isolateWish{}, "no address would stay open"},
		"SSH from elsewhere":             {on, isolateWish{seat: outsider}, "lock yourself out"},
		"--from hides nothing":           {on, isolateWish{seat: inside, from: "203.0.113.1"}, "lock yourself out"},
		"--from cannot replace SSH":      {on, isolateWish{seat: outsider, from: "192.0.2.9"}, "lock yourself out"},
		"--from through a tunnel":        {on, isolateWish{seat: netip.MustParseAddr("127.0.0.1"), from: "192.0.2.9"}, ""},
		"SSH is not at the machine":      {alone, isolateWish{seat: inside, atMachine: true}, "not true"},
		"a desktop is not either":        {alone, isolateWish{remoteDesktop: true, atMachine: true}, "not true"},
		"remote desktop":                 {on, isolateWish{remoteDesktop: true}, "cannot see from where"},
		"SSH through a tunnel":           {on, isolateWish{seat: netip.MustParseAddr("127.0.0.1")}, "cannot see from where"},
		"a name":                         {on, isolateWish{from: "laptop"}, "not an address"},
		"too short":                      {on, isolateWish{length: time.Minute}, "--for"},
		"too long":                       {on, isolateWish{length: 25 * time.Hour}, "--for"},
		"never":                          {on, isolateWish{length: -time.Hour}, "--for"},
		"too wide":                       {&core.IsolateConfig{Allowed: true, Management: []string{"10.0.0.0/8"}}, isolateWish{}, "too wide"},
		"everything":                     {&core.IsolateConfig{Allowed: true, Management: []string{"::/0"}}, isolateWish{}, "not the address"},
		"loopback":                       {&core.IsolateConfig{Allowed: true, Management: []string{"127.0.0.1"}}, isolateWish{}, "not the address"},
		"a name in the settings":         {&core.IsolateConfig{Allowed: true, Management: []string{"jump.example.com"}}, isolateWish{}, "not an address"},
	} {
		err := plan(c.isolate, c.wish)
		if (err == nil) != (c.problem == "") || err != nil && !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%s: %v, want %q", name, err, c.problem)
		}
	}
}

func TestIsolationKeepsTheAlertReceivers(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Bus.Embedded = true
	cfg.Alerts.Outputs = []core.OutputConfig{
		{Name: "a", Type: "syslog", Address: "192.0.2.20:6514", Protocol: "tls"}, {Name: "b", Type: "syslog", Address: "192.0.2.20:514", Protocol: "udp"},
		{Name: "c", Type: "syslog", Address: "127.0.0.1:514", Protocol: "udp"}, {Name: "d", Type: "syslog", Address: "logs.example.com:514", Protocol: "udp"},
		{Name: "e", Type: "pagerduty"},
	}
	const private = "part-of-a-private-address"
	cfg.Alerts.WebhookURLs = []string{"https://hooks.example.com/" + private, "https://[2001:db8::5]/x", "http://localhost:9/x"}
	open, closed := engineAddresses(cfg)
	want := []engineAddress{{netip.MustParseAddrPort("192.0.2.20:6514"), false}, {netip.MustParseAddrPort("192.0.2.20:514"), true}, {netip.MustParseAddrPort("[2001:db8::5]:443"), false}}
	if !slices.Equal(open, want) || !slices.Equal(closed, []string{"logs.example.com", "events.pagerduty.com", "hooks.example.com"}) {
		t.Fatal(open, closed)
	}
	var out bytes.Buffer
	testIsolation(time.Now()).show(&out, "limits", cfg)
	if strings.Contains(out.String(), private) {
		t.Error("the plan shows a webhook URL")
	}
}

func TestNftTableEndsByItself(t *testing.T) {
	now := time.Now()
	rules := nftRules(testIsolation(now), now)
	for _, want := range []string{
		"add table inet onesec_isolate\ndelete table inet onesec_isolate\ntable inet onesec_isolate {",
		"flags timeout", "elements = { ip timeout 3600s, ip6 timeout 3600s }",
		`iifname "lo" accept`, `oifname "lo" accept`,
		"ip saddr { 192.0.2.10/32, 198.51.100.0/28 } accept", "ip daddr { 192.0.2.10/32, 198.51.100.0/28 } accept", "ip6 daddr { 2001:db8:5::/64 } accept",
		"udp sport 67 udp dport 68 accept", "udp sport 68 udp dport 67 accept",
		"ip daddr 203.0.113.9 tcp dport 6514 accept", "ip6 daddr 2001:db8:9::1 udp dport 514 accept",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q in\n%s", want, rules)
		}
	}
	if strings.Count(rules, " drop\n") != 3 || strings.Count(rules, "meta protocol @cut drop\n") != 3 {
		t.Error("something is refused without the time limit")
	}
	if strings.Count(rules, "{") != strings.Count(rules, "}") {
		t.Error("the brackets do not match")
	}
	alone := nftRules(isolation{ends: now.Add(time.Hour)}, now)
	if strings.Contains(alone, "{  }") || strings.Contains(alone, "saddr") {
		t.Error("an empty list is an error for nft\n" + alone)
	}
}

func linuxTools(f *fakeTools, tools ...string) linuxIsolation {
	return linuxIsolation{run: f.run, has: func(tool string) bool { return slices.Contains(tools, tool) }, usesIP6: func() bool { return true }}
}

func TestIptablesEndsByItself(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	f := &fakeTools{answer: func(call string) (string, error) {
		if strings.Contains(call, " -S 1SEC-") {
			return "", errTool
		}
		return "", nil
	}}
	all := []string{"iptables", "iptables-restore", "ip6tables", "ip6tables-restore"}
	if err := linuxTools(f, all...).apply(testIsolation(now), now); err != nil {
		t.Fatal(err)
	}
	v4, v6 := f.at("iptables-restore -w --noflush"), f.at("ip6tables-restore -w --noflush")
	if v4 < 0 || v6 < 0 {
		t.Fatal(f.calls)
	}
	for _, rules := range []string{f.inputs[v4], f.inputs[v6]} {
		for _, hook := range []string{"INPUT 1 -m time --datestop 2027-01-02T10:00:00 -j 1SEC-ISOLATE-IN", "OUTPUT 1 -m time --datestop 2027-01-02T10:00:00 -j 1SEC-ISOLATE-OUT", "FORWARD 1 -m time --datestop 2027-01-02T10:00:00 -j 1SEC-ISOLATE-FWD"} {
			if strings.Count(rules, "-I "+hook+"\n") != 1 {
				t.Errorf("missing %s in\n%s", hook, rules)
			}
		}
		if strings.Count(rules, "-j DROP") != 3 || !strings.HasPrefix(rules, "*filter\n") || !strings.HasSuffix(rules, "COMMIT\n") || strings.Contains(rules, "%!") {
			t.Error(rules)
		}
	}
	for _, want := range []string{"-A 1SEC-ISOLATE-IN -s 192.0.2.10/32 -j RETURN", "-A 1SEC-ISOLATE-OUT -d 198.51.100.0/28 -j RETURN", "-A 1SEC-ISOLATE-FWD -d 192.0.2.10/32 -j RETURN",
		"-A 1SEC-ISOLATE-IN -p udp --sport 67 --dport 68 -j RETURN", "-A 1SEC-ISOLATE-OUT -p udp --sport 68 --dport 67 -j RETURN",
		"-A 1SEC-ISOLATE-IN -s 203.0.113.9 -p tcp --sport 6514 -j RETURN", "-A 1SEC-ISOLATE-OUT -d 203.0.113.9 -p tcp --dport 6514 -j RETURN"} {
		if !strings.Contains(f.inputs[v4], want+"\n") {
			t.Errorf("missing %s in\n%s", want, f.inputs[v4])
		}
	}
	if strings.Contains(f.inputs[v4], "2001:db8") || strings.Contains(f.inputs[v6], "192.0.2.10") || !strings.Contains(f.inputs[v6], "-d 2001:db8:9::1 -p udp --dport 514 -j RETURN") {
		t.Error("the families are mixed")
	}

	for name, tools := range map[string][]string{"nothing": nil, "half of it": {"iptables"}, "no IPv6": {"iptables", "iptables-restore"}} {
		if linuxTools(f, tools...).ready() == nil {
			t.Errorf("%s is enough", name)
		}
	}
	if err := linuxTools(f, "nft").ready(); err != nil {
		t.Error(err)
	}
}

func TestIsolateRemovesOnlyItsOwnRules(t *testing.T) {
	f := &fakeTools{answer: func(call string) (string, error) {
		switch {
		case call == "iptables -w -S INPUT":
			return "-P INPUT ACCEPT\n-A INPUT -m time --datestop 2027-01-02T10:00:00 -j 1SEC-ISOLATE-IN\n-A INPUT -s 203.0.113.5/32 -j DROP\n-A INPUT -p tcp -m comment --comment 1SEC-ISOLATE-IN -j ACCEPT\n", nil
		case strings.HasPrefix(call, "ip6tables"), strings.HasSuffix(call, "-OUT"), strings.HasSuffix(call, "-FWD"):
			return "", errTool
		}
		return "", nil
	}}
	if err := linuxTools(f, "iptables", "ip6tables").remove(); err != nil {
		t.Fatal(err)
	}
	var changes []string
	for _, call := range f.calls {
		if !strings.Contains(call, " -S ") {
			changes = append(changes, call)
		}
	}
	if !slices.Equal(changes, []string{"iptables -w -D INPUT -m time --datestop 2027-01-02T10:00:00 -j 1SEC-ISOLATE-IN", "iptables -w -F 1SEC-ISOLATE-IN", "iptables -w -X 1SEC-ISOLATE-IN"}) {
		t.Fatal(changes)
	}
}

func TestMacIsolation(t *testing.T) {
	now := time.Now()
	main := "scrub-anchor \"com.apple/*\" all fragment reassemble\nblock drop in quick from <1sec_blocked> to any\nanchor \"com.apple/*\" all\n"
	enabled, loaded := false, false
	f := &fakeTools{}
	f.answer = func(call string) (string, error) {
		switch {
		case call == "pfctl -s rules":
			return "No ALTQ support in kernel\n" + main, nil
		case call == "pfctl -s info":
			return map[bool]string{true: "Status: Enabled for 0 days", false: "Status: Disabled"}[enabled], nil
		case call == "pfctl -E":
			enabled = true
			return "pf enabled\nToken : 15554463214488\n", nil
		case strings.HasSuffix(call, "-f -"):
			loaded = true
		case strings.HasSuffix(call, "-F rules"):
			loaded = false
		case strings.HasSuffix(call, "com.apple/1sec_isolate -s rules") && loaded:
			return "block drop in quick on ! lo0 from ! <onesec_kept> to any\n", nil
		}
		return "", nil
	}
	m := macIsolation{run: f.run, folder: t.TempDir(), wait: func(time.Duration) {}}
	if err := m.apply(testIsolation(now), now); err != nil {
		t.Fatal(err)
	}
	end, rules := f.at("launchctl bootstrap system"), f.at("pfctl -a com.apple/1sec_isolate -f -")
	if end < 0 || rules < end {
		t.Fatalf("the end must be planned before the start: %v", f.calls)
	}
	for _, want := range []string{"table <onesec_kept> persist { 192.0.2.10/32, 198.51.100.0/28, 2001:db8:5::/64 }", "block drop in quick on ! lo0 from ! <onesec_kept> to any", "block drop out quick on ! lo0 from any to ! <onesec_kept>",
		"pass out quick inet proto tcp from any to 203.0.113.9 port 6514 no state"} {
		if !strings.Contains(f.inputs[rules], want+"\n") {
			t.Errorf("missing %q in\n%s", want, f.inputs[rules])
		}
	}
	job, err := os.ReadFile(m.plist())
	if err != nil || !strings.Contains(string(job), "<integer>3600</integer>") || !strings.Contains(string(job), "<string>/sbin/pfctl</string>") {
		t.Fatal(string(job), err)
	}
	if err := xml.Unmarshal(job, new(struct{ XMLName xml.Name })); err != nil {
		t.Error(err)
	}
	if there, err := m.present(); err != nil || !there {
		t.Error(there, err)
	}
	if err := m.remove(); err != nil || f.at("pfctl -X 15554463214488") < 0 {
		t.Error(err, f.calls)
	}
	if left, _ := os.ReadDir(m.folder); len(left) != 0 {
		t.Error("files stay:", left)
	}

	for _, bad := range []string{"", "anchor \"mine\" all\n", "pass out quick on en0 all flags S/SA keep state\nanchor \"com.apple/*\" all\n"} {
		main = bad
		calls := len(f.calls)
		if m.ready() == nil || m.apply(testIsolation(now), now) == nil {
			t.Errorf("accepted %q", bad)
		}
		if len(f.calls) != calls+2 {
			t.Error("something was changed:", f.calls[calls:])
		}
	}
}

func TestAddressesOutsideTheKeptOnes(t *testing.T) {
	for _, c := range []struct{ kept, want string }{
		{"", "1.0.0.0-126.255.255.255,128.0.0.0-223.255.255.255"},
		{"192.0.2.10/32", "1.0.0.0-126.255.255.255,128.0.0.0-192.0.2.9,192.0.2.11-223.255.255.255"},
		{"1.0.0.0/16 223.255.0.0/16", "1.1.0.0-126.255.255.255,128.0.0.0-223.254.255.255"},
		{"126.255.0.0/16 128.0.0.0/16", "1.0.0.0-126.254.255.255,128.1.0.0-223.255.255.255"},
		{"10.0.0.0/31 10.0.0.2/32 10.0.0.4/32", "1.0.0.0-9.255.255.255,10.0.0.3,10.0.0.5-126.255.255.255,128.0.0.0-223.255.255.255"},
	} {
		var kept []netip.Prefix
		for _, word := range strings.Fields(c.kept) {
			kept = append(kept, netip.MustParsePrefix(word))
		}
		var got []string
		for _, s := range outside(isolatedIPv4, kept) {
			got = append(got, s.String())
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%q: %v", c.kept, got)
		}
	}
	got := outside(isolatedIPv6, []netip.Prefix{netip.MustParsePrefix("2001:db8::/48"), netip.MustParsePrefix("fe80::/10")})
	want := "[64:ff9b::-64:ff9b::ffff:ffff 2000::-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff 2001:db8:1::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]"
	var words []string
	for _, s := range got {
		words = append(words, s.String())
	}
	if "["+strings.Join(words, " ")+"]" != want {
		t.Error(words)
	}
	for _, c := range []struct {
		open []int
		want string
	}{{nil, "0-65535"}, {[]int{68}, "0-67,69-65535"}, {[]int{443, 442, 443}, "0-441,444-65535"}, {[]int{65535, 1}, "0,2-65534"}} {
		if got := portsWithout(c.open); got != c.want {
			t.Errorf("%v: %s, want %s", c.open, got, c.want)
		}
	}
}

func TestWindowsIsolation(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	added := 0
	f := &fakeTools{}
	f.answer = func(call string) (string, error) {
		switch {
		case strings.Contains(call, " add rule "):
			added++
		case strings.Contains(call, " delete rule "):
			added = 0
		case strings.Contains(call, " show rule ") && added == 0:
			return "No rules match the specified criteria.", errTool
		}
		return "", nil
	}
	w := windowsIsolation{run: f.run, system: `C:\Windows\System32`, folder: t.TempDir(), firewall: func() error { return nil }}
	if err := w.apply(testIsolation(now), now); err != nil {
		t.Fatal(err)
	}
	if f.at("schtasks.exe /create /tn 1SEC-ISOLATE /xml ") != 0 {
		t.Fatalf("the end must be planned first: %v", f.calls)
	}
	all := strings.Join(f.calls, "\n") + "\n"
	for _, want := range []string{
		"netsh.exe advfirewall firewall add rule name=1SEC-ISOLATE action=block profile=any dir=in protocol=tcp remoteip=1.0.0.0-126.255.255.255,128.0.0.0-192.0.2.9,192.0.2.11-198.51.99.255,198.51.100.16-223.255.255.255\n",
		"dir=out protocol=udp localport=0-67,69-65535 remoteip=", "dir=in protocol=udp localport=0-545,547-65535 remoteip=",
		"dir=out protocol=tcp remoteport=0-6513,6515-65535 remoteip=203.0.113.9\n", "dir=out protocol=udp remoteport=0-65535 remoteip=203.0.113.9\n",
		"dir=out protocol=udp remoteport=0-513,515-65535 remoteip=2001:db8:9::1\n",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	file, err := os.ReadFile(filepath.Join(w.folder, "isolate-end.xml"))
	if err != nil || len(file) < 2 || file[0] != 0xFF || file[1] != 0xFE {
		t.Fatal(err)
	}
	units := make([]uint16, (len(file)-2)/2)
	if err := binary.Read(bytes.NewReader(file[2:]), binary.LittleEndian, units); err != nil {
		t.Fatal(err)
	}
	text := string(utf16.Decode(units))
	for _, want := range []string{"<StartBoundary>2027-01-02T10:00:00Z</StartBoundary>", "<BootTrigger>", `<Command>C:\Windows\System32\netsh.exe</Command>`, "delete rule name=1SEC-ISOLATE<"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in the task", want)
		}
	}

	// After a trial only the end moves.
	before, calls := added, len(f.calls)
	if err := w.apply(testIsolation(now.Add(time.Hour)), now); err != nil || added != before || len(f.calls) != calls+2 {
		t.Error(err, f.calls[calls:])
	}
	if err := w.remove(); err != nil || added != 0 || f.at("schtasks.exe /delete /tn 1SEC-ISOLATE /f") < 0 {
		t.Error(err, f.calls)
	}

	w.firewall = func() error { return errors.New("off") }
	if calls = len(f.calls); w.apply(testIsolation(now), now) == nil || len(f.calls) != calls {
		t.Error("isolated with a firewall that is off")
	}
}

// fakeWall is a firewall for the tests of the steps around it.
type fakeWall struct {
	ends    time.Time
	on      bool
	fail    bool
	stuck   bool
	starts  int
	applied []time.Duration
}

func (w *fakeWall) ready() error   { return nil }
func (w *fakeWall) limits() string { return "it ends" }
func (w *fakeWall) apply(p isolation, now time.Time) error {
	w.starts, w.on, w.ends = w.starts+1, true, p.ends
	w.applied = append(w.applied, p.ends.Sub(now).Round(time.Minute))
	if w.fail {
		return errTool
	}
	return nil
}
func (w *fakeWall) present() (bool, error) { return w.on, nil }
func (w *fakeWall) remove() error {
	if w.stuck && w.on {
		return errTool
	}
	w.on = false
	return nil
}

func testIsolator(t *testing.T, w *fakeWall) *isolator {
	return &isolator{system: w, folder: t.TempDir(), closed: func(string) error { return nil }, now: time.Now}
}

func TestIsolationStartsWithATrial(t *testing.T) {
	p := testIsolation(time.Now())
	w := &fakeWall{}
	i := testIsolator(t, w)
	if err := i.isolate(p, true, strings.NewReader("yes\n"), io.Discard); err != nil || !slices.Equal(w.applied, []time.Duration{2 * time.Minute, time.Hour}) {
		t.Fatal(w.applied, err)
	}
	var out bytes.Buffer
	if err := i.status(&out); err != nil || !strings.Contains(out.String(), "This computer is isolated until") || !strings.Contains(out.String(), "192.0.2.10/32") {
		t.Fatal(out.String(), err)
	}
	if err := i.isolate(p, false, nil, io.Discard); !errors.Is(err, errIsolated) || w.starts != 2 {
		t.Fatal("a second isolation replaced the first:", err)
	}
	if over, err := i.endIfOver(); over || err != nil || !w.on {
		t.Fatal("the engine ended it too early:", err)
	}
	if err := i.end(); err != nil || w.on {
		t.Fatal(err)
	}
	if err := i.end(); err != nil {
		t.Fatal("ending twice:", err)
	}

	for _, answer := range []string{"", "\n", "no\n", "y\n"} {
		w := &fakeWall{}
		if err := testIsolator(t, w).isolate(p, true, strings.NewReader(answer), io.Discard); err == nil || w.on || w.starts != 1 {
			t.Errorf("%q: still isolated %v, %v", answer, w.on, err)
		}
	}
}

func TestIsolationIsTakenBackAfterAFailure(t *testing.T) {
	p := testIsolation(time.Now())
	w := &fakeWall{fail: true}
	i := testIsolator(t, w)
	if err := i.isolate(p, false, nil, io.Discard); err == nil || w.on || !strings.Contains(err.Error(), "taken back") {
		t.Fatal(err)
	}
	if _, found, _ := i.record(); found {
		t.Error("a record stays")
	}
	w = &fakeWall{fail: true, stuck: true}
	i = testIsolator(t, w)
	if err := i.isolate(p, false, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "1sec isolate end") {
		t.Fatal(err)
	}
	if _, found, _ := i.record(); !found {
		t.Error("nothing tells the engine to try again")
	}
}

func TestEngineEndsAnOldIsolation(t *testing.T) {
	w := &fakeWall{}
	i := testIsolator(t, w)
	if err := i.isolate(testIsolation(time.Now()), false, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	i.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	var out bytes.Buffer
	if err := i.status(&out); err != nil || !strings.Contains(out.String(), "not isolated") {
		t.Error(out.String(), err)
	}
	if over, err := i.endIfOver(); !over || err != nil || w.on {
		t.Error(over, err)
	}
	if over, err := i.endIfOver(); over || err != nil {
		t.Error("twice:", over, err)
	}
	if err := os.WriteFile(i.recordPath(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := i.isolate(testIsolation(time.Now()), false, nil, io.Discard); err == nil || w.on {
		t.Error("started over a record that cannot be read")
	}
	if err := i.end(); err != nil {
		t.Error("end must work without a record:", err)
	}
}
