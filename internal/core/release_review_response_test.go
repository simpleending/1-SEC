package core

// Regressions from the review of the recent releases, 2026-12-24.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

// countingFirewall keeps copies of a rule, as iptables does.
type countingFirewall struct {
	mu    sync.Mutex
	rules map[string]int
	delay time.Duration
	seen  func(line string)
}

func (f *countingFirewall) run(_ context.Context, name string, args ...string) ([]byte, error) {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	if f.seen != nil {
		f.seen(line)
	}
	for i, arg := range args {
		var ip string
		if arg == "-s" {
			ip = args[i+1]
		}
		if v, ok := strings.CutPrefix(arg, "name="); ok {
			ip = v
		}
		if ip == "" {
			continue
		}
		if args[1] == "FORWARD" {
			ip += " for containers"
		}
		switch {
		case args[0] == "-I" || strings.Contains(line, " add "):
			f.rules[ip]++
		case args[0] == "-D" && f.rules[ip] > 0:
			f.rules[ip]--
		case strings.Contains(line, " delete ") && f.rules[ip] > 0:
			f.rules[ip] = 0
		case f.rules[ip] == 0:
			return nil, exitStatus(1)
		}
	}
	return nil, nil
}

func (f *countingFirewall) count(ip string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.rules[ip] }

func blockFor(e *BlockIPExecutor, ip, duration string) error {
	_, _, err := e.Execute(context.Background(), testAlertWithIP("auth_fortress", ip, SeverityCritical),
		ResponseRule{Action: ActionBlockIP, Params: map[string]string{"duration": duration}}, zerolog.Nop())
	return err
}

func TestTwoModulesCannotLeaveABlockBehind(t *testing.T) {
	for _, goos := range []string{"linux", "windows"} {
		fw := &countingFirewall{rules: map[string]int{}, delay: time.Millisecond}
		e := &BlockIPExecutor{goos: goos, run: fw.run}
		const ip = "198.51.100.7"
		key := ip
		if goos == "windows" {
			key = windowsBlockRule(ip)
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if err := blockFor(e, ip, "300ms"); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := fw.count(key); n != 1 {
			t.Fatalf("%s: %d copies of one rule", goos, n)
		}
		waitFor(t, "the block to end", func() bool { return fw.count(key) == 0 && !e.ledger.has(ip) })
	}
}

func TestExpiryRemovesEveryCopy(t *testing.T) {
	fw := &countingFirewall{rules: map[string]int{"198.51.100.7": 3}} // left by an earlier version
	if err := removeBlock("linux", fw.run, "198.51.100.7", zerolog.Nop()); err != nil || fw.count("198.51.100.7") != 0 {
		t.Fatalf("err %v, %d copies left", err, fw.count("198.51.100.7"))
	}
	if err := removeBlock("linux", fw.run, "198.51.100.7", zerolog.Nop()); err != nil {
		t.Fatalf("a rule that is already gone is not a failure: %v", err)
	}
}

func TestBlockEndIsSavedBeforeTheRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocks.json")
	saved := false
	fw := &countingFirewall{rules: map[string]int{}}
	fw.seen = func(line string) {
		if strings.Contains(line, " -I ") {
			data, _ := os.ReadFile(path)
			saved = strings.Contains(string(data), "198.51.100.7")
		}
	}
	e := &BlockIPExecutor{goos: "linux", run: fw.run}
	e.ledger = newBlockLedger(path, zerolog.Nop(), func(string) error { return nil })
	t.Cleanup(e.ledger.close)
	if err := blockFor(e, "198.51.100.7", "1h"); err != nil || !saved {
		t.Fatalf("err %v, end of the block saved first: %v", err, saved)
	}
	// A block that fails must not leave an entry.
	e.run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no firewall") }
	if err := blockFor(e, "198.51.100.8", "1h"); err == nil || e.ledger.has("198.51.100.8") {
		t.Fatalf("err %v, still tracked %v", err, e.ledger.has("198.51.100.8"))
	}
}

func TestUnreadableDurationNeverBlocks(t *testing.T) {
	for _, word := range []string{"1d", "3600", "1 h", "0", "-1h"} {
		fw := &countingFirewall{rules: map[string]int{}}
		if err := blockFor(&BlockIPExecutor{goos: "linux", run: fw.run}, "198.51.100.7", word); err == nil || fw.count("198.51.100.7") != 0 {
			t.Errorf("%q: err %v, rules %d", word, err, fw.count("198.51.100.7"))
		}
		cfg := enforcementConfig("safe", false)
		cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, Actions: []ResponseRuleYAML{{Action: "block_ip", Params: map[string]string{"duration": word}}}}}
		if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, " "), "duration") {
			t.Errorf("%q passes validation: %v", word, errs)
		}
	}
}

func TestAllowListUnderstandsRangesAndSpellings(t *testing.T) {
	list := []string{"10.0.0.0/8", " 203.0.113.5 ", "2001:db8::/64", "::ffff:198.51.100.0/120"}
	for ip, want := range map[string]bool{
		"10.200.3.4": true, "11.0.0.1": false, "203.0.113.5": true, "::ffff:203.0.113.5": true, "203.0.113.6": false,
		"2001:DB8::5": true, "2001:db8:0:0:1::5": true, "2001:db8:0:1::5": false, "198.51.100.77": true, "not an address": false,
	} {
		if got := addressListed(list, ip); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	cfg := enforcementConfig("safe", false)
	cfg.Enforcement.GlobalAllowList = []string{"10.0.0.0/8", "vpn.example"}
	if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, " "), "vpn.example") {
		t.Errorf("an entry that can never match was accepted: %v", errs)
	}
}

func TestEngineNeverActsOnItself(t *testing.T) {
	fw := &countingFirewall{rules: map[string]int{}}
	e := &BlockIPExecutor{goos: "linux", run: fw.run}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ip := a.(*net.IPNet).IP.String()
		if err := blockFor(e, ip, "1h"); err == nil {
			t.Errorf("blocked its own address %s", ip)
		}
	}
	for _, g := range defaultGateways() {
		if err := blockFor(e, g.String(), "1h"); err == nil {
			t.Errorf("blocked its router %s", g)
		}
	}
	if len(fw.rules) != 0 {
		t.Error("a rule was added")
	}
	for _, c := range []struct {
		pid, name string
		refuse    bool
	}{{fmt.Sprint(os.Getpid()), "", true}, {"1", "", true}, {"999999", "", false}, {"", "systemd", true}, {"", "LSASS.EXE", true}, {"", "miner", false}} {
		if err := protectedProcess(c.pid, c.name); (err != nil) != c.refuse {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestDropConnectionAddsNoWindowsRule(t *testing.T) {
	e := &DropConnectionExecutor{goos: "windows"}
	alert := testAlertWithIP("llm_firewall", "198.51.100.7", SeverityCritical)
	if _, _, err := e.Execute(context.Background(), alert, ResponseRule{Action: ActionDropConnection}, zerolog.Nop()); !errors.Is(err, errDropOnWindows) {
		t.Fatal(err)
	}
	if missingTarget(e, alert) == "" {
		t.Error("the action should be skipped before it counts")
	}
}

func TestDryRunDoesNotAnnounceWhatWouldBeRefused(t *testing.T) {
	cfg := enforcementConfig("", true)
	cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"ransomware": {Enabled: true, MaxActionsPerMin: 5,
		Actions: []ResponseRuleYAML{{Action: "kill_process"}}}}
	re := testResponseEngine(t, cfg)
	defer re.Stop()
	for host, want := range map[string]ActionStatus{"esxi-07.example": ActionStatusSkipped, "127.0.0.1": ActionStatusDryRun} {
		alert := testAlertWithIP("ransomware", "198.51.100.1", SeverityCritical)
		alert.Metadata["process_host"], alert.Metadata["process_name"] = host, "miner"
		re.handleAlert(alert)
		records := re.GetRecords(1, "")
		if len(records) != 1 || records[0].Status != want {
			t.Errorf("%s: %+v, want %s", host, records, want)
		}
	}
}

func TestActionsWithoutATargetDoNotUseUpTheLimit(t *testing.T) {
	cfg := enforcementConfig("", false)
	cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, MaxActionsPerMin: 5, CooldownSeconds: 60,
		Actions: []ResponseRuleYAML{{Action: "block_ip"}, {Action: "disable_user"}, {Action: "quarantine_file"}, {Action: "kill_process"}}}}
	re := testResponseEngine(t, cfg)
	defer re.Stop()
	fw := &countingFirewall{rules: map[string]int{}}
	re.executors[ActionBlockIP] = &BlockIPExecutor{goos: "linux", run: fw.run}
	for range 30 {
		re.handleAlert(testAlertWithIP("auth_fortress", "198.51.100.1", SeverityCritical))
	}
	re.handleAlert(testAlertWithIP("auth_fortress", "198.51.100.2", SeverityCritical))
	if fw.count("198.51.100.2") != 1 {
		t.Fatal("the second attacker was not blocked")
	}
}

func TestPresetsPromiseOnlyWhatCanHappen(t *testing.T) {
	for _, name := range ValidPresets() {
		for module, policy := range GetPresetPolicies(name) {
			for _, a := range policy.Actions {
				if a.Action == "disable_user" || a.Action == "kill_process" && module != "ransomware" && module != "runtime_watcher" {
					t.Errorf("%s/%s: no built-in alert gives %s a target", name, module, a.Action)
				}
				if err := actionParamIssue(ActionType(a.Action), a.Params); err != nil {
					t.Errorf("%s/%s: %v", name, module, err)
				}
			}
		}
	}
}

// TestHelperScript lets the test program play the operator's script.
func TestHelperScript(t *testing.T) {
	switch os.Getenv("ONESEC_TEST_SCRIPT") {
	case "":
		t.Skip("only runs as a helper")
	case "daemon":
		// StartProcess keeps both of two equal names and the child reads the
		// first, so adding the name again would start children without end.
		t.Setenv("ONESEC_TEST_SCRIPT", "sleep")
		child, err := os.StartProcess(os.Args[0], []string{os.Args[0], "-test.run=TestHelperScript"},
			&os.ProcAttr{Files: []*os.File{nil, os.Stdout, os.Stderr}})
		if err != nil {
			t.Fatal(err)
		}
		child.Release()
	case "sleep":
		time.Sleep(15 * time.Second)
	case "loud":
		fmt.Print(strings.Repeat("x", 1<<20))
	}
}

func runScript(t *testing.T, kind, timeout string) (string, time.Duration, error) {
	t.Setenv("ONESEC_TEST_SCRIPT", kind)
	start := time.Now()
	_, details, err := (&CommandExecutor{}).Execute(context.Background(), testAlertWithIP("m", "198.51.100.1", SeverityHigh),
		ResponseRule{Action: ActionCommand, Params: map[string]string{"command": os.Args[0] + " -test.run=TestHelperScript", "timeout": timeout}}, zerolog.Nop())
	return details, time.Since(start), err
}

func TestCommandCannotHoldUpAlerts(t *testing.T) {
	if strings.Contains(os.Args[0], " ") {
		t.Skip("the test program's path has a space")
	}
	if _, took, err := runScript(t, "daemon", "20s"); err != nil || took > 12*time.Second {
		t.Errorf("a script that leaves a program behind: err %v after %s", err, took)
	}
	if _, took, err := runScript(t, "sleep", "500ms"); !errors.Is(err, context.DeadlineExceeded) || took > 12*time.Second {
		t.Errorf("a slow script: err %v after %s", err, took)
	}
	if out, err := runCommand(context.Background(), os.Args[0], "-test.run=TestHelperScript"); err != nil || len(out) > commandOutputLimit {
		t.Errorf("err %v, kept %d bytes", err, len(out))
	}
}

func TestOneValueStaysOneArgument(t *testing.T) {
	got := fillCommand("block.sh --title={{title}} {{username}}", map[string]string{
		"{{title}}": sanitizeShellArg("two words; rm -rf"), "{{username}}": sanitizeShellArg("--all")})
	if len(got) != 3 || got[1] != "--title=two words_ rm -rf" || got[2] != "all" {
		t.Fatalf("%q", got)
	}
	for _, ip := range []any{"198.51.100.12 --allow 203.0.113.66", nil, "x"} {
		alert := testAlertWithIP("m", "", SeverityHigh)
		alert.Metadata["source_ip"] = ip
		if _, _, err := (&CommandExecutor{}).Execute(context.Background(), alert,
			ResponseRule{Params: map[string]string{"command": "no-such-program {{source_ip}}"}}, zerolog.Nop()); err == nil || !strings.Contains(err.Error(), "source address") {
			t.Errorf("%v: %v", ip, err)
		}
	}
}

func TestApprovalSettingsAreChecked(t *testing.T) {
	cfg := enforcementConfig("safe", false)
	cfg.Enforcement.ApprovalGate = ApprovalGateConfig{Enabled: true, RequireApproval: []string{"block-ip"}}
	if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, " "), "block-ip") {
		t.Errorf("a typing mistake removed an approval: %v", errs)
	}
	gate := NewApprovalGate(zerolog.Nop(), ApprovalGateConfig{Enabled: true})
	defer gate.Stop()
	if !gate.RequiresApproval(ActionKillProcess) {
		t.Error("enabled: true alone should ask for approval")
	}
	first := gate.Submit(testAlertWithIP("m", "198.51.100.1", SeverityHigh), ResponseRule{Action: ActionBlockIP}, "198.51.100.1")
	gate.Submit(testAlertWithIP("m", "198.51.100.2", SeverityHigh), ResponseRule{Action: ActionBlockIP}, "198.51.100.2")
	if _, err := gate.Approve(first, "test"); err != nil {
		t.Error(err)
	}
}

func TestRepeatsCannotPushOutAnApproval(t *testing.T) {
	gate := NewApprovalGate(zerolog.Nop(), ApprovalGateConfig{Enabled: true, MaxPending: 10})
	defer gate.Stop()
	submit := func(ip string, s Severity) string {
		return gate.Submit(testAlertWithIP("m", ip, s), ResponseRule{Action: ActionBlockIP}, ip)
	}
	critical := submit("198.51.100.1", SeverityCritical)
	repeat := submit("198.51.100.2", SeverityMedium)
	for range 50 {
		if submit("198.51.100.2", SeverityMedium) != repeat {
			t.Fatal("a repeat opened a second request")
		}
	}
	for n := range 50 {
		submit(fmt.Sprintf("203.0.113.%d", n), SeverityMedium)
	}
	if _, err := gate.Approve(critical, "test"); err != nil {
		t.Fatal(err)
	}
}

func TestLongCooldownIsKept(t *testing.T) {
	re := testResponseEngine(t, enforcementConfig("safe", false))
	defer re.Stop()
	re.mu.Lock()
	defer re.mu.Unlock()
	re.policies["m"] = &ResponsePolicy{Cooldown: 24 * time.Hour}
	now := time.Now()
	re.cooldowns = map[string]time.Time{"recent": now.Add(-3 * time.Hour), "old": now.Add(-25 * time.Hour)}
	re.forgetCooldowns(now)
	if len(re.cooldowns) != 1 || re.cooldowns["recent"].IsZero() {
		t.Fatalf("%v", re.cooldowns)
	}
}

func TestWebhookUsesTheTemplate(t *testing.T) {
	d := NewWebhookDispatcher(zerolog.Nop(), DefaultWebhookRetryConfig())
	defer d.Stop()
	bodies := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		bodies <- string(buf[:n])
	}))
	defer srv.Close()
	alert := testAlertWithIP("m", "198.51.100.1", SeverityHigh)
	alert.ID, alert.Title = "short", "<!channel> look"
	payload := GetNotificationTemplate("slack").Format(alert, ResponseRule{})
	d.deliver(srv.Client(), &WebhookDelivery{ID: "x", URL: srv.URL, Payload: payload})
	if body := <-bodies; !strings.Contains(body, `"blocks"`) || strings.Contains(body, "<!channel>") {
		t.Errorf("%s", body)
	}
	for _, name := range ValidTemplateNames() {
		GetNotificationTemplate(name).Format(alert, ResponseRule{}) // short IDs must not panic
	}
	x := &WebhookExecutor{Dispatcher: d}
	if _, _, err := x.Execute(context.Background(), alert, ResponseRule{Params: map[string]string{"url": "https://hooks.example.com/x", "template": "slak"}}, zerolog.Nop()); err == nil {
		t.Error("an unknown template was accepted")
	}
	if actionParamIssue(ActionWebhook, map[string]string{"template": "slak"}) == nil {
		t.Error("an unknown template passes validation")
	}
}

// Lists handed to the API must not change while they are being written out.
func TestPublishedRecordsAreCopies(t *testing.T) {
	gate := NewApprovalGate(zerolog.Nop(), ApprovalGateConfig{Enabled: true})
	defer gate.Stop()
	p := NewAlertPipeline(zerolog.Nop(), 10)
	alert := testAlertWithIP("m", "198.51.100.1", SeverityHigh)
	p.Process(alert)
	id := gate.Submit(alert, ResponseRule{Action: ActionBlockIP}, "198.51.100.1")
	pending, held := gate.GetPending()[0], p.GetAlerts(SeverityInfo, 10)[0]
	var wg sync.WaitGroup
	wg.Go(func() { gate.Approve(id, "test"); p.UpdateAlertStatus(alert.ID, AlertStatusResolved) })
	wg.Go(func() { _ = pending.Status + pending.Target; _ = held.Status })
	wg.Wait()
	if pending.Status != "pending" || held.Status != AlertStatusOpen || p.GetAlertByID(alert.ID).Status != AlertStatusResolved {
		t.Fatalf("%s %v", pending.Status, held.Status)
	}
}

type hidesOthers struct{ io.Reader }

func TestCommandOutputStaysBounded(t *testing.T) {
	var out cappedOutput
	if n, err := io.Copy(&out, hidesOthers{strings.NewReader(strings.Repeat("x", 1<<20))}); n != 1<<20 || err != nil || out.buf.Len() != commandOutputLimit {
		t.Fatalf("kept %d bytes of %d, %v", out.buf.Len(), n, err)
	}
}

func TestHostNetworkIsReadOnceInAWhile(t *testing.T) {
	var m networkMemory
	now := time.Now()
	m.read(now)
	m.own = []netip.Addr{netip.MustParseAddr("192.0.2.1")} // stands for a remembered answer
	if own, _ := m.read(now.Add(4 * time.Second)); len(own) != 1 || own[0].String() != "192.0.2.1" {
		t.Fatal("asked the system again within the interval")
	}
	if own, _ := m.read(now.Add(6 * time.Second)); len(own) == 1 && own[0].String() == "192.0.2.1" {
		t.Fatal("kept an old answer")
	}
}
