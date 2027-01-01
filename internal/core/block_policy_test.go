package core

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func policyOf(t *testing.T, c *EnforcementConfig) blockPolicy {
	t.Helper()
	p, err := c.blockPolicy()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// blocker uses a firewall that only exists in the test.
func blocker(t *testing.T, path string, c *EnforcementConfig) (*BlockIPExecutor, *fakeFirewall) {
	t.Helper()
	fw := &fakeFirewall{}
	e := &BlockIPExecutor{goos: "linux", run: fw.run, policy: policyOf(t, c)}
	e.ledger = newBlockLedger(path, zerolog.Nop(), func(string) error { return nil })
	if e.policy.factor > 1 {
		e.ledger.remember = e.policy.remember
	}
	if err := e.ledger.restore(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.ledger.close)
	return e, fw
}

// blockOnce blocks once and returns how long.
func blockOnce(t *testing.T, e *BlockIPExecutor, ip string) (string, time.Duration) {
	t.Helper()
	target, _, err := e.Execute(context.Background(), testAlertWithIP("auth_fortress", ip, SeverityCritical),
		ResponseRule{Action: ActionBlockIP, Params: map[string]string{"duration": "1h"}}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	e.ledger.mu.Lock()
	defer e.ledger.mu.Unlock()
	return target, time.Until(e.ledger.active[target]).Round(time.Minute)
}

func TestEachFurtherBlockLastsLonger(t *testing.T) {
	path, ip := filepath.Join(t.TempDir(), "blocks.json"), "198.51.100.7"
	settings := &EnforcementConfig{RepeatBlocks: &RepeatBlocksConfig{Factor: 4, MaxDuration: "1d"}}
	e, _ := blocker(t, path, settings)
	for i, want := range []time.Duration{time.Hour, 4 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		if _, got := blockOnce(t, e, ip); got != want {
			t.Fatalf("block %d lasts %s, not %s", i+1, got, want)
		}
		if _, got := blockOnce(t, e, ip); got != want { // a late log line about a blocked address
			t.Fatalf("a report during block %d changed it to %s", i+1, got)
		}
		_ = e.ledger.forget(ip) // the time is over
		e.ledger.close()
		e, _ = blocker(t, path, settings) // and the computer started again
	}
	if _, got := blockOnce(t, e, "198.51.100.8"); got != time.Hour {
		t.Fatalf("another address gets %s", got)
	}

	// An operator who ends a block says that it was a mistake.
	_, _ = blockOnce(t, e, ip)
	if err := e.release(ip, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	if _, got := blockOnce(t, e, ip); got != time.Hour {
		t.Fatalf("the block after a pardon lasts %s", got)
	}

	// After the time to remember, it starts again.
	e.ledger.past["198.51.100.9"] = pastBlock{5, time.Now().Add(-31 * 24 * time.Hour)}
	if _, got := blockOnce(t, e, "198.51.100.9"); got != time.Hour {
		t.Fatalf("an old block still counts: %s", got)
	}
}

func TestBlocksStayEqualWithoutTheSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocks.json")
	e, _ := blocker(t, path, &EnforcementConfig{})
	for range 3 {
		if target, got := blockOnce(t, e, "2001:db8:1:2::7"); got != time.Hour || target != "2001:db8:1:2::7" {
			t.Fatal(target, got)
		}
		_ = e.ledger.forget("2001:db8:1:2::7")
	}
	if data, _ := os.ReadFile(path); string(data) != "[]" {
		t.Fatalf("kept %s", data)
	}
}

func TestRepeatedBlocksAreBounded(t *testing.T) {
	e, _ := blocker(t, "", &EnforcementConfig{RepeatBlocks: &RepeatBlocksConfig{Factor: 100, MaxDuration: "3650d"}})
	if got := e.policy.length(time.Hour, 1<<20); got != longestBlockDuration {
		t.Fatalf("lasts %s", got)
	}
	if got := e.policy.length(longestBlockDuration*2, 3); got != longestBlockDuration*2 {
		t.Fatalf("a repeat is shorter than the rule says: %s", got)
	}
	now := time.Now()
	for i := range rememberedBlocks + 10 {
		e.ledger.past[strings.Repeat("x", 1+i%7)+time.Duration(i).String()] = pastBlock{1, now.Add(time.Duration(i) * time.Second)}
		if len(e.ledger.past) == rememberedBlocks {
			break
		}
	}
	_, _ = blockOnce(t, e, "198.51.100.7")
	if _, ok := e.ledger.past["198.51.100.7"]; !ok || len(e.ledger.past) != rememberedBlocks {
		t.Fatalf("%d are remembered", len(e.ledger.past))
	}
}

func TestAFailedBlockIsNotCounted(t *testing.T) {
	e, fw := blocker(t, "", &EnforcementConfig{RepeatBlocks: &RepeatBlocksConfig{Factor: 4}})
	fw.fail = map[string]bool{"iptables -I INPUT": true}
	if block(t, e, "198.51.100.7") == nil {
		t.Fatal("the failure is hidden")
	}
	fw.fail = nil
	if _, got := blockOnce(t, e, "198.51.100.7"); got != time.Hour {
		t.Fatalf("lasts %s", got)
	}
}

func TestIPv6NetworkIsBlocked(t *testing.T) {
	e, fw := blocker(t, "", &EnforcementConfig{IPv6BlockPrefix: 64, GlobalAllowList: []string{"2001:db8:1:3::5"},
		Policies: map[string]ResponsePolicyYAML{"x": {AllowList: []string{"2001:db8:9::/48"}}}})
	for ip, want := range map[string]string{
		"2001:db8:1:2:aaaa::7": "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::8": "2001:db8:1:2::/64", // the same computer with a new address
		"2001:db8:1:3::7":      "2001:db8:1:3::7",   // its network has an address that is never blocked
		"2001:db8:9:1::7":      "2001:db8:9:1::7",
		"fd00:1:2:3::7":        "fd00:1:2:3::7", // the own network
		"198.51.100.7":         "198.51.100.7",
		"::ffff:198.51.100.7":  "198.51.100.7",
	} {
		if got, _ := blockOnce(t, e, ip); got != want {
			t.Errorf("%s blocks %s, not %s", ip, got, want)
		}
	}
	if !fw.has("ip6tables -I INPUT -s 2001:db8:1:2::/64 -j DROP -w") {
		t.Fatalf("%v", fw.calls)
	}
	if err := e.release("2001:db8:1:2::/64", zerolog.Nop()); err != nil || !fw.has("ip6tables -D INPUT -s 2001:db8:1:2::/64 -j DROP -w") {
		t.Fatalf("not released: %v %v", err, fw.calls)
	}
}

func TestBlockListLeavesOutTheAllowList(t *testing.T) {
	cfg := enforcementConfig("safe", true)
	cfg.Bus.DataDir = t.TempDir()
	cfg.Enforcement.GlobalAllowList = []string{"198.51.100.0/28", "2001:db8:5::1"}
	later, over := time.Now().Add(time.Hour).UTC().Format(time.RFC3339), time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	state := ""
	for ip, end := range map[string]string{"203.0.113.9": later, "2001:db8:4::/64": later, "198.51.100.1": later, "2001:db8:5::/64": later,
		"0.0.0.0/0": later, "::/64": later, "10.0.0.0/8": later, "x\n0.0.0.0": later} {
		state += `,{"ip":` + quoted(ip) + `,"expires":"` + end + `"}`
	}
	state += `,{"ip":"203.0.113.77","expires":"` + over + `","times":2,"ended":true}`
	if err := os.WriteFile(blockStatePath(cfg), []byte("["+state[1:]+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	re := testResponseEngine(t, cfg)
	if got, err := re.BlockedAddresses(); err == nil {
		t.Fatalf("a list before the state was read: %v", got)
	}
	re.Start(t.Context())
	defer re.Stop()
	got, err := re.BlockedAddresses()
	if want := []string{"2001:db8:4::/64", "203.0.113.9"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := (*ResponseEngine)(nil).BlockedAddresses(); err == nil {
		t.Fatal("no engine gives an empty list")
	}
}

func quoted(s string) string { return `"` + strings.ReplaceAll(s, "\n", `\n`) + `"` }

func TestUnblockByAddressAfterARestart(t *testing.T) {
	cfg := enforcementConfig("safe", false)
	cfg.Bus.DataDir = t.TempDir()
	re := testResponseEngine(t, cfg)
	fw := &fakeFirewall{}
	re.blocks.goos, re.blocks.run = "linux", fw.run
	re.Start(t.Context())
	defer re.Stop()
	later := time.Now().Add(time.Hour)
	for _, ip := range []string{"203.0.113.9", "2001:db8:1:2::/64", "203.0.113.10"} {
		_ = re.blocks.ledger.add(ip, later)
	}
	defer re.blocks.ledger.close()
	for ip, want := range map[string]string{"203.0.113.9": "203.0.113.9", "2001:db8:1:2::77": "2001:db8:1:2::/64"} {
		if got, err := re.Unblock(netip.MustParseAddr(ip)); got != want || err != nil || !fw.has(iptablesFor(want)+" -D INPUT -s "+want+" -j DROP -w") {
			t.Errorf("%s: %q %v", ip, got, err)
		}
	}
	if _, err := re.Unblock(netip.MustParseAddr("203.0.113.9")); !errors.Is(err, ErrNotBlocked) {
		t.Fatalf("twice: %v", err)
	}
	if got, err := re.BlockedAddresses(); err != nil || len(got) != 1 {
		t.Fatalf("%v stay, %v", got, err)
	}
}

func TestBlockSettingsAreChecked(t *testing.T) {
	for word, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "90m": 90 * time.Minute, "3650d": longestBlockDuration,
		"": 0, "d": 0, "-1d": 0, "0d": 0, "1.5d": 0, "3651d": 0, "99999999999999999999d": 0, "1w": 0, "7 d": 0, "999999h": 0} {
		if got, long, err := parseDays(word); want > 0 && (got != want || long || err != nil) || want == 0 && err == nil && !long {
			t.Errorf("%q: %s %v", word, got, err)
		}
	}
	for name, c := range map[string]*EnforcementConfig{
		"factor":       {RepeatBlocks: &RepeatBlocksConfig{Factor: -1}},
		"large factor": {RepeatBlocks: &RepeatBlocksConfig{Factor: 101}},
		"max_duration": {RepeatBlocks: &RepeatBlocksConfig{Factor: 2, MaxDuration: "long"}},
		"above limit":  {RepeatBlocks: &RepeatBlocksConfig{Factor: 2, MaxDuration: "3651d"}},
		"remember":     {RepeatBlocks: &RepeatBlocksConfig{Factor: 2, Remember: "0d"}},
		"prefix":       {IPv6BlockPrefix: 48},
	} {
		cfg := enforcementConfig("safe", true)
		c.Enabled, c.Preset = true, "safe"
		cfg.Enforcement = c
		if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, "\n"), "enforcement.") {
			t.Errorf("%s: %v", name, errs)
		}
	}
}

// Such times worked before there was a limit, so they must still start the engine.
func TestVeryLongBlockIsShortened(t *testing.T) {
	for word, want := range map[string]struct {
		d      time.Duration
		warned bool
	}{"876000h": {longestBlockDuration, true}, "9999d": {longestBlockDuration, true}, "87600h": {longestBlockDuration, false}, "168h": {168 * time.Hour, false}} {
		if d, err := blockDuration(map[string]string{"duration": word}); err != nil || d != want.d {
			t.Errorf("%s: %s %v", word, d, err)
		}
		cfg := enforcementConfig("safe", true)
		params := map[string]string{"duration": word}
		cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, Actions: []ResponseRuleYAML{{Action: "block_ip", Params: params}}}}
		cfg.Enforcement.ActionChains = []ActionChain{{Name: "mine", Steps: []ChainStep{{Name: "one", Action: ActionBlockIP, Params: params}}}}
		warnings, errs := cfg.Validate()
		if len(errs) != 0 || strings.Count(strings.Join(warnings, "\n"), "3650 days") != map[bool]int{true: 2}[want.warned] {
			t.Errorf("%s: %q %q", word, warnings, errs)
		}
	}
}
