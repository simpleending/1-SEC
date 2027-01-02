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

func prefixes(words ...string) (out []netip.Prefix) {
	for _, word := range words {
		out = append(out, netip.MustParsePrefix(word))
	}
	return out
}

func TestRangesThatMustStayReachable(t *testing.T) {
	p := blockPolicy{allowed: []string{"198.51.100.77", "2001:db8::/32"}, protected: []string{"192.0.2.128/25"}}
	wide := blockPolicy{prefix6: 64, protected: []string{"2606:4700:1:1::10"}}
	for ip, want := range map[string]string{"2606:4700:1:1::99": "2606:4700:1:1::99", "2606:4700:1:2::99": "2606:4700:1:2::/64"} {
		if got := wide.target(ip); got != want {
			t.Errorf("%s blocks %s, beside the address from which the computer is managed", ip, got)
		}
	}
	server := prefixes("127.0.0.1/8", "93.184.216.34/24", "10.20.0.7/16", "172.17.0.1/16", "100.101.102.103/32", "2001:db8::7/64")
	router := []netip.Addr{netip.MustParseAddr("93.184.216.1")}
	for word, want := range map[string]string{
		"203.0.113.0/24":     "",
		"203.0.0.0/16":       "",
		"203.0.113.64/26":    "",
		"198.51.100.0/26":    "", // beside the allowed address
		"192.0.2.0/25":       "",
		"93.184.216.128/25":  "", // neighbours at the same provider, without the router
		"192.168.0.0/16":     "", // private, but not a network of this computer
		"203.0.113.5/24":     "write 203.0.113.0/24",
		"203.0.0.0/15":       "too wide",
		"0.0.0.0/0":          "too wide",
		"127.0.0.0/16":       "every computer needs",
		"127.1.0.0/24":       "every computer needs",
		"0.0.0.0/16":         "every computer needs",
		"169.254.169.0/24":   "every computer needs",
		"224.0.0.0/24":       "every computer needs",
		"255.255.255.0/24":   "every computer needs",
		"93.184.216.32/27":   "an address of this computer",
		"93.184.0.0/16":      "an address of this computer",
		"93.184.216.0/28":    "the router",
		"10.20.30.0/24":      "the network of this computer",
		"172.17.5.0/24":      "the network of this computer",
		"100.64.5.0/24":      "which a network of this computer uses",
		"198.51.100.0/24":    "an allow list",
		"198.51.0.0/16":      "an allow list",
		"192.0.2.0/24":       "management addresses",
		"192.0.2.192/28":     "management addresses",
		"2001:db8:1::/48":    "only IPv4",
		"::ffff:1.2.3.0/120": "only IPv4",
	} {
		err := p.rangeProblemAt(netip.MustParsePrefix(word), widestRangeByHand, server, router)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", word, err, want)
		}
	}
	if p.rangeProblemAt(netip.MustParsePrefix("203.0.0.0/23"), widestRangeByPolicy, server, router) == nil {
		t.Error("a policy may block more than a /24")
	}
	if p.rangeProblemAt(netip.MustParsePrefix("203.0.113.0/24"), widestRangeByHand, nil, router) == nil {
		t.Error("blocked without knowing the addresses of this computer")
	}
	if p.rangeProblemAt(netip.MustParsePrefix("93.184.216.128/25"), widestRangeByHand, server, nil) == nil {
		t.Error("blocked a part of the own network without knowing the router")
	}
}

func TestPolicyWidensOnlyAfterSeveralAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocks.json")
	settings := &EnforcementConfig{IPv4BlockRange: &IPv4BlockRangeConfig{Prefix: 24, MinAddresses: 3}, GlobalAllowList: []string{"198.51.100.200"}}
	e, fw := blocker(t, path, settings)
	for _, step := range [][2]string{
		{"203.0.113.5", "203.0.113.5"},
		{"203.0.113.5", "203.0.113.5"}, // the same one again
		{"203.0.112.9", "203.0.112.9"}, // next door
		{"203.0.113.6", "203.0.113.6"},
		{"203.0.114.7", "203.0.114.7"},
		{"198.51.100.1", "198.51.100.1"}, {"198.51.100.2", "198.51.100.2"}, {"198.51.100.3", "198.51.100.3"}, {"198.51.100.4", "198.51.100.4"}, // its range has an allowed address
		{"10.9.8.1", "10.9.8.1"}, {"10.9.8.2", "10.9.8.2"}, {"10.9.8.3", "10.9.8.3"}, {"10.9.8.4", "10.9.8.4"},
		{"2001:db8:7::1", "2001:db8:7::1"}, {"2001:db8:7::2", "2001:db8:7::2"}, {"2001:db8:7::3", "2001:db8:7::3"},
		{"203.0.113.250", "203.0.113.0/24"},
		{"203.0.113.251", "203.0.113.0/24"},
	} {
		if got, _ := blockOnce(t, e, step[0]); got != step[1] {
			t.Fatalf("%s blocks %s, not %s", step[0], got, step[1])
		}
	}
	if !fw.has("iptables -I INPUT -s 203.0.113.0/24 -j DROP -w") || !fw.has("iptables -I FORWARD -s 203.0.113.0/24 -j DROP -w") {
		t.Fatal(fw.calls)
	}

	// The range is still there after a restart, and a person can end it.
	e.ledger.close()
	e, fw = blocker(t, path, settings)
	if !e.ledger.has("203.0.113.0/24") {
		t.Fatal("the restart lost the range")
	}
	if err := e.release("203.0.113.0/24", zerolog.Nop()); err != nil || !fw.has("iptables -D INPUT -s 203.0.113.0/24 -j DROP -w") {
		t.Fatal(err, fw.calls)
	}
	e.ledger.close()
	e, _ = blocker(t, path, settings)
	if got, _ := blockOnce(t, e, "203.0.113.99"); got != "203.0.113.99" {
		t.Fatalf("blocked %s again after a person ended it", got)
	}
	e.ledger.alone["203.0.113.0/24"] = time.Now().Add(-time.Second) // a day later
	if got, _ := blockOnce(t, e, "203.0.113.100"); got != "203.0.113.0/24" {
		t.Fatalf("a day later: %s", got)
	}
}

func TestNoRangeWithoutTheSetting(t *testing.T) {
	e, _ := blocker(t, "", &EnforcementConfig{})
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7"} {
		if got, _ := blockOnce(t, e, ip); got != ip {
			t.Fatalf("%s blocks %s", ip, got)
		}
	}
}

func TestBlockRangeSettings(t *testing.T) {
	for _, c := range []struct {
		set       IPv4BlockRangeConfig
		attackers int // 0: an error
	}{
		{IPv4BlockRangeConfig{Prefix: 24}, 5}, {IPv4BlockRangeConfig{Prefix: 30}, 4}, {IPv4BlockRangeConfig{Prefix: 24, MinAddresses: 3}, 3},
		{IPv4BlockRangeConfig{Prefix: 24, MinAddresses: 256}, 256},
		{IPv4BlockRangeConfig{}, 0}, {IPv4BlockRangeConfig{Prefix: 23}, 0}, {IPv4BlockRangeConfig{Prefix: 31}, 0}, {IPv4BlockRangeConfig{Prefix: 32}, 0},
		{IPv4BlockRangeConfig{Prefix: 24, MinAddresses: 2}, 0}, {IPv4BlockRangeConfig{Prefix: 24, MinAddresses: -1}, 0}, {IPv4BlockRangeConfig{Prefix: 30, MinAddresses: 5}, 0},
	} {
		p, err := (&EnforcementConfig{IPv4BlockRange: &c.set}).blockPolicy()
		if (err == nil) != (c.attackers > 0) || p.attackers != c.attackers {
			t.Errorf("%+v: %d %v", c.set, p.attackers, err)
		}
	}
}

func TestBlockByHand(t *testing.T) {
	cfg := enforcementConfig("safe", false)
	cfg.Bus.DataDir = t.TempDir()
	cfg.Enforcement.GlobalAllowList = []string{"198.51.100.9"}
	cfg.ManagementAccess = ManagementAccessConfig{AllowedSources: []string{"192.0.2.0/24"}, AllowedOperators: []string{"a@example.com"}}
	cfg.WebDoor.TrustedProxies = []string{"203.0.112.7"}
	re := testResponseEngine(t, cfg)
	fw := &fakeFirewall{}
	re.blocks.goos, re.blocks.run = "linux", fw.run
	re.Start(t.Context())
	defer re.Stop()

	nowhere := netip.Addr{}
	done, err := re.BlockByHand("203.0.113.0/24", "2h", "operator:a", nowhere)
	if err != nil || done.Target != "203.0.113.0/24" || done.Addresses != 256 || done.Effect != EffectRulePresent || time.Until(done.Ends).Round(time.Minute) != 2*time.Hour {
		t.Fatalf("%+v %v", done, err)
	}
	if !fw.has("iptables -I INPUT -s 203.0.113.0/24 -j DROP -w") {
		t.Fatal(fw.calls)
	}
	if done, err := re.BlockByHand(" 198.51.100.20 ", "", "x", nowhere); err != nil || done.Target != "198.51.100.20" || done.Addresses != 0 {
		t.Fatalf("one address: %+v %v", done, err)
	}
	if done, err := re.BlockByHand("198.51.100.21/32", "1d", "x", nowhere); err != nil || done.Target != "198.51.100.21" {
		t.Fatalf("one address as a range: %+v %v", done, err)
	}
	if got, err := re.BlockedAddresses(); err != nil || !slices.Equal(got, []string{"198.51.100.20", "198.51.100.21", "203.0.113.0/24"}) {
		t.Fatal(got, err)
	}
	records := re.GetRecords(10, "operator")
	if len(records) != 3 || records[2].Target != "203.0.113.0/24" || records[2].Status != ActionStatusSuccess || !strings.Contains(records[2].Details, "operator:a") {
		t.Fatalf("%+v", records)
	}

	before := len(fw.calls)
	for word, duration := range map[string]string{
		"198.51.100.0/24": "1h", "198.51.100.9": "1h", "192.0.2.16/28": "1h", "192.0.2.5": "1h", "203.0.112.0/24": "1h", "127.0.0.1": "1h", "127.0.0.0/24": "1h",
		"0.0.0.0/0": "1h", "": "1h", "example.com": "1h", "203.0.0.0/8": "1h", "203.0.111.0/24; reboot": "1h", "-I": "1h",
		"203.0.110.0/24": "31d", "203.0.109.0/24": "10s", "203.0.108.0/24": "soon", "203.0.107.4": "-1h",
	} {
		if _, err := re.BlockByHand(word, duration, "x", nowhere); !errors.Is(err, ErrBlockRefused) {
			t.Errorf("%q for %s: %v", word, duration, err)
		}
	}
	if _, err := re.BlockByHand("203.0.106.0/24", "1h", "x", netip.MustParseAddr("::ffff:203.0.106.44")); !errors.Is(err, ErrBlockRefused) {
		t.Errorf("a person could block themselves: %v", err)
	}
	if len(fw.calls) != before {
		t.Errorf("a refused block changed the firewall: %v", fw.calls[before:])
	}

	// An address inside a blocked range ends the whole block, a range only itself.
	if _, err := re.UnblockRange(netip.MustParsePrefix("203.0.113.0/25")); !errors.Is(err, ErrNotBlocked) {
		t.Errorf("another range: %v", err)
	}
	if got, err := re.UnblockRange(netip.MustParsePrefix("203.0.113.0/24")); err != nil || got != "203.0.113.0/24" {
		t.Errorf("%q %v", got, err)
	}
	if got, err := re.BlockedAddresses(); err != nil || len(got) != 2 {
		t.Error(got, err)
	}

	cfg.Enforcement.SetDryRun(true)
	before = len(fw.calls)
	if done, err := re.BlockByHand("203.0.105.0/24", "1h", "x", nowhere); err != nil || !done.DryRun || len(fw.calls) != before || re.blocks.ledger.has("203.0.105.0/24") {
		t.Errorf("a dry run did something: %+v %v", done, err)
	}
	if _, err := (*ResponseEngine)(nil).BlockByHand("203.0.113.5", "1h", "x", nowhere); !errors.Is(err, ErrBlockRefused) {
		t.Errorf("without an engine: %v", err)
	}
}

func TestAFailedRangeIsNotKept(t *testing.T) {
	cfg := enforcementConfig("safe", false)
	cfg.Bus.DataDir = t.TempDir()
	re := testResponseEngine(t, cfg)
	fw := &fakeFirewall{fail: map[string]bool{"iptables -I INPUT": true}}
	re.blocks.goos, re.blocks.run = "linux", fw.run
	re.Start(t.Context())
	defer re.Stop()
	if _, err := re.BlockByHand("203.0.113.0/24", "1h", "x", netip.Addr{}); err == nil || errors.Is(err, ErrBlockRefused) {
		t.Fatal(err)
	}
	if records := re.GetRecords(1, ""); re.blocks.ledger.has("203.0.113.0/24") || len(records) != 1 || records[0].Status != ActionStatusFailed {
		t.Fatalf("%+v", records)
	}
}

// The allow list can change between two starts. Then the old range must go.
func TestSavedRangeEndsWhenItIsNoLongerAllowed(t *testing.T) {
	cfg := enforcementConfig("safe", false)
	cfg.Bus.DataDir = t.TempDir()
	cfg.Enforcement.GlobalAllowList = []string{"203.0.113.40"}
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	state := `[{"ip":"203.0.113.0/24","expires":"` + later + `"},{"ip":"203.0.112.0/24","expires":"` + later + `"},{"ip":"203.0.0.0/15","expires":"` + later + `"},{"ip":"203.0.111.9/24","expires":"` + later + `"}]`
	if err := os.WriteFile(blockStatePath(cfg), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	re := testResponseEngine(t, cfg)
	gone := make(chan string, 9)
	re.blocks.ledger.remove = func(ip string) error { gone <- ip; return nil }
	re.Start(t.Context())
	defer re.Stop()
	select {
	case ip := <-gone:
		if ip != "203.0.113.0/24" {
			t.Fatal(ip)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the range stays")
	}
	waitFor(t, "the list", func() bool {
		got, err := re.BlockedAddresses()
		return err == nil && slices.Equal(got, []string{"203.0.112.0/24"})
	})
}

func TestMacReadsARangeBack(t *testing.T) {
	table := "   198.51.100.7\n   203.0.113.0/24\n   2001:db8:1:2::/64\n"
	fw := &fakeFirewall{reply: map[string]string{"pfctl -t 1sec_blocked -T show": table}}
	for target, want := range map[string]string{"203.0.113.0/24": EffectRulePresent, "2001:db8:1:2::/64": EffectRulePresent, "203.0.113.0/25": EffectRuleMissing, "203.0.112.0/24": EffectRuleMissing} {
		if got := blockRule(context.Background(), "darwin", fw.run, target); got != want {
			t.Errorf("%s: %s, want %s", target, got, want)
		}
	}
	fw.reply["pfctl -t 1sec_blocked -T show"] = strings.Repeat("   198.51.100.7\n", commandOutputLimit/16+1)
	if got := blockRule(context.Background(), "darwin", fw.run, "203.0.113.0/24"); got != EffectUnchecked {
		t.Errorf("a list that was cut off: %s", got)
	}
}
