package core

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func livePart(t *testing.T, view LiveView, name string) map[string]string {
	t.Helper()
	for _, part := range view.Parts {
		if part.Name == name {
			got := map[string]string{}
			for _, check := range part.Checks {
				got[check.Label] = check.Value
			}
			return got
		}
	}
	t.Fatalf("part %q is missing", name)
	return nil
}

func TestLiveViewShowsProtectionAndOpenAlerts(t *testing.T) {
	const attacker = "198.51.100.77"
	e := liveTestEngine(t)
	e.Pipeline.Process(&Alert{ID: "a2", Module: "live_test", Type: "t", Severity: SeverityCritical, Title: "second"})
	view := e.LiveView(false)
	if got := livePart(t, view, "alerts"); got["critical open"] != "1" || got["high open"] != "1" || got["low open"] != "0" || got["kept"] != "2" || got["limit"] != "200" {
		t.Errorf("alerts: %v", got)
	}
	for name, state := range map[string]string{"protection": "off", "approvals": "off", "action chains": "none", "alert grouping": "off", "rust scanner": "off", "syslog receiver": "off", "operators": "off", "website sharing": "off"} {
		if got := livePart(t, view, name); got["state"] != state {
			t.Errorf("%s: %v, want %s", name, got, state)
		}
	}

	e.Config.Archive.Enabled = true // switched on, but it did not start
	if got := livePart(t, e.LiveView(false), "archive"); got["state"] != "not running" {
		t.Errorf("a part that failed must not look switched off: %v", got)
	}

	cfg := enforcementConfig("", false)
	cfg.Enforcement.ApprovalGate = ApprovalGateConfig{Enabled: true}
	cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, Actions: []ResponseRuleYAML{{Action: "log_only"}}}}
	cfg.Syslog.Enabled, cfg.Syslog.Protocol, cfg.Syslog.Port = true, "udp", 1514
	cfg.Cloud = CloudConfig{Enabled: true, APIKey: liveSecret, ShareLiveView: true}
	re := testResponseEngine(t, cfg)
	defer re.Stop()
	soon := time.Now().Add(time.Hour)
	if err := re.blocks.ledger.add(attacker, soon); err != nil {
		t.Fatal(err)
	}
	if err := re.blocks.ledger.add("198.51.100.78", soon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.Config, e.ResponseEngine = cfg, re
	e.AlertBatcher = NewAlertBatcher(e.Logger, AlertBatcherConfig{Enabled: true})
	defer e.AlertBatcher.Stop()
	e.AlertBatcher.Ingest(testAlertWithIP("auth_fortress", attacker, SeverityHigh))
	view = e.LiveView(false)
	got := livePart(t, view, "protection")
	if got["state"] != "on" || got["addresses blocked now"] != "2" || got["next block ends"] != soon.UTC().Format(time.RFC3339) || !strings.HasPrefix(got["can block"], "no, ") {
		t.Errorf("a policy without a block rule must not look like blocking: %v", got)
	}
	if got := livePart(t, view, "alert grouping"); got["open groups"] != "1" {
		t.Errorf("grouping: %v", got)
	}
	if got := livePart(t, view, "approvals"); got["waiting"] != "0" {
		t.Errorf("approvals: %v", got)
	}
	if got := livePart(t, view, "syslog receiver"); got["port"] != "1514" {
		t.Errorf("syslog: %v", got)
	}
	if got := livePart(t, view, "website sharing"); got["live view"] != "yes" || got["log"] != "no" {
		t.Errorf("sharing: %v", got)
	}
	if raw, _ := json.Marshal(view.Parts); strings.Contains(string(raw), "198.51.100.") {
		t.Error("the live view names an address")
	}
	if len(view.Parts) > 40 { // the hosted dashboard refuses more
		t.Errorf("%d parts", len(view.Parts))
	}
	cfg.Enforcement.SetDryRun(true)
	if got := livePart(t, e.LiveView(false), "protection"); got["state"] != "only recording" {
		t.Errorf("dry run: %v", got)
	}
}

func TestOnlyARuleThatActsCountsAsBlocking(t *testing.T) {
	block := ResponseRuleYAML{Action: "block_ip"}
	recorded := block
	recorded.DryRun = true
	for name, tc := range map[string]struct {
		policy ResponsePolicyYAML
		want   bool
	}{
		"acts":            {ResponsePolicyYAML{Enabled: true, Actions: []ResponseRuleYAML{block}}, true},
		"policy off":      {ResponsePolicyYAML{Actions: []ResponseRuleYAML{block}}, false},
		"policy records":  {ResponsePolicyYAML{Enabled: true, DryRun: true, Actions: []ResponseRuleYAML{block}}, false},
		"rule records":    {ResponsePolicyYAML{Enabled: true, Actions: []ResponseRuleYAML{recorded}}, false},
		"no block action": {ResponsePolicyYAML{Enabled: true, Actions: []ResponseRuleYAML{{Action: "log_only"}}}, false},
	} {
		cfg := enforcementConfig("", false)
		cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": tc.policy}
		re := testResponseEngine(t, cfg)
		if got := re.hasBlockRule(); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
		re.Stop()
	}
}

func TestBlockRuleInsideAChainCounts(t *testing.T) {
	for action, want := range map[ActionType]bool{ActionBlockIP: true, ActionLog: false} {
		cfg := enforcementConfig("", false)
		cfg.Enforcement.ActionChains = []ActionChain{{Name: "cut", EntryPoint: "one", Steps: []ChainStep{{Name: "one", Action: action}}}}
		cfg.Enforcement.Policies = map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, Actions: []ResponseRuleYAML{{Action: "chain", Params: map[string]string{"name": "cut"}}}}}
		re := testResponseEngine(t, cfg)
		if got := re.hasBlockRule(); got != want {
			t.Errorf("a chain with %s: %v", action, got)
		}
		re.Stop()
	}
}

func TestMacStatusAsksTheFirewall(t *testing.T) {
	asked, info, rules := 0, "Status: Disabled", ""
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		asked++
		if args[0] == "-sr" {
			return []byte(rules), nil
		}
		return []byte(info), nil
	}
	var memory firewallMemory
	now := time.Now()
	if got := memory.problem(pfEnforces, run, now); !strings.Contains(got, "pf is not enabled") {
		t.Error(got)
	}
	info, rules = "Status: Enabled", "block drop in quick from <"+pfTable+"> to any"
	if got := memory.problem(pfEnforces, run, now.Add(30*time.Second)); got == "" || asked != 1 {
		t.Error("asked again too soon", got, asked)
	}
	if got := memory.problem(pfEnforces, run, now.Add(time.Minute)); got != "" {
		t.Error(got)
	}
}

func TestStatusDoesNotWaitForTheFirewall(t *testing.T) {
	started, finish := make(chan bool), make(chan bool)
	l := newBlockLedger("", zerolog.Nop(), func(string) error { close(started); <-finish; return nil })
	defer l.close()
	if err := l.add("198.51.100.7", time.Now()); err != nil {
		t.Fatal(err)
	}
	<-started
	got := make(chan int)
	go func() { n, _ := l.summary(); got <- n }()
	select {
	case n := <-got:
		if n != 1 {
			t.Errorf("%d blocks while one is ending", n)
		}
	case <-time.After(5 * time.Second):
		t.Error("the status waits for the firewall")
	}
	close(finish)
	for end := time.Now().Add(5 * time.Second); l.has("198.51.100.7"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the block did not end")
		}
	}
}
