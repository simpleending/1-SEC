package core

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func chainEngine(t *testing.T, change func(*EnforcementConfig)) (*ResponseEngine, *mockExecutor, *mockExecutor) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Bus.DataDir = t.TempDir()
	cfg.Enforcement = &EnforcementConfig{
		Enabled: true,
		ActionChains: []ActionChain{{Name: "contain", Steps: []ChainStep{
			{Name: "block", Action: ActionBlockIP, OnSuccess: "tell", OnFailure: "tell"},
			{Name: "tell", Action: ActionLog},
		}}},
		Policies: map[string]ResponsePolicyYAML{"test_module": {
			Enabled: true, MinSeverity: "HIGH", AllowList: []string{"10.9.9.9"},
			Actions: []ResponseRuleYAML{{Action: "chain", MinSeverity: "HIGH", Params: map[string]string{"name": "contain"}}},
		}},
	}
	if change != nil {
		change(cfg.Enforcement)
	}
	if _, errs := cfg.Validate(); len(errs) != 0 {
		t.Fatal(errs)
	}
	re := NewResponseEngine(zerolog.Nop(), nil, NewAlertPipeline(zerolog.Nop(), 10), cfg)
	block, tell := &mockExecutor{}, &mockExecutor{}
	re.executors[ActionBlockIP], re.executors[ActionLog] = block, tell // never touch the real firewall
	t.Cleanup(re.Stop)
	return re, block, tell
}

func TestPolicyRunsAnActionChain(t *testing.T) {
	re, block, tell := chainEngine(t, nil)
	block.shouldFail = true // the failure branch must still notify
	alert := makeAlertForChain()
	re.handleAlert(alert)
	re.chainRuns.Wait()
	if block.callCount != 1 || tell.callCount != 1 {
		t.Fatalf("block ran %d times, notice %d times", block.callCount, tell.callCount)
	}
	runs := re.Chains.GetRecords(0)
	if len(runs) != 1 || runs[0].Status != "partial" || runs[0].AlertID != alert.ID || runs[0].Steps[0].NextStep != "tell" {
		t.Fatalf("chain record: %+v", runs)
	}
	seen := map[ActionType]ActionStatus{}
	for _, r := range re.GetRecords(10, "") {
		seen[r.Action] = r.Status
	}
	if seen[ActionBlockIP] != ActionStatusFailed || seen[ActionLog] != ActionStatusSuccess || seen[ActionChainRun] != ActionStatusSuccess {
		t.Fatalf("response history: %v", seen)
	}
}

func TestActionChainKeepsEverySafetyCheck(t *testing.T) {
	cases := map[string]struct {
		config func(*EnforcementConfig)
		alert  func(*Alert)
	}{
		"dry run":            {config: func(e *EnforcementConfig) { e.DryRun = true }},
		"allow list":         {alert: func(a *Alert) { a.Metadata["source_ip"] = "10.9.9.9" }},
		"low severity":       {alert: func(a *Alert) { a.Severity = SeverityLow }},
		"observation only":   {alert: func(a *Alert) { a.ObservationOnly = true }},
		"advisory only":      {alert: func(a *Alert) { a.Type = "correlation_detected" }},
		"a step needs a yes": {config: func(e *EnforcementConfig) { e.ApprovalGate = blockGate() }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			re, block, tell := chainEngine(t, c.config)
			alert := makeAlertForChain()
			if c.alert != nil {
				c.alert(alert)
			}
			re.handleAlert(alert)
			re.chainRuns.Wait()
			if block.callCount+tell.callCount != 0 || len(re.Chains.GetRecords(0)) != 0 {
				t.Fatal("the chain ran")
			}
		})
	}
}

func blockGate() ApprovalGateConfig {
	return ApprovalGateConfig{Enabled: true, RequireApproval: []string{"block_ip"}, TTL: time.Minute, MaxPending: 5}
}

func TestApprovedChainRuns(t *testing.T) {
	re, block, tell := chainEngine(t, func(e *EnforcementConfig) { e.ApprovalGate = blockGate() })
	re.handleAlert(makeAlertForChain())
	pending := re.ApprovalGate.GetPending()
	if len(pending) != 1 {
		t.Fatalf("%d approvals wait", len(pending))
	}
	if _, err := re.ApprovalGate.Approve(pending[0].ID, "tester"); err != nil {
		t.Fatal(err)
	}
	re.chainRuns.Wait()
	if block.callCount != 1 || tell.callCount != 1 {
		t.Fatal("the approved chain did not run once")
	}
}

type slowExecutor struct{ started chan struct{} }

func (s *slowExecutor) Validate(ResponseRule) error { return nil }
func (s *slowExecutor) Execute(ctx context.Context, _ *Alert, _ ResponseRule, _ zerolog.Logger) (string, string, error) {
	s.started <- struct{}{}
	<-ctx.Done()
	return "", "", ctx.Err()
}

func TestSlowChainsDoNotHoldUpAlertsOrStop(t *testing.T) {
	re, _, _ := chainEngine(t, nil)
	slow := &slowExecutor{make(chan struct{}, maxChainsRunning+1)}
	re.executors[ActionBlockIP] = slow
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range maxChainsRunning + 1 {
			re.handleAlert(makeAlertForChain())
		}
		for range maxChainsRunning {
			<-slow.started
		}
		re.Stop()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a slow chain blocked the alert line or the shutdown")
	}
	if got := len(re.Chains.GetRecords(0)); got != maxChainsRunning {
		t.Fatalf("%d chains ran, the limit is %d", got, maxChainsRunning)
	}
}

func TestChainConfigMistakesAreReported(t *testing.T) {
	step := func(name, next string) ChainStep {
		return ChainStep{Name: name, Action: ActionLog, OnSuccess: next}
	}
	cases := map[string]*EnforcementConfig{
		"unknown on_success": {ActionChains: []ActionChain{{Name: "a", Steps: []ChainStep{step("x", "gone")}}}},
		"different name":     {ActionChains: []ActionChain{{Name: "a", Steps: []ChainStep{step("x", ""), step("x", "")}}}},
		"twice":              {ActionChains: []ActionChain{{Name: "a", Steps: []ChainStep{step("x", "")}}, {Name: "a", Steps: []ChainStep{step("x", "")}}}},
		"unknown action":     {ActionChains: []ActionChain{{Name: "a", Steps: []ChainStep{{Name: "x", Action: ActionChainRun}}}}},
		"no known action chain": {Policies: map[string]ResponsePolicyYAML{"*": {Actions: []ResponseRuleYAML{
			{Action: "chain", Params: map[string]string{"name": "typo"}}}}}},
		"alert_batching": {AlertBatching: &AlertBatcherConfig{WindowDuration: time.Hour}},
	}
	for want, enforcement := range cases {
		cfg := DefaultConfig()
		cfg.Enforcement = enforcement
		cfg.Enforcement.Enabled = true
		if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, "\n"), want) {
			t.Errorf("%s: got %v", want, errs)
		}
	}
}
