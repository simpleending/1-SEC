package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"
)

const (
	maxChainTime     = 10 * time.Minute
	maxChainsRunning = 8
)

// chainAction lets a policy rule run an action chain. The rule passes the same
// severity, allow list, cooldown, dry-run and approval checks as any other.
type chainAction struct{ re *ResponseEngine }

func (re *ResponseEngine) loadChains() {
	re.Chains = NewChainExecutor(re.logger, re.executors)
	re.Chains.call = re.callExecutor
	re.chainSlots = make(chan struct{}, maxChainsRunning)
	re.executors[ActionChainRun] = &chainAction{re}
	if re.cfg.Enforcement == nil {
		return
	}
	for i := range re.cfg.Enforcement.ActionChains {
		chain := re.cfg.Enforcement.ActionChains[i]
		if err := re.Chains.RegisterChain(&chain); err != nil {
			re.logger.Error().Err(err).Msg("action chain ignored")
		}
	}
}

// startChain runs a chain beside the alert line, which must not wait for it.
func (re *ResponseEngine) startChain(run func(), alert *Alert, rule ResponseRule, target string) {
	re.mu.RLock()
	defer re.mu.RUnlock() // Stop cancels under the same lock, then waits
	if re.ctx.Err() != nil {
		return
	}
	select {
	case re.chainSlots <- struct{}{}:
	default:
		go re.recordAction(alert, rule, target, ActionStatusSkipped, "too many action chains are running", 0, nil)
		return
	}
	re.chainRuns.Add(1)
	go func() {
		defer re.chainRuns.Done()
		defer func() { <-re.chainSlots }()
		run()
	}()
}

// needsApproval holds a whole chain when one of its steps needs approval.
func (re *ResponseEngine) needsApproval(rule ResponseRule, severity Severity) bool {
	actions := []ActionType{rule.Action}
	if rule.Action == ActionChainRun {
		if chain := re.Chains.GetChains()[rule.Params["name"]]; chain != nil {
			for _, step := range chain.Steps {
				actions = append(actions, step.Action)
			}
		}
	}
	for _, action := range actions {
		if isIdentityAction(action) || re.ApprovalGate.RequiresApprovalForRule(action, severity, rule.SkipApproval) {
			return true
		}
	}
	return false
}

func (c *chainAction) Validate(rule ResponseRule) error {
	if c.re.Chains.GetChains()[rule.Params["name"]] == nil {
		return fmt.Errorf("unknown action chain %q", rule.Params["name"])
	}
	return nil
}

func (c *chainAction) Execute(ctx context.Context, alert *Alert, rule ResponseRule, logger zerolog.Logger) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, maxChainTime)
	defer cancel()
	record, err := c.re.Chains.Execute(ctx, rule.Params["name"], alert, logger)
	if err != nil {
		return "", "", err
	}
	// Every step is in the response history too, so a block can be rolled back.
	for _, step := range record.Steps {
		var failure error
		if step.Error != "" {
			failure = errors.New(step.Error)
		}
		target := step.Target
		if target == "" {
			target = c.re.resolveTarget(alert, ResponseRule{Action: step.Action})
		}
		details := fmt.Sprintf("chain %s, step %s: %s", record.ChainName, step.StepName, step.Details)
		c.re.recordAction(alert, ResponseRule{Action: step.Action}, target, step.Status, details, step.DurationMs, failure, step.receipt)
	}
	details := fmt.Sprintf("%s: %d steps, %s", record.ChainName, len(record.Steps), record.Status)
	if record.Status == "failed" {
		return "", details, errors.New("no step of the chain succeeded")
	}
	return "", details, nil
}
