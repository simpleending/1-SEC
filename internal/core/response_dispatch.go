package core

import (
	"context"
	"time"
)

// The initial budget check can race with both approval and direct dispatch.
// Reserve the same lane immediately before calling out. Never hold mu for I/O.
func (re *ResponseEngine) dispatchOnce(ctx context.Context, e ActionExecutor, a *Alert, rule ResponseRule, key string, cooldown time.Duration) (target, details string, move *moveReceipt, busy bool, err error) {
	if cooldown > 0 {
		re.mu.Lock()
		if re.inFlight[key] || time.Since(re.cooldowns[key]) < cooldown {
			re.mu.Unlock()
			return "", "", nil, true, nil
		}
		if re.inFlight == nil {
			re.inFlight = make(map[string]bool)
		}
		re.inFlight[key] = true
		re.mu.Unlock()
		completed := false
		defer func() {
			re.mu.Lock()
			defer re.mu.Unlock()
			delete(re.inFlight, key)
			if completed && err == nil {
				re.cooldowns[key] = time.Now()
			}
		}()

		target, details, move, err = re.callExecutor(ctx, e, a, rule)
		completed = true
		return
	}
	target, details, move, err = re.callExecutor(ctx, e, a, rule)
	return
}

func (re *ResponseEngine) callExecutor(ctx context.Context, e ActionExecutor, a *Alert, rule ResponseRule) (target, details string, move *moveReceipt, err error) {
	if ctx.Err() != nil {
		return "", "", nil, ctx.Err()
	}
	if rule.Action == ActionQuarantineFile {
		ctx = context.WithValue(ctx, moveReceiptKey{}, &move)
	}
	target, details, err = e.Execute(ctx, a, rule, re.logger)
	return
}
