package llmfirewall

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func withLimits(limits ...any) map[string]any {
	settings := chatCheck(map[string]any{"if_unchecked": "allow"})
	settings["usage_limits"] = limits
	settings["model_prices"] = map[string]any{"small": map[string]any{"input": 1, "output": 2.5}, "big*": map[string]any{"input": 10, "output": 50}}
	return settings
}

// at gives the meter a clock that the test moves.
func at(f *Firewall, begin time.Time) *time.Time {
	now := begin
	f.usage.now = func() time.Time { return now }
	return &now
}

func TestRequestLimitForEachPerson(t *testing.T) {
	f, cp := checker(t, withLimits(map[string]any{"name": "day", "per": "user", "window": "day", "requests": 2, "action": "block"}))
	now := at(f, time.Date(2027, 1, 1, 23, 50, 0, 0, time.UTC))
	prompt := func(user string) string {
		return ask(t, f, CheckRequest{Direction: "prompt", Text: "Hello", UserID: user, RequestID: "the same"}).Verdict
	}
	for i, want := range []string{"allow", "allow", "block", "block"} {
		if got := prompt("ann"); got != want {
			t.Errorf("request %d: %s", i+1, got)
		}
	}
	if prompt("bob") != "allow" {
		t.Error("another person has a limit of their own")
	}
	if cp.count() != 1 || !cp.hasAlertType("llm_usage_limit_reached") {
		t.Errorf("one alert for each window: %v", cp.alertTypes())
	}
	*now = now.Add(11 * time.Minute) // the next day
	if prompt("ann") != "allow" {
		t.Error("a new day starts at zero")
	}
	if prompt("") != "allow" || f.CheckStatus()["usage"].(map[string]any)["without_a_name"] != uint64(1) {
		t.Errorf("a request without a user is counted as such: %v", f.CheckStatus()["usage"])
	}
}

func TestBlockedPromptsDoNotCount(t *testing.T) {
	settings := withLimits(map[string]any{"name": "day", "per": "user", "window": "day", "requests": 1, "action": "block"})
	settings["own_rules"] = []any{map[string]any{"name": "rivals", "words": []any{"Acme"}, "action": "block"}}
	f, _ := checker(t, settings)
	for _, tc := range [][2]string{{"Is Acme cheap?", "block"}, {"Hello", "allow"}, {"Hello", "block"}} {
		if got := ask(t, f, CheckRequest{Direction: "prompt", Text: tc[0], UserID: "ann"}); got.Verdict != tc[1] {
			t.Errorf("%s: %+v", tc[0], got)
		}
	}
}

func TestTokensAndCost(t *testing.T) {
	f, cp := checker(t, withLimits(
		map[string]any{"name": "tokens", "per": "key", "window": "hour", "tokens": 1000, "action": "block"},
		map[string]any{"name": "cost", "per": "team", "window": "day", "cost": 0.05}))
	at(f, time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC))
	r := CheckRequest{Direction: "prompt", Text: strings.Repeat("word", 100), KeyName: "k", Team: "t", Model: "big-2", RequestID: "r1"}
	ask(t, f, r) // about 100 tokens
	answer := r
	answer.Direction = "answer"
	for _, letters := range []int{400, 800, 1200} { // the same answer grows
		answer.Text = strings.Repeat("word", letters/4)
		ask(t, f, answer)
	}
	used := func(id string) amounts {
		c, ok := f.usage.counters.Peek(id)
		if !ok {
			t.Fatalf("no counter %q", id)
		}
		return c.used
	}
	if got := used("tokens\x00k"); got.tokens != 400 || got.requests != 1 {
		t.Errorf("%+v", got)
	}
	if got := used("cost\x00t").cost; math.Abs(got-(100*10+300*50)/1e6) > 1e-9 {
		t.Errorf("cost %f", got)
	}
	// The real numbers replace the estimate.
	report := core.NewSecurityEvent("app", "llm_token_usage", core.SeverityInfo, "")
	report.RequestID = "r1"
	report.Details = map[string]any{"user_id": "ann", "input_tokens": 200, "output_tokens": 1000, "tokens_used": 1200}
	_ = f.HandleEvent(report)
	if got := used("tokens\x00k"); got.tokens != 1200 || got.requests != 1 {
		t.Errorf("%+v", got)
	}
	if cp.count() != 2 {
		t.Errorf("both limits are reached: %v", cp.alertTypes())
	}
	if got := ask(t, f, CheckRequest{Direction: "prompt", Text: "Hi", KeyName: "k"}); got.Verdict != "block" || got.Reasons[0].Group != groupUsage {
		t.Errorf("%+v", got)
	}
	if got := ask(t, f, CheckRequest{Direction: "prompt", Text: "Hi", Team: "t", Model: "small"}); got.Verdict != "warn" {
		t.Errorf("%+v", got)
	}
}

func TestUsageReportsAlone(t *testing.T) {
	settings := map[string]any{"usage_limits": []any{map[string]any{"name": "a", "per": "model", "window": "day", "requests": 2, "models": []any{"big*"}}}}
	f, cp := checker(t, settings)
	for i := range 5 {
		event := core.NewSecurityEvent("app", "llm_token_usage", core.SeverityInfo, "")
		event.Details = map[string]any{"user_id": fmt.Sprint("u", i), "tokens_used": math.NaN(), "model": "big-1"}
		if i%2 == 1 {
			event.Details["tokens_used"] = -5
		}
		_ = f.HandleEvent(event)
	}
	if cp.count() != 1 {
		t.Errorf("%v", cp.alertTypes())
	}
}

func TestOldTokenBudgetAlertsOnce(t *testing.T) {
	f, cp := checker(t, map[string]any{"token_budget_per_hour": 100})
	for range 5 {
		event := core.NewSecurityEvent("app", "llm_token_usage", core.SeverityInfo, "")
		event.Details = map[string]any{"user_id": "ann", "tokens_used": 80}
		_ = f.HandleEvent(event)
	}
	if cp.count() != 1 {
		t.Errorf("%v", cp.alertTypes())
	}
}

func TestUsageHoldsUnderLoad(t *testing.T) {
	f, _ := checker(t, withLimits(map[string]any{"name": "a", "per": "everyone", "window": "day", "requests": 20, "action": "block"}))
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	for range 60 {
		wg.Go(func() {
			r, err := f.Check(t.Context(), CheckRequest{Direction: "prompt", Text: "Hello"})
			mu.Lock()
			defer mu.Unlock()
			if err == nil && r.Verdict == "allow" {
				passed++
			}
		})
	}
	wg.Wait()
	if passed != 20 {
		t.Errorf("%d passed", passed)
	}
	for i := range usageCounters + 10 {
		ask(t, f, CheckRequest{Direction: "answer", Text: "a", UserID: fmt.Sprint(i)})
		if i > 200 {
			break // the cache has its own tests; this proves that answers add no counter here
		}
	}
	if f.usage.counters.Len() != 1 {
		t.Errorf("%d counters", f.usage.counters.Len())
	}
}

func TestUsageMistakes(t *testing.T) {
	limit := func(change map[string]any) map[string]any {
		l := map[string]any{"name": "a", "per": "user", "window": "day", "requests": 5}
		for k, v := range change {
			if l[k] = v; v == nil {
				delete(l, k)
			}
		}
		return withLimits(l)
	}
	noPrice := limit(map[string]any{"cost": 5})
	delete(noPrice, "model_prices")
	badPrice := limit(nil)
	badPrice["model_prices"] = map[string]any{"small": map[string]any{"input": 1}}
	noFailure := limit(map[string]any{"action": "block"})
	delete(noFailure["chat_check"].(map[string]any), "if_unchecked")
	for name, tc := range map[string]struct {
		settings map[string]any
		names    string
	}{
		"no name": {limit(map[string]any{"name": nil}), "name"}, "per": {limit(map[string]any{"per": "house"}), "per"}, "no window": {limit(map[string]any{"window": nil}), "window"},
		"nothing": {limit(map[string]any{"requests": nil}), "requests, tokens or cost"}, "zero": {limit(map[string]any{"requests": 0}), "above 0"}, "text": {limit(map[string]any{"tokens": "many"}), "tokens"},
		"negative": {limit(map[string]any{"tokens": -1}), "tokens"}, "typo": {limit(map[string]any{"request": 1}), "request"}, "no price": {noPrice, "model_prices"}, "half a price": {badPrice, "output"},
		"failure": {noFailure, "if_unchecked"}, "mask": {limit(map[string]any{"action": "mask"}), "action"},
	} {
		if err := CheckSettings(tc.settings); err == nil || !strings.Contains(err.Error(), tc.names) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckSettings(limit(nil)); err != nil {
		t.Error(err)
	}
}
