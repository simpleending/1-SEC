package llmfirewall

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// Limits for requests, tokens and cost, for each person, key, app, team or
// model. The counters are in memory: they start at zero after a restart, and
// every 1-SEC counts for itself.

const (
	groupUsage = "usage" // each limit names its action itself

	usageLimitsMax  = 100
	usagePricesMax  = 1000
	usageCounters   = 50000
	usageRequests   = 20000 // whose tokens are an estimate so far
	usageAmountMost = 1e15
)

var usageWindows = map[string]time.Duration{"minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour}

type usageLimit struct {
	name, per, window, action string
	who                       audience
	models                    []string
	requests, tokens, cost    float64 // 0 is no limit
}

type modelPrice struct{ input, output float64 } // for a million tokens

type usageSettings struct {
	limits []usageLimit
	prices map[string]modelPrice
}

func readUsageSettings(settings map[string]any) (u usageSettings, err error) {
	if raw := settings["model_prices"]; raw != nil {
		models, ok := raw.(map[string]any)
		if !ok || len(models) == 0 || len(models) > usagePricesMax {
			return u, fmt.Errorf("model_prices must be a block of 1 to %d models", usagePricesMax)
		}
		u.prices = map[string]modelPrice{}
		for name, value := range models {
			if len(name) > checkIDLetters || strings.Contains(strings.TrimSuffix(name, "*"), "*") {
				return u, errors.New("model_prices: a model name is too long or has a * before its end")
			}
			b, err := settingsBlock("model_prices."+truncate(name, 60), value, "input", "output")
			if err != nil {
				return u, err
			}
			var price modelPrice
			if price.input, err = b.amount("input", true); err == nil {
				price.output, err = b.amount("output", true)
			}
			if err != nil {
				return u, err
			}
			u.prices[name] = price
		}
	}
	raw := settings["usage_limits"]
	if raw == nil {
		return u, nil
	}
	items, ok := raw.([]any)
	if !ok || len(items) > usageLimitsMax {
		return u, fmt.Errorf("usage_limits must be a list of at most %d limits", usageLimitsMax)
	}
	names := map[string]bool{}
	for i, item := range items {
		path := fmt.Sprintf("usage_limits[%d]", i+1)
		b, err := settingsBlock(path, item, "name", "per", "window", "requests", "tokens", "cost", "action", "apps", "teams", "keys", "models")
		if err != nil {
			return u, err
		}
		var l usageLimit
		if l.name, err = b.text("name", 80); err != nil || l.name == "" || names[l.name] || strings.ContainsFunc(l.name, unicode.IsControl) {
			return u, fmt.Errorf("%s needs a name of its own of at most 80 bytes", path)
		}
		names[l.name] = true
		if l.per, err = b.oneOf("per", "", "user", "key", "app", "team", "model", "everyone"); err != nil {
			return u, err
		}
		if l.window, err = b.oneOf("window", "", "minute", "hour", "day"); err != nil {
			return u, err
		}
		if l.per == "" || l.window == "" {
			return u, fmt.Errorf("%s needs per (user, key, app, team, model or everyone) and window (minute, hour or day)", path)
		}
		if l.action, err = b.oneOf("action", actionObserve, actionObserve, actionBlock); err != nil {
			return u, err
		}
		if l.who, err = b.audience(); err != nil {
			return u, err
		}
		if l.models, err = b.list("models", 200, checkIDLetters); err != nil {
			return u, err
		}
		for name, value := range map[string]*float64{"requests": &l.requests, "tokens": &l.tokens, "cost": &l.cost} {
			if *value, err = b.amount(name, false); err != nil {
				return u, err
			}
		}
		if l.requests == 0 && l.tokens == 0 && l.cost == 0 {
			return u, fmt.Errorf("%s needs requests, tokens or cost", path)
		}
		if l.cost > 0 && len(u.prices) == 0 {
			return u, fmt.Errorf("%s has a cost, so model_prices must name the price of your models", path)
		}
		u.limits = append(u.limits, l)
	}
	return u, nil
}

func (b block) amount(name string, zero bool) (float64, error) {
	value, set := b.values[name]
	if !set && !zero {
		return 0, nil
	}
	n, ok := value.(float64)
	if whole, isWhole := value.(int); isWhole {
		n, ok = float64(whole), true
	}
	if !ok || !(n >= 0 && n <= usageAmountMost) || n == 0 && !zero {
		return 0, fmt.Errorf("%s.%s must be a number above 0", b.path, name)
	}
	return n, nil
}

func fitsModel(model string, names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		start, open := strings.CutSuffix(name, "*")
		return name == model || open && strings.HasPrefix(model, start)
	})
}

// price takes the exact name first and then the longest beginning.
func (u usageSettings) price(model string) (price modelPrice, known bool) {
	if price, known = u.prices[model]; known {
		return price, true
	}
	longest := -1
	for name, p := range u.prices {
		if len(name) > longest && strings.HasSuffix(name, "*") && fitsModel(model, []string{name}) {
			price, known, longest = p, true, len(name)
		}
	}
	return price, known
}

type amounts struct{ requests, tokens, cost float64 }

type usageCounter struct {
	window int64
	used   amounts
	told   bool
}

// usageTaken is what one request has added so far.
type usageTaken struct {
	counters      []string
	window        []int64
	model         string
	input, output float64
	cost          float64
}

type usageMeter struct {
	mu       sync.Mutex
	counters *lru.Cache[string, *usageCounter]
	requests *lru.Cache[string, *usageTaken]
	now      func() time.Time

	forgotten, noName, noPrice uint64
}

func newUsageMeter() *usageMeter {
	m := &usageMeter{now: time.Now}
	m.counters, _ = lru.NewWithEvict(usageCounters, func(string, *usageCounter) { m.forgotten++ })
	m.requests, _ = lru.New[string, *usageTaken](usageRequests)
	return m
}

func (l usageLimit) whose(event *core.SecurityEvent) string {
	if l.per == "everyone" {
		return l.per
	}
	return getStringDetail(event, map[string]string{"user": "user_id", "key": "key_name", "app": "app", "team": "team", "model": "model"}[l.per])
}

func (l usageLimit) over(used amounts) (what string) {
	switch {
	case l.requests > 0 && used.requests > l.requests:
		return "requests"
	case l.tokens > 0 && used.tokens >= l.tokens:
		return "tokens"
	case l.cost > 0 && used.cost >= l.cost:
		return "cost"
	}
	return ""
}

type usageAlert struct {
	limit usageLimit
	whose string
	what  string
}

// usePrompt counts a prompt before it goes to the model. Tokens and cost of a
// request are only known afterwards, so the last request before a limit may go
// over it.
func (f *Firewall) usePrompt(event *core.SecurityEvent, tokens float64) (found []Finding, taken *usageTaken) {
	u, m := f.chat.usage, f.usage
	if m == nil || len(u.limits) == 0 {
		return nil, nil
	}
	taken = &usageTaken{model: getStringDetail(event, "model"), input: tokens}
	var alerts []usageAlert
	m.mu.Lock()
	taken.cost = m.cost(u, taken.model, tokens, 0)
	for _, l := range u.limits {
		id, counter := m.counter(l, event)
		if counter == nil {
			continue
		}
		used := counter.used
		used.requests++
		if what := l.over(used); what != "" {
			found = append(found, Finding{Group: groupUsage, Rule: l.name, Action: l.action, severity: core.SeverityMedium, exact: true})
			if !counter.told {
				counter.told = true
				alerts = append(alerts, usageAlert{l, l.whose(event), what})
			}
		}
		taken.counters, taken.window = append(taken.counters, id), append(taken.window, counter.window)
	}
	m.change(taken, amounts{1, tokens, taken.cost})
	// A person may choose the number of a request, so a second prompt with the
	// same number counts again.
	if event.RequestID != "" {
		m.requests.Add(event.RequestID, taken)
	}
	m.mu.Unlock()
	f.tellUsage(event, alerts)
	return found, taken
}

// giveBack is for a request that was not passed on.
func (f *Firewall) giveBack(r CheckRequest, taken *usageTaken) {
	if taken == nil {
		return
	}
	f.usage.mu.Lock()
	defer f.usage.mu.Unlock()
	f.usage.change(taken, amounts{-1, -taken.input, -taken.cost})
	if now, known := f.usage.requests.Peek(r.RequestID); known && now == taken {
		f.usage.requests.Remove(r.RequestID)
	}
}

// useAnswer adds the tokens of an answer. A streamed answer comes again and
// again while it grows, so only what is new counts.
func (f *Firewall) useAnswer(event *core.SecurityEvent, tokens float64) {
	if f.usage == nil || len(f.chat.usage.limits) == 0 {
		return
	}
	f.addUsage(event, func(taken *usageTaken) (float64, float64, float64) {
		output := max(taken.output, tokens)
		return taken.input, output, -1
	}, false)
}

// useReport takes the numbers of an llm_token_usage event, which replace the
// estimate for the same request.
func (f *Firewall) useReport(event *core.SecurityEvent) {
	if f.usage == nil || len(f.chat.usage.limits) == 0 {
		return
	}
	number := func(name string) float64 {
		n := core.DetailFloat(event, name)
		if !(n >= 0 && n <= usageAmountMost) {
			return 0
		}
		return n
	}
	input, output, total := number("input_tokens"), number("output_tokens"), number("tokens_used")
	cost := -1.0
	if _, set := event.Details["cost"]; set {
		cost = number("cost")
	}
	f.addUsage(event, func(taken *usageTaken) (float64, float64, float64) {
		if input+output == 0 { // only the sum is known
			input = min(taken.input, total)
			output = total - input
		}
		return input, output, cost
	}, true)
}

// addUsage changes what one request has used so far to new numbers.
func (f *Firewall) addUsage(event *core.SecurityEvent, now func(*usageTaken) (input, output, cost float64), last bool) {
	u, m := f.chat.usage, f.usage
	var alerts []usageAlert
	m.mu.Lock()
	taken, known := m.requests.Get(event.RequestID)
	started := 0.0
	if event.RequestID == "" || !known {
		taken = &usageTaken{model: getStringDetail(event, "model")}
		for _, l := range u.limits {
			if id, counter := m.counter(l, event); counter != nil {
				taken.counters, taken.window = append(taken.counters, id), append(taken.window, counter.window)
			}
		}
		if last {
			started = 1 // this request was never checked
		}
		if event.RequestID != "" && !last {
			m.requests.Add(event.RequestID, taken)
		}
	}
	input, output, cost := now(taken)
	if cost < 0 {
		cost = m.cost(u, taken.model, input, output)
	}
	m.change(taken, amounts{started, input + output - taken.input - taken.output, cost - taken.cost})
	taken.input, taken.output, taken.cost = input, output, cost
	if last && known {
		m.requests.Remove(event.RequestID)
	}
	for i, id := range taken.counters {
		name, whose, _ := strings.Cut(id, "\x00")
		counter, known := m.counters.Peek(id)
		at := slices.IndexFunc(u.limits, func(l usageLimit) bool { return l.name == name })
		if !known || counter.told || counter.window != taken.window[i] || at < 0 {
			continue
		}
		if what := u.limits[at].over(counter.used); what != "" {
			counter.told = true
			alerts = append(alerts, usageAlert{u.limits[at], whose, what})
		}
	}
	m.mu.Unlock()
	f.tellUsage(event, alerts)
}

func counterID(l usageLimit, whose string) string { return l.name + "\x00" + whose }

// counter returns the counter of a limit for this event, in the window of now.
func (m *usageMeter) counter(l usageLimit, event *core.SecurityEvent) (string, *usageCounter) {
	if !l.who.holds(event) || len(l.models) > 0 && !fitsModel(getStringDetail(event, "model"), l.models) {
		return "", nil
	}
	whose := l.whose(event)
	if whose == "" {
		m.noName++
		return "", nil
	}
	id, window := counterID(l, whose), m.now().Unix()/int64(usageWindows[l.window]/time.Second)
	counter, known := m.counters.Get(id)
	if !known || counter.window != window {
		counter = &usageCounter{window: window}
		m.counters.Add(id, counter)
	}
	return id, counter
}

// change adds to the counters of a request, but not to those of a later window.
func (m *usageMeter) change(taken *usageTaken, by amounts) {
	for i, id := range taken.counters {
		counter, known := m.counters.Peek(id)
		if !known || counter.window != taken.window[i] {
			continue
		}
		counter.used.requests = max(0, counter.used.requests+by.requests)
		counter.used.tokens = max(0, counter.used.tokens+by.tokens)
		counter.used.cost = max(0, counter.used.cost+by.cost)
	}
}

func (m *usageMeter) cost(u usageSettings, model string, input, output float64) float64 {
	if len(u.prices) == 0 {
		return 0
	}
	price, known := u.price(model)
	if !known {
		m.noPrice++
	}
	return (input*price.input + output*price.output) / 1e6
}

func (f *Firewall) tellUsage(event *core.SecurityEvent, alerts []usageAlert) {
	for _, a := range alerts {
		derived := core.NewDerivedEvent(event, ModuleName, "llm_usage_limit_reached", core.SeverityMedium, "a limit for AI usage was reached")
		derived.SourceIP = event.SourceIP
		derived.Details["original_event_id"] = event.ID
		derived.Details["rule"], derived.Details["per"], derived.Details["whose"] = a.limit.name, a.limit.per, a.whose
		derived.Details["window"], derived.Details["reached"] = a.limit.window, a.what
		limit := map[string]float64{"requests": a.limit.requests, "tokens": a.limit.tokens, "cost": a.limit.cost}[a.what]
		derived.Details["limit"] = limit
		whose := a.limit.per + " " + a.whose
		if a.limit.per == "everyone" {
			whose = "everyone together"
		}
		text := fmt.Sprintf("The limit %s is %s %s for each %s, and %s reached it.", a.limit.name, plainNumber(limit), a.what, a.limit.window, whose)
		if a.limit.action == actionBlock {
			text += " Further prompts get the verdict block until the next " + a.limit.window + " (UTC)."
		}
		alert := core.NewAlert(derived, "AI Usage Limit Reached: "+a.limit.name, text)
		alert.Mitigations = []string{"Check whether this use is expected, or whether a key was stolen or a program runs in a loop", "Change the limit if it is too low"}
		if f.pipeline != nil {
			f.pipeline.Process(alert)
		}
	}
}

func plainNumber(n float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.4f", n), "0"), ".")
}

// guessTokens is a rough count: about four Latin letters make a token, and most
// other letters are between a half and a whole one.
func guessTokens(text string) float64 {
	ascii := 0
	for i := 0; i < len(text); i++ {
		if text[i] < utf8.RuneSelf {
			ascii++
		}
	}
	return float64(ascii)/4 + float64(utf8.RuneCountInString(text)-ascii)*0.7
}

func (r CheckRequest) guessTokens() (sum float64) {
	for _, m := range r.Messages {
		if r.isSource(m) {
			continue
		}
		sum += guessTokens(m.Text)
	}
	return sum
}

// status is for 1sec status and the evidence.
func (m *usageMeter) status() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]any{"counters": m.counters.Len(), "counters_forgotten": m.forgotten, "without_a_name": m.noName, "without_a_price": m.noPrice}
}
