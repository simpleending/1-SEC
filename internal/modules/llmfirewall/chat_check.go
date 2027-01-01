package llmfirewall

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// An application or gateway can ask about a text before it passes the text on.
// The checks and alerts are those of the ordinary events; only the answer comes
// in the same call. 1-SEC stops nothing itself: the caller follows the verdict.

const (
	checkMessages  = 500
	checkIDLetters = 256
	checkWaiting   = 64               // callers that may wait for a free place
	toldMemory     = time.Hour        // the same finding in the same conversation is one alert
	checkedMemory  = 10 * time.Minute // an event about a text that was checked is the same text again
)

// Reasons why a text was not, or not completely, checked.
const (
	uncheckedBusy  = "busy"
	uncheckedTime  = "time_limit"
	uncheckedError = "internal_error"
	uncheckedLong  = "too_long"
	uncheckedMany  = "too_many_values"
)

var (
	// ErrCheckOff means that the check is not switched on.
	ErrCheckOff = errors.New("the chat check is off; set llm_firewall.settings.chat_check.enabled")
	errCheck    = errors.New("invalid chat check")
)

// CheckMessage is one text with the part it plays in the conversation.
type CheckMessage struct {
	Role string `json:"role"` // system, user, assistant, or context for a text the assistant reads
	Text string `json:"text"`

	// Fixed is a text that the caller cannot replace, such as the arguments of a
	// tool call. It is checked and never masked.
	Fixed bool `json:"-"`
}

// CheckRequest asks about the next step of one conversation. The names come
// from the application, which holds a write key and is trusted to know them.
type CheckRequest struct {
	Direction string         `json:"direction"` // prompt or answer
	Text      string         `json:"text,omitempty"`
	Messages  []CheckMessage `json:"messages,omitempty"` // in place of text

	RequestID string `json:"request_id,omitempty"` // the same for a prompt and its answer
	SessionID string `json:"session_id,omitempty"`
	UserID    string `json:"user_id,omitempty"`
	TenantID  string `json:"tenant_id,omitempty"`
	SourceIP  string `json:"source_ip,omitempty"`

	Target string `json:"target,omitempty"` // where an answer goes, one of answerTargets

	Model string `json:"model,omitempty"` // for limits

	App     string `json:"app,omitempty"` // for rules and limits that are only for some
	Team    string `json:"team,omitempty"`
	KeyName string `json:"key_name,omitempty"` // a name, never the key

	IfUnchecked string `json:"if_unchecked,omitempty"` // allow or block, in place of the setting

	Caller string `json:"-"` // the key that asks, as a hash
}

// Finding is one reason for a verdict. It never holds the text that was found.
type Finding struct {
	Group    string `json:"group"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Action   string `json:"action"` // what the settings say about it

	severity core.Severity
	exact    bool // somebody chose the action for just this, so it may block at any severity
}

const checkSource = "chat-check"

// CheckReply answers a CheckRequest.
type CheckReply struct {
	Verdict   string    `json:"verdict"`  // allow, warn or block
	Complete  bool      `json:"complete"` // false if a part of the text was not checked
	Unchecked string    `json:"unchecked_reason,omitempty"`
	Reasons   []Finding `json:"reasons"`
	// The texts to pass on in place of those that were sent, in the same order.
	// Empty when nothing was masked or put back.
	Texts      []string `json:"texts,omitempty"`
	Restorable bool     `json:"restorable,omitempty"` // the answer to this request can get the values back
}

// Failed is true when there is no result at all, only the caller's own choice.
func (r CheckReply) Failed() bool {
	return !r.Complete && r.Unchecked != uncheckedLong && r.Unchecked != uncheckedMany
}

// chatChecks is the state of the checks.
type chatChecks struct {
	places  chan struct{}
	waiting atomic.Int64
	told    *lru.Cache[[sha256.Size]byte, time.Time]
	earlier *lru.Cache[[sha256.Size]byte, earlierText]
	where   *lru.Cache[[sha256.Size]byte, []core.SensitiveMatch] // places only, never values
	values  *placeholders
	logged  *core.ManyWatch
	growing growingAnswers

	used                          atomic.Bool
	masked, restored, notKept     atomic.Uint64
	answeredQuestions, unanswered atomic.Uint64
	skipped                       atomic.Uint64
	allowed, warned, blocked      atomic.Uint64
	busy, late, failed, partly    atomic.Uint64
	slowest                       atomic.Int64 // microseconds
}

func newChatChecks() *chatChecks {
	told, _ := lru.New[[sha256.Size]byte, time.Time](50000)
	earlier, _ := lru.New[[sha256.Size]byte, earlierText](8192)
	where, _ := lru.New[[sha256.Size]byte, []core.SensitiveMatch](8192)
	return &chatChecks{places: make(chan struct{}, max(2, runtime.GOMAXPROCS(0))), told: told, earlier: earlier, where: where, values: newPlaceholders(),
		logged: core.NewManyWatch(1, time.Hour, false), growing: growingAnswers{quiet: answerQuiet}}
}

// reading says how a text reached the checks. The zero value is an event.
type reading struct {
	once     string   // names the conversation; each finding in it is told once an hour
	earlier  []string // messages of the user before the last one
	repeated bool     // the gateway sends the same request again
	fixed    bool     // the text cannot be replaced
}

func (f *Firewall) tell(way reading, finding ...string) bool {
	return way.once == "" || f.firstTime(toldMemory, append([]string{"told", way.once}, finding...)...)
}

// firstTime is true if this was not seen within the time. Only a hash is kept.
func (f *Firewall) firstTime(within time.Duration, parts ...string) bool {
	key, now := hashOf(parts...), time.Now()
	before, known, _ := f.checks.told.PeekOrAdd(key, now)
	if known && now.Sub(before) < within {
		return false
	}
	if known {
		f.checks.told.Add(key, now)
	}
	return true
}

func hashOf(parts ...string) (sum [sha256.Size]byte) {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:", len(part))
		h.Write([]byte(part))
	}
	h.Sum(sum[:0])
	return sum
}

func checkedText(direction, session, user, text string) []string {
	return []string{"checked", direction, session, user, text}
}

// checkedBefore is true for an event about a text that the same application
// asked about just before. Its alerts exist.
func (f *Firewall) checkedBefore(event *core.SecurityEvent) bool {
	if f.checks == nil || !f.checks.used.Load() {
		return false
	}
	direction, text := "", ""
	switch event.Type {
	case "llm_input", "prompt", "llm_request":
		direction, text = "prompt", promptOf(event)
	case "llm_output", "llm_response", "completion":
		direction, text = "answer", answerOf(event)
	}
	if text == "" {
		return false
	}
	at, known := f.checks.told.Peek(hashOf(checkedText(direction, getStringDetail(event, "session_id"), getStringDetail(event, "user_id"), text)...))
	return known && time.Since(at) < checkedMemory
}

// earlierText is what a message said when it was the last one. Every request
// of a chat repeats all messages before it.
type earlierText struct {
	found     []InputDetection
	level     core.Severity
	suspected bool
}

func (f *Firewall) judgeEarlier(text string) earlierText {
	key := hashOf(text)
	if j, known := f.checks.earlier.Get(key); known {
		return j
	}
	var j earlierText
	parts, _ := textWindows(text)
	for _, part := range parts {
		found := f.scanText(part)
		j.level = max(j.level, f.weigh(part, found))
		for _, d := range found {
			d.MatchedText = "" // a piece of somebody's message
			j.found = append(j.found, d)
		}
	}
	j.suspected = j.level <= core.SeverityLow && suspectedAttempt(text)
	f.checks.earlier.Add(key, j)
	return j
}

func suspectedAttempt(text string) bool {
	return chatAttempt(text) && !core.OnlyQuoted(text, chatAttempt)
}

var answerGroups = map[string]string{"pii_leak": groupPersonal, "secret_leak": groupSecrets,
	"prompt_leak": groupPromptLeak, "harmful_output": groupUnsafeOutput,
	"unsafe_target": groupUnsafeOutput, "answer_link": groupLinks}

// Check judges one prompt or answer. It returns an error for a wrong request
// and ErrCheckOff when the check is not switched on. Everything else, also a
// failure, is a reply with a verdict.
func (f *Firewall) Check(ctx context.Context, r CheckRequest) (reply CheckReply, err error) {
	if f.checks == nil || !f.chat.check.enabled {
		return CheckReply{}, ErrCheckOff
	}
	if err := r.prepare(); err != nil {
		return CheckReply{}, err
	}
	began := time.Now()
	ctx, cancel := context.WithTimeout(ctx, f.chat.check.timeLimit)
	defer cancel()
	c := f.checks
	c.used.Store(true)
	var limits []Finding
	if r.Direction == "prompt" {
		var taken *usageTaken
		limits, taken = f.usePrompt(r.event("llm_input", "", ""), r.guessTokens())
		if slices.ContainsFunc(limits, func(l Finding) bool { return l.Action == actionBlock }) {
			f.giveBack(r, taken)
			return f.decide(r, CheckReply{Complete: true, Reasons: limits}), nil // no need to read it
		}
		defer func() {
			if reply.Verdict == "block" {
				f.giveBack(r, taken)
			}
		}()
	} else {
		f.useAnswer(r.event("llm_output", "", ""), r.guessTokens())
	}
	if c.waiting.Add(1) > int64(cap(c.places)+checkWaiting) {
		c.waiting.Add(-1)
		return f.unchecked(r, uncheckedBusy), nil
	}
	select {
	case c.places <- struct{}{}:
	case <-ctx.Done():
		c.waiting.Add(-1)
		return f.unchecked(r, uncheckedBusy), nil
	}
	done := make(chan CheckReply, 1)
	go func() {
		// A check that takes too long keeps its place until it ends, so late
		// checks cannot pile up. Its alerts are still raised.
		defer func() { <-c.places; c.waiting.Add(-1) }()
		defer func() {
			if problem := recover(); problem != nil {
				f.logger.Error().Str("problem", fmt.Sprintf("%T", problem)).Msg("A chat check failed")
				done <- CheckReply{Unchecked: uncheckedError}
			}
		}()
		done <- f.check(r)
	}()
	select {
	case reply = <-done:
	case <-ctx.Done():
		reply.Unchecked = uncheckedTime
	}
	for took := time.Since(began).Microseconds(); ; {
		if before := c.slowest.Load(); took <= before || c.slowest.CompareAndSwap(before, took) {
			break
		}
	}
	if reply.Failed() {
		return f.unchecked(r, reply.Unchecked), nil
	}
	reply.Reasons = append(reply.Reasons, limits...)
	return f.decide(r, reply), nil
}

// prepare turns every form of a request into a list of messages.
func (r *CheckRequest) prepare() error {
	if r.Direction != "prompt" && r.Direction != "answer" {
		return fmt.Errorf("%w: direction must be prompt or answer", errCheck)
	}
	if r.IfUnchecked != "" && r.IfUnchecked != "allow" && r.IfUnchecked != "block" {
		return fmt.Errorf("%w: if_unchecked must be allow or block", errCheck)
	}
	if r.Target != "" && !slices.Contains(answerTargets, r.Target) {
		return fmt.Errorf("%w: target must be one of %s", errCheck, strings.Join(answerTargets, ", "))
	}
	if (r.Text == "") == (len(r.Messages) == 0) {
		return fmt.Errorf("%w: send either text or messages", errCheck)
	}
	if r.Text != "" {
		role := "user"
		if r.Direction == "answer" {
			role = "assistant"
		}
		r.Messages, r.Text = []CheckMessage{{Role: role, Text: r.Text}}, ""
	}
	if len(r.Messages) > checkMessages {
		return fmt.Errorf("%w: at most %d messages", errCheck, checkMessages)
	}
	for _, m := range r.Messages {
		switch {
		case !slices.Contains([]string{"system", "user", "assistant", "context"}, m.Role):
			return fmt.Errorf("%w: a role must be system, user, assistant or context", errCheck)
		case r.Direction == "answer" && m.Role != "assistant" && m.Role != "context":
			return fmt.Errorf("%w: an answer holds only assistant messages, and context for its sources", errCheck)
		}
	}
	for name, id := range map[string]string{"request_id": r.RequestID, "session_id": r.SessionID, "user_id": r.UserID, "tenant_id": r.TenantID,
		"model": r.Model, "app": r.App, "team": r.Team, "key_name": r.KeyName} {
		if len(id) > checkIDLetters || strings.ContainsFunc(id, unicode.IsControl) {
			return fmt.Errorf("%w: %s must be at most %d bytes without control characters", errCheck, name, checkIDLetters)
		}
	}
	if r.SourceIP != "" && net.ParseIP(r.SourceIP) == nil {
		return fmt.Errorf("%w: source_ip must be an IP address", errCheck)
	}
	return nil
}

// event describes a text of the request to the ordinary checks.
func (r CheckRequest) event(kind, field, text string) *core.SecurityEvent {
	event := core.NewSecurityEvent(ModuleName, kind, core.SeverityInfo, "a text that an application asked about")
	event.Source, event.RequestID, event.SourceIP = checkSource, r.RequestID, r.SourceIP
	if field != "" {
		event.Details[field] = text
	}
	session := r.SessionID
	if session == "" {
		session = r.RequestID // joins a prompt with its answer
	}
	for name, value := range map[string]string{"session_id": session, "user_id": r.UserID, "tenant_id": r.TenantID,
		"app": r.App, "team": r.Team, "key_name": r.KeyName, "output_target": r.Target, "model": r.Model} {
		if value != "" {
			event.Details[name] = value
		}
	}
	return event
}

// isSource is true for a text that is only there to compare the answer with.
func (r CheckRequest) isSource(m CheckMessage) bool {
	return r.Direction == "answer" && m.Role == "context"
}

// ownRulesRead leaves out what the owner wrote and, in a prompt, the earlier
// answers: those were checked before.
func (r CheckRequest) ownRulesRead(m CheckMessage) bool {
	return m.Role != "system" && (m.Role != "assistant" || r.Direction == "answer")
}

func (f *Firewall) check(r CheckRequest) CheckReply {
	reply := CheckReply{Complete: true}
	conversation := strings.Join([]string{r.SessionID, r.UserID}, "\x00")
	if r.SessionID == "" && r.UserID == "" {
		conversation = r.RequestID
	}
	way := func(text string) reading {
		// A prompt and a source are sent again with every turn. A streamed answer
		// is sent again while it grows, under the same request.
		unit := "text\x00" + text
		if r.Direction == "answer" && r.RequestID != "" {
			unit = "request\x00" + r.RequestID
		} else if text == "" {
			unit = ""
		}
		sum := hashOf(r.Direction, conversation, unit)
		return reading{once: string(sum[:])}
	}
	kind := "llm_input"
	if r.Direction == "answer" {
		kind = "llm_output"
	}
	var system, said []string
	longest := "" // of the answers, or the last message of the person
	var inPrompt []core.SensitiveMatch
	found := make([][]core.SensitiveMatch, len(r.Messages))
	cuts := make([][]edit, len(r.Messages))
	var sources []string
	for i, m := range r.Messages {
		if r.isSource(m) {
			sources = append(sources, m.Text)
			continue
		}
		found[i] = f.findSensitive(m.Text[:min(len(m.Text), longestInput)])
		if r.Direction == "prompt" {
			inPrompt = append(inPrompt, found[i]...)
		}
		if len(found[i]) >= sensitiveMax {
			reply.Complete, reply.Unchecked = false, uncheckedMany
		}
		if len(m.Text) > longestInput {
			reply.Complete, reply.Unchecked = false, uncheckedLong
		}
		if r.ownRulesRead(m) {
			result, cut := f.checkOwnRules(r.event(kind, "", ""), m.Text[:min(len(m.Text), longestInput)], reading{fixed: m.Fixed})
			reply.Reasons, cuts[i] = append(reply.Reasons, result...), cut
		}
		switch {
		case strings.TrimSpace(m.Text) == "":
		case r.Direction == "answer":
			f.firstTime(0, checkedText(r.Direction, r.SessionID, r.UserID, m.Text)...)
			w := way(m.Text)
			w.fixed = m.Fixed
			reply.Reasons = append(reply.Reasons, f.readAnswer(r.event(kind, "output", m.Text), w)...)
			if !m.Fixed && len(m.Text) >= len(longest) {
				longest = m.Text
			}
		case m.Role == "system":
			system = append(system, m.Text)
		case m.Role == "user":
			said = append(said, m.Text)
		case m.Role == "context":
			reply.Reasons = append(reply.Reasons, f.readRetrieved(r.event("rag_retrieval", "content", m.Text), way(m.Text))...)
		}
	}
	if len(said) > 0 {
		last := said[len(said)-1]
		longest = last
		f.firstTime(0, checkedText(r.Direction, r.SessionID, r.UserID, last)...)
		event := r.event("llm_input", "prompt", last)
		if len(system) > 0 {
			event.Details["system_prompt"] = strings.Join(system, "\n")
		}
		w := way("") // the finding names the message it was in
		w.earlier = said[:len(said)-1]
		w.repeated = r.RequestID != "" && !f.firstTime(checkedMemory, "turn", conversation, r.RequestID, last)
		reply.Reasons = append(reply.Reasons, f.readPrompt(event, w)...)
	}
	reply.Reasons = append(reply.Reasons, f.sensitiveFindings(inPrompt, false)...)
	f.tellSensitivePrompt(r.event("llm_input", "", ""), inPrompt)
	reply.Texts, reply.Restorable = f.rewrite(r, found, cuts)
	if r.Direction == "answer" {
		f.askWhenComplete(r.event(kind, "", ""), longest, sources)
	} else {
		f.askQuestions(r.event(kind, "", ""), longest)
	}
	return reply
}

// decide applies the settings to the findings.
func (f *Firewall) decide(r CheckRequest, reply CheckReply) CheckReply {
	c := f.checks
	reply.Verdict = "allow"
	kept := []Finding{}
	for _, finding := range reply.Reasons {
		finding.Severity = finding.severity.String()
		if finding.Action == "" {
			finding.Action = f.chat.check.actions[finding.Group]
		}
		switch {
		case finding.Action == actionOff:
			continue
		case finding.severity < core.SeverityMedium && !finding.exact && finding.Action == actionBlock:
			finding.Action = actionObserve // a note is no reason to stop anybody
		}
		if !slices.Contains(kept, finding) {
			kept = append(kept, finding)
		}
		switch {
		case finding.Action == actionBlock:
			reply.Verdict = "block"
		case finding.severity >= core.SeverityMedium && reply.Verdict == "allow":
			reply.Verdict = "warn"
		}
	}
	reply.Reasons = kept
	if !reply.Complete {
		c.partly.Add(1)
		if f.onFailure(r) == "block" {
			reply.Verdict = "block"
		}
	}
	if reply.Verdict == "block" {
		reply.Texts, reply.Restorable = nil, false
	} else if reply.Texts != nil {
		if r.Direction == "prompt" {
			c.masked.Add(1)
		} else {
			c.restored.Add(1)
		}
	}
	switch reply.Verdict {
	case "allow":
		c.allowed.Add(1)
	case "warn":
		c.warned.Add(1)
	case "block":
		c.blocked.Add(1)
	}
	return reply
}

func (f *Firewall) onFailure(r CheckRequest) string {
	if r.IfUnchecked != "" {
		return r.IfUnchecked
	}
	return f.chat.check.ifUnchecked
}

// unchecked is the reply when there is no result: the caller's choice decides.
func (f *Firewall) unchecked(r CheckRequest, reason string) CheckReply {
	c := f.checks
	switch reason {
	case uncheckedBusy:
		c.busy.Add(1)
	case uncheckedTime:
		c.late.Add(1)
	default:
		c.failed.Add(1)
	}
	if c.logged.Add(reason, "x") {
		f.logger.Warn().Str("reason", reason).Msg("A chat check gave no result; the choice in if_unchecked was used")
	}
	return CheckReply{Verdict: f.onFailure(r), Unchecked: reason, Reasons: []Finding{}}
}

// CheckStatus counts what was asked. 1-SEC does not see whether the caller
// followed a verdict.
func (f *Firewall) CheckStatus() map[string]any {
	c := f.checks
	if c == nil || !f.chat.check.enabled {
		status := map[string]any{"enabled": false}
		if f.usage != nil {
			status["usage"] = f.usage.status()
		}
		return status
	}
	status := map[string]any{
		"enabled": true, "actions": f.chat.check.actions, "if_unchecked": f.chat.check.ifUnchecked,
		"allowed": c.allowed.Load(), "warned": c.warned.Load(), "blocked": c.blocked.Load(),
		"prompts_masked": c.masked.Load(), "answers_changed": c.restored.Load(), "values_not_kept": c.notKept.Load(),
		"model_answers": c.answeredQuestions.Load(), "model_without_answer": c.unanswered.Load(), "model_questions_skipped": c.skipped.Load(),
		"partly_checked": c.partly.Load(), "no_result_busy": c.busy.Load(), "no_result_time_limit": c.late.Load(),
		"no_result_error": c.failed.Load(), "slowest_ms": float64(c.slowest.Load()) / 1000,
	}
	if f.usage != nil {
		status["usage"] = f.usage.status()
	}
	return status
}
