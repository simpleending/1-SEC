package llmfirewall

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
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
	checkMessages  = 5000
	checkIDLetters = 256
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
	// ErrTooManyMessages means that a request holds more messages than are read.
	ErrTooManyMessages = fmt.Errorf("%w: at most %d messages", errCheck, checkMessages)
)

// CheckMessage is one text with the part it plays in the conversation.
type CheckMessage struct {
	Role string `json:"role"` // system, user, assistant, or context for a text the assistant reads
	Text string `json:"text"`

	// Fixed is a text that the caller cannot replace, such as the arguments of a
	// tool call. It is checked and never masked.
	Fixed bool `json:"-"`
}

// CheckFile is one picture or document.
type CheckFile struct {
	Name, Type string
	Data       []byte
	Earlier    bool // it came with a message before the last one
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

	// Files are pictures and documents of a prompt that arrived with it.
	Files     []CheckFile `json:"-"`
	FilesLeft int         `json:"-"` // that are only named by an address, or too many

	Caller string `json:"-"` // the key that asks, as a hash
	// OpenRoles means that the person who chats can choose the roles, so own
	// rules read the system message and the earlier answers too.
	OpenRoles bool `json:"-"`
}

// Finding is one reason for a verdict. It never holds the text that was found.
type Finding struct {
	Group    string `json:"group"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Action   string `json:"action"` // what the settings say about it
	// Earlier means that it is not in the last message but in one before it,
	// which the model would read again.
	Earlier bool `json:"earlier,omitempty"`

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

	// Held is for an answer that grows: how many letters at the end of each text
	// may still change.
	Held []int `json:"-"`

	found [][]core.SensitiveMatch // in each message, for a second rewrite
	cuts  [][]edit

	withoutModel bool // the connected model should have been asked and gave no answer
}

// Failed is true when there is no result at all, only the caller's own choice.
// What was found before the time was over can be reason enough to block.
func (r CheckReply) Failed() bool {
	return !r.Complete && r.Unchecked != uncheckedLong && r.Unchecked != uncheckedMany && r.Unchecked != uncheckedModel && !(r.Verdict == "block" && len(r.Reasons) > 0)
}

// chatChecks is the state of the checks.
type chatChecks struct {
	queue   *checkQueue
	told    *lru.Cache[[sha256.Size]byte, time.Time]
	earlier *lru.Cache[[sha256.Size]byte, earlierText]
	where   *lru.Cache[[sha256.Size]byte, []core.SensitiveMatch] // places only, never values
	own     *lru.Cache[[sha256.Size]byte, ownResult]
	files   *lru.Cache[[sha256.Size]byte, bool] // files without a find, and whether they were read to their end
	values  *placeholders
	logged  *core.ManyWatch
	growing growingAnswers

	used                          atomic.Bool
	masked, restored, notKept     atomic.Uint64
	answeredQuestions, unanswered atomic.Uint64
	skipped, noAnswer             atomic.Uint64
	filesRead, filesLeft          atomic.Uint64
	allowed, warned, blocked      atomic.Uint64
	busy, late, failed, partly    atomic.Uint64
	slowest                       atomic.Int64 // microseconds
}

func newChatChecks() *chatChecks {
	told, _ := lru.New[[sha256.Size]byte, time.Time](50000)
	earlier, _ := lru.New[[sha256.Size]byte, earlierText](8192)
	where, _ := lru.New[[sha256.Size]byte, []core.SensitiveMatch](8192)
	own, _ := lru.New[[sha256.Size]byte, ownResult](8192)
	files, _ := lru.New[[sha256.Size]byte, bool](8192)
	return &chatChecks{queue: newCheckQueue(), told: told, earlier: earlier, where: where, own: own, files: files, values: newPlaceholders(),
		logged: core.NewManyWatch(1, time.Hour, false), growing: growingAnswers{quiet: answerQuiet}}
}

// reading says how a text reached the checks. The zero value is an event.
type reading struct {
	once     string   // names the conversation; each finding in it is told once an hour
	earlier  []string // messages of the user before the last one
	repeated bool     // the gateway sends the same request again
	fixed    bool     // the text cannot be replaced

	ctx   context.Context // ends when nobody waits for the result any more
	sofar *foundSoFar
}

// foundSoFar keeps each finding as it is made. A long old message is read in
// one go, so the time can end before the reading stops, and a finding in the
// newest message must still count then.
type foundSoFar struct {
	mu       sync.Mutex
	findings []Finding
}

func (s *foundSoFar) add(findings ...Finding) {
	if s != nil {
		s.mu.Lock()
		s.findings = append(s.findings, findings...)
		s.mu.Unlock()
	}
}

func (s *foundSoFar) list() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.findings)
}

// over is true when the rest need not be read.
func (w reading) over() bool { return w.ctx != nil && w.ctx.Err() != nil }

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

func (f *Firewall) judgeEarlier(text string, way reading) earlierText {
	key := hashOf(text)
	if j, known := f.checks.earlier.Get(key); known {
		return j
	}
	var j earlierText
	parts, _ := textWindows(text)
	for _, part := range parts {
		if way.over() {
			return j // and the next request reads it again
		}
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
	began, caller := time.Now(), ctx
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
	leave, ok := c.queue.enter(ctx, r.person(), r.size())
	if !ok {
		return f.unchecked(r, uncheckedBusy), nil
	}
	// The reading stops a little earlier, so that what it found still counts.
	deadline, _ := ctx.Deadline()
	reading, stop := context.WithDeadline(ctx, deadline.Add(-time.Until(deadline)/8))
	done := make(chan CheckReply, 1)
	sofar := &foundSoFar{}
	go func() {
		// A late check keeps its place until it ends, so late checks cannot pile up.
		defer leave()
		defer stop()
		defer func() {
			if problem := recover(); problem != nil {
				f.logger.Error().Str("problem", fmt.Sprintf("%T", problem)).Msg("A chat check failed")
				done <- CheckReply{Unchecked: uncheckedError, Reasons: sofar.list()}
			}
		}()
		done <- f.check(reading, r, sofar)
	}()
	select {
	case reply = <-done:
	case <-ctx.Done():
		reply.Unchecked, reply.Reasons = uncheckedTime, sofar.list()
	}
	for took := time.Since(began).Microseconds(); ; {
		if before := c.slowest.Load(); took <= before || c.slowest.CompareAndSwap(before, took) {
			break
		}
	}
	refused := slices.ContainsFunc(reply.Reasons, func(found Finding) bool { return f.actionOn(found) == actionBlock })
	if reply.Failed() && !refused {
		return f.unchecked(r, reply.Unchecked), nil
	}
	if !refused {
		f.askBeforeReply(caller, r, &reply)
	}
	reply.Reasons = append(reply.Reasons, limits...)
	return f.decide(r, reply), nil
}

// person names who asks, for a fair share of the places.
func (r CheckRequest) person() string {
	name := r.UserID
	if name == "" {
		name = r.KeyName
	}
	if name == "" {
		return ""
	}
	return strings.Join([]string{r.Caller, r.TenantID, name}, "\x00")
}

func (r CheckRequest) size() (bytes int) {
	for _, m := range r.Messages {
		bytes += len(m.Text)
	}
	for _, file := range r.Files {
		bytes += len(file.Data)
	}
	return bytes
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
	if (r.Text == "") == (len(r.Messages) == 0) && (r.Text != "" || len(r.Files)+r.FilesLeft == 0) {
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
		return ErrTooManyMessages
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
	return r.OpenRoles || m.Role != "system" && (m.Role != "assistant" || r.Direction == "answer")
}

// check reads the newest message first: the older ones were read before, and
// if the time ends, the new one counts most.
func (f *Firewall) check(ctx context.Context, r CheckRequest, sofar *foundSoFar) CheckReply {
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
		return reading{once: string(sum[:]), ctx: ctx, sofar: sofar}
	}
	kind := "llm_input"
	if r.Direction == "answer" {
		kind = "llm_output"
	}
	var system, said, sources []string
	last := 0 // the last message of the person
	for i, m := range r.Messages {
		switch {
		case r.isSource(m):
			sources = append(sources, m.Text)
		case strings.TrimSpace(m.Text) == "":
		case m.Role == "system":
			system = append(system, m.Text)
		case m.Role == "user":
			said, last = append(said, m.Text), i
		}
	}
	longest := "" // of the answers, or the last message of the person
	var inPrompt []core.SensitiveMatch
	found := make([][]core.SensitiveMatch, len(r.Messages))
	cuts := make([][]edit, len(r.Messages))
	add := func(i int, findings []Finding) {
		for _, finding := range findings {
			finding.Earlier = finding.Earlier || i < last
			reply.Reasons = append(reply.Reasons, finding)
			sofar.add(finding)
		}
	}
	for i, m := range slices.Backward(r.Messages) {
		if ctx.Err() != nil {
			break
		}
		if r.isSource(m) {
			continue
		}
		text := m.Text[:min(len(m.Text), longestInput)]
		found[i] = f.findSensitive(text)
		if r.Direction == "prompt" {
			inPrompt = append(inPrompt, found[i]...)
			add(i, f.sensitiveFindings(found[i], false))
		}
		if len(found[i]) >= sensitiveMax {
			reply.Complete, reply.Unchecked = false, uncheckedMany
		}
		if len(m.Text) > longestInput {
			reply.Complete, reply.Unchecked = false, uncheckedLong
		}
		if r.ownRulesRead(m) {
			result, cut := f.checkOwnRules(r.event(kind, "", ""), text, reading{fixed: m.Fixed, ctx: ctx})
			add(i, result)
			cuts[i] = cut
		}
		switch {
		case strings.TrimSpace(m.Text) == "":
		case r.Direction == "answer":
			f.firstTime(0, checkedText(r.Direction, r.SessionID, r.UserID, m.Text)...)
			w := way(m.Text)
			w.fixed = m.Fixed
			add(i, f.readAnswer(r.event(kind, "output", m.Text), w))
			if !m.Fixed && len(m.Text) > len(longest) {
				longest = m.Text
			}
		case m.Role == "context":
			add(i, f.readRetrieved(r.event("rag_retrieval", "content", m.Text), way(m.Text)))
		case m.Role == "user" && i == last:
			longest = m.Text
			f.firstTime(0, checkedText(r.Direction, r.SessionID, r.UserID, m.Text)...)
			event := r.event("llm_input", "prompt", m.Text)
			if len(system) > 0 {
				event.Details["system_prompt"] = strings.Join(system, "\n")
			}
			w := way("") // the finding names the message it was in
			w.earlier = said[:len(said)-1]
			w.repeated = r.RequestID != "" && !f.firstTime(checkedMemory, "turn", conversation, r.RequestID, m.Text)
			add(i, f.readPrompt(event, w))
		}
	}
	for _, file := range r.Files {
		findings, whole := f.readCheckFile(r, file, way)
		reply.Reasons = append(reply.Reasons, findings...)
		sofar.add(findings...)
		if !whole {
			reply.Complete, reply.Unchecked = false, uncheckedLong
		}
	}
	f.checks.filesLeft.Add(uint64(r.FilesLeft)) // #nosec G115 -- a count, never negative
	f.tellSensitivePrompt(r.event("llm_input", "", ""), inPrompt)
	if ctx.Err() != nil {
		return CheckReply{Unchecked: uncheckedTime, Reasons: reply.Reasons}
	}
	reply.Texts, reply.Restorable, reply.Held = f.rewrite(r, found, cuts)
	reply.found, reply.cuts = found, cuts
	if r.Direction == "answer" {
		f.askWhenComplete(r.event(kind, "", ""), longest, sources)
	} else {
		f.askQuestions(r.event(kind, "", ""), longest, true)
	}
	return reply
}

// actionOn is what the settings say about a finding.
func (f *Firewall) actionOn(finding Finding) string {
	action := finding.Action
	if action == "" {
		action = f.chat.check.actions[finding.Group]
	}
	if action == actionBlock && finding.severity < core.SeverityMedium && !finding.exact {
		return actionObserve // a note is no reason to stop anybody
	}
	return action
}

// decide applies the settings to the findings.
func (f *Firewall) decide(r CheckRequest, reply CheckReply) CheckReply {
	c := f.checks
	reply.Verdict = "allow"
	kept := []Finding{}
	for _, finding := range reply.Reasons {
		finding.Severity = finding.severity.String()
		if finding.Action = f.actionOn(finding); finding.Action == actionOff {
			continue
		}
		if !slices.ContainsFunc(kept, func(before Finding) bool { // the newest message came first
			before.Earlier = finding.Earlier
			return before == finding
		}) {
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
		unread := reply.Unchecked != uncheckedModel && f.onFailure(r) == "block"
		if unread || reply.withoutModel && f.withoutModel(r) == "block" {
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

// withoutModel is the choice for a text that the connected model did not read.
func (f *Firewall) withoutModel(r CheckRequest) string {
	if r.IfUnchecked == "" && f.chat.questions.ifNoAnswer != "" {
		return f.chat.questions.ifNoAnswer
	}
	return f.onFailure(r)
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
		"replies_without_model": c.noAnswer.Load(), "files_read": c.filesRead.Load(), "files_not_read": c.filesLeft.Load(),
		"partly_checked": c.partly.Load(), "no_result_busy": c.busy.Load(), "no_result_time_limit": c.late.Load(),
		"no_result_error": c.failed.Load(), "slowest_ms": float64(c.slowest.Load()) / 1000,
	}
	if f.usage != nil {
		status["usage"] = f.usage.status()
	}
	return status
}

// readCheckFile looks for orders to the assistant in a file. Every turn of a chat
// sends its files again, so one without a find is read once.
func (f *Firewall) readCheckFile(r CheckRequest, file CheckFile, way func(string) reading) (findings []Finding, whole bool) {
	sum := sha256.Sum256(file.Data)
	if whole, known := f.checks.files.Get(sum); known {
		return nil, whole
	}
	w := way("file\x00" + string(sum[:]))
	if w.over() {
		return nil, false
	}
	findings, whole = f.readFile(r.event("document_upload", "filename", file.Name), file.Data, "", file.Type, file.Name, false, w)
	f.checks.filesRead.Add(1)
	if len(findings) == 0 {
		f.checks.files.Add(sum, whole)
	}
	for i := range findings {
		findings[i].Earlier = file.Earlier
	}
	return findings, whole
}
