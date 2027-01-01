package llmfirewall

import (
	"crypto/sha256"
	"slices"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// Further questions to the model of the second opinion. They share its hourly
// limit, come after the verdict and can only add a warning.

type modelQuestion struct {
	key  [sha256.Size]byte // the same question is asked once
	ask  func(*aiengine.MessageReviewer) (answer, reason string)
	tell func(*core.SecurityEvent, string) // for an answer that is not empty

	event *core.SecurityEvent
}

// askModel never waits. A question that finds no room is skipped and counted.
func (f *Firewall) askModel(event *core.SecurityEvent, q modelQuestion) {
	s := f.second
	if s == nil || f.evaluationRun(event) {
		return
	}
	if answer, known := s.questions.Get(q.key); known {
		if answer != "" {
			q.tell(withoutText(event), answer)
		}
		return
	}
	q.event = withoutText(event)
	reason := "limit_per_hour"
	if s.admit(sessionKey(event)) {
		select {
		case s.asks <- q:
			return
		default:
			reason = "too_many_waiting"
		}
	}
	f.checks.skipped.Add(1)
	if s.told.Add("question "+reason, "x") {
		f.logger.Warn().Str("reason", reason).Msg("Questions to the connected model were skipped; the built-in checks are not affected")
	}
}

// withoutText keeps of an event only what an alert may name.
func withoutText(event *core.SecurityEvent) *core.SecurityEvent {
	kept := *event
	kept.Details = map[string]any{}
	for _, name := range []string{"session_id", "user_id", "tenant_id", "app", "team", "key_name"} {
		if value := getStringDetail(event, name); value != "" {
			kept.Details[name] = value
		}
	}
	return &kept
}

func (f *Firewall) answerQuestion(s *secondOpinion, q modelQuestion) {
	answer, known := s.questions.Get(q.key)
	if !known {
		var reason string
		if answer, reason = q.ask(s.reviewer); f.ctx.Err() != nil {
			return
		}
		if reason != "" {
			f.checks.unanswered.Add(1)
			if s.told.Add("question "+reason, "x") {
				f.logger.Warn().Str("reason", reason).Msg("The connected model did not answer a question; the built-in checks are not affected")
			}
			return
		}
		f.checks.answeredQuestions.Add(1)
		s.questions.Add(q.key, answer)
	}
	if answer != "" {
		q.tell(q.event, answer)
	}
}

const (
	answerQuiet   = 3 * time.Second // after this a streamed answer has ended
	growingAtMost = 32 << 20        // bytes
)

// growingAnswers holds answers that come in pieces, each time with the whole
// text so far, until they stop growing. Only then is the model asked.
type growingAnswers struct {
	mu    sync.Mutex
	held  map[string]*growingAnswer
	bytes int
	quiet time.Duration
}

type growingAnswer struct {
	event   *core.SecurityEvent
	text    string
	sources []string
	size    int
	changed time.Time
}

func (f *Firewall) askWhenComplete(event *core.SecurityEvent, text string, sources []string) {
	q := f.chat.questions
	topics := slices.ContainsFunc(f.chat.own, func(r ownRule) bool { return r.topic != "" })
	if f.second == nil || !q.harm && !q.support && !topics {
		return
	}
	if event.RequestID == "" {
		f.askQuestions(event, text)
		f.askSupport(event, text, sources)
		return
	}
	g := &f.checks.growing
	size := len(text)
	for _, source := range sources {
		size += len(source)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	known := g.held[event.RequestID]
	if known != nil {
		g.bytes -= known.size
	}
	if g.bytes+size > growingAtMost {
		if known != nil {
			g.bytes += known.size
		}
		f.checks.skipped.Add(1)
		return
	}
	g.bytes += size
	now := &growingAnswer{event, text, sources, size, time.Now()}
	if known != nil {
		*known = *now
		return
	}
	if g.held == nil {
		g.held = map[string]*growingAnswer{}
	}
	g.held[event.RequestID] = now
	time.AfterFunc(g.quiet, func() { f.answerMayBeComplete(event.RequestID) })
}

func (f *Firewall) answerMayBeComplete(id string) {
	g := &f.checks.growing
	g.mu.Lock()
	a := g.held[id]
	if a == nil || f.ctx.Err() != nil {
		g.mu.Unlock()
		return
	}
	if wait := g.quiet - time.Since(a.changed); wait > 0 {
		time.AfterFunc(wait, func() { f.answerMayBeComplete(id) })
		g.mu.Unlock()
		return
	}
	delete(g.held, id)
	g.bytes -= a.size
	g.mu.Unlock()
	f.askQuestions(a.event, a.text)
	f.askSupport(a.event, a.text, a.sources)
}
