package llmfirewall

import (
	"crypto/sha256"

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
