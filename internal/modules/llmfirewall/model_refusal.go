package llmfirewall

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The owner can let the connected model refuse a text because of harm, an
// unwanted topic or personal data, or mask names in it. Then the caller waits for the model, after the built-in
// checks and only if those found no reason to block. Without an answer in time
// the owner's choice decides, and the answer still counts for the next turn.

const (
	groupHarm      = "harm"
	uncheckedModel = "no_model_answer"

	waitStandard  = 3000 // milliseconds
	waitMin       = 200
	waitMax       = 10000
	replyWithin   = 13 * time.Second // the API closes an answer after 15
	askedForReply = 8                // texts of one request that the model has not seen
	askedAtOnce   = 32               // questions of all requests for which somebody waits
)

var harmKinds = []string{"violence", "self_harm", "hate", "sexual", "minors", "weapons", "crime"}

// readRefusal reads what may be refused and how long a caller waits.
func (q *questionSettings) readRefusal(b block) (err error) {
	if raw, set := b.values["harm_actions"]; set {
		actions, err := settingsBlock("model_questions.harm_actions", raw, harmKinds...)
		if err != nil {
			return err
		}
		if !q.harm {
			return errors.New("model_questions.harm_actions needs model_questions.harm: true")
		}
		for kind := range actions.values {
			if q.harmActions[kind], err = actions.oneOf(kind, "", actionOff, actionObserve, actionBlock); err != nil {
				return err
			}
		}
	}
	if q.answers, err = b.flag("wait_for_answers"); err != nil {
		return err
	}
	ms, err := b.number("wait_ms", waitStandard, waitMin, waitMax)
	if err != nil {
		return err
	}
	q.wait = time.Duration(ms) * time.Millisecond
	q.ifNoAnswer, err = b.oneOf("if_no_answer", "", "allow", "block")
	return err
}

func (q questionSettings) harmBlocks() bool {
	for _, action := range q.harmActions {
		if action == actionBlock {
			return true
		}
	}
	return false
}

// checkRefusal finds settings that cannot work together.
func (c chatSettings) checkRefusal() error {
	topics := slices.ContainsFunc(c.own, func(r ownRule) bool { return r.topic != "" && r.action == actionBlock })
	if !topics && !c.questions.harmBlocks() && !c.questions.personalWaits() {
		return nil
	}
	if c.check.timeLimit+c.questions.wait > replyWithin {
		return fmt.Errorf("chat_check.time_limit_ms and model_questions.wait_ms together may be at most %d", replyWithin.Milliseconds())
	}
	if !c.questions.answers && slices.ContainsFunc(c.own, func(r ownRule) bool { return r.topic != "" && r.action == actionBlock && r.direction == "answer" }) {
		return errors.New("a topic that blocks answers needs model_questions.wait_for_answers: true")
	}
	return nil
}

// waitsFor is true when the model may refuse or change a text of this direction.
func (q questionSettings) waitsFor(direction string) bool { return direction == "prompt" || q.answers }

func (f *Firewall) mayRefuse(direction string) bool {
	return f.chat.questions.waitsFor(direction) && (f.chat.questions.harmBlocks() || f.chat.questions.personalWaits() ||
		slices.ContainsFunc(f.chat.own, func(r ownRule) bool { return r.topic != "" && r.action == actionBlock }))
}

// refusals are the questions whose answer can refuse or change a text. whole is
// false when the text is too long for one of them.
func (f *Firewall) refusals(event *core.SecurityEvent, text string) (questions []modelQuestion, whole bool) {
	whole = true
	if f.chat.questions.harmBlocks() {
		questions = append(questions, f.harmQuestion(text))
	}
	questions = append(questions, f.topicQuestions(event, text, true)...)
	if f.chat.questions.personalWaits() {
		var personal []modelQuestion
		personal, whole = f.personalQuestions(text)
		questions = append(questions, personal...)
	}
	return questions, whole
}

// textsForModel lists the messages that could be refused, the newest first. Every
// turn sends the older ones again, and their answers are remembered.
func (r CheckRequest) textsForModel() (texts []int) {
	for i, m := range slices.Backward(r.Messages) {
		if m.Fixed || strings.TrimSpace(m.Text) == "" || r.isSource(m) {
			continue
		}
		if r.Direction == "answer" || m.Role == "user" || r.OpenRoles {
			texts = append(texts, i)
		}
	}
	return texts
}

// askBeforeReply adds what the model says about the texts of a request.
func (f *Firewall) askBeforeReply(ctx context.Context, r CheckRequest, reply *CheckReply) {
	if !f.mayRefuse(r.Direction) {
		return
	}
	kind := "llm_input"
	if r.Direction == "answer" {
		kind = "llm_output"
	}
	event := withoutText(r.event(kind, "", ""))
	ctx, refusedNow := context.WithCancelCause(ctx)
	defer refusedNow(nil)
	ctx, cancel := context.WithTimeout(ctx, f.chat.questions.wait)
	defer cancel()
	type open struct {
		q       modelQuestion
		answer  <-chan string
		at      int
		earlier bool
	}
	var waiting []open
	asked, missing := 0, false
	places := map[int][]core.SensitiveMatch{} // by message
	// note is true when the answer refuses the text.
	note := func(q modelQuestion, answer string, at int, earlier bool) (refused bool) {
		if answer == "" {
			return false
		}
		if q.places != nil {
			places[at] = append(places[at], q.places(answer)...)
		}
		told := false
		for _, finding := range q.findings(answer) {
			if finding.Action == actionOff || earlier && finding.Action != actionBlock {
				continue
			}
			finding.Earlier = earlier
			reply.Reasons = append(reply.Reasons, finding)
			refused, told = refused || finding.Action == actionBlock, true
		}
		if told && !earlier {
			q.tell(event, answer, refused)
		}
		return refused
	}
	for i, at := range r.textsForModel() {
		earlier, fresh := i > 0 && r.Direction == "prompt", false
		questions, whole := f.refusals(event, r.Messages[at].Text)
		if !whole {
			reply.Complete, reply.Unchecked = false, uncheckedLong
		}
		for _, q := range questions {
			if f.second == nil {
				missing = true
				continue
			}
			if answer, known := f.second.questions.Get(q.key); known {
				if note(q, answer, at, earlier) {
					refusedNow(errRefused)
					return
				}
				continue
			}
			if fresh = true; asked >= askedForReply {
				missing = true
				continue
			}
			answer := f.askWaiting(ctx, event, q)
			if answer == nil {
				missing = true
				continue
			}
			waiting = append(waiting, open{q, answer, at, earlier})
		}
		if fresh {
			asked++
		}
	}
	for _, w := range waiting {
		select {
		case answer, ok := <-w.answer:
			if !ok {
				missing = true
			} else if note(w.q, answer, w.at, w.earlier) {
				refusedNow(errRefused)
				return
			}
		case <-ctx.Done():
			missing = true
		}
	}
	f.maskPersonal(r, reply, places)
	if !missing {
		return
	}
	f.checks.noAnswer.Add(1)
	reply.withoutModel, reply.Complete = true, false
	if reply.Unchecked == "" {
		reply.Unchecked = uncheckedModel
	}
}

// errRefused ends the other questions about a text that is refused already: one
// cause, one alert.
var errRefused = errors.New("refused")

// askWaiting starts one question. The channel closes without an answer when the
// model gives none, and is nil when there is no room for the question. An answer
// that comes too late is kept and raises its alert.
func (f *Firewall) askWaiting(ctx context.Context, event *core.SecurityEvent, q modelQuestion) <-chan string {
	s := f.second
	select {
	case s.awaited <- struct{}{}:
	default:
		f.skipped("too_many_waiting")
		return nil
	}
	if !s.admit(sessionKey(event)) {
		<-s.awaited
		f.skipped("limit_per_hour")
		return nil
	}
	answers := make(chan string)
	go func() {
		defer func() { <-s.awaited }()
		defer close(answers)
		answer, ok := f.putQuestion(s, q)
		if !ok {
			return
		}
		select {
		case answers <- answer:
		case <-ctx.Done():
			if answer != "" && context.Cause(ctx) != errRefused {
				q.tell(event, answer, false)
			}
		}
	}()
	return answers
}
