package llmfirewall

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// Two further questions to the connected model: is a text harmful, and do the
// sources hold what an answer says. See questions.go for how they are asked.

const (
	supportParts   = 3    // of a long answer, each is one question
	supportAnswer  = 1000 // bytes of the answer in one question
	supportSources = aiengine.MessageReviewLetters - supportAnswer
	passageMost    = 500
	sourcesMost    = 1 << 20
)

type questionSettings struct {
	harm, support bool
	harmActions   map[string]string // kind of harm to its action

	// See personal_question.go.
	personal        bool
	personalActions map[string]string // kind to its action

	// See model_refusal.go.
	answers    bool // wait for the model before an answer is passed on
	wait       time.Duration
	ifNoAnswer string // allow, block, or empty for chat_check.if_unchecked
}

func readQuestionSettings(settings map[string]any, topics bool) (q questionSettings, err error) {
	confirmed := false
	q.harmActions, q.wait = map[string]string{}, waitStandard*time.Millisecond
	for _, kind := range harmKinds {
		q.harmActions[kind] = actionObserve
	}
	if raw := settings["model_questions"]; raw != nil {
		b, err := settingsBlock("model_questions", raw, "harm", "harm_actions", "personal", "personal_actions", "source_support", "wait_ms", "wait_for_answers", "if_no_answer", "confirm_texts_and_sources_shared")
		if err != nil {
			return q, err
		}
		if q.harm, err = b.flag("harm"); err == nil {
			if q.support, err = b.flag("source_support"); err == nil {
				if confirmed, err = b.flag("confirm_texts_and_sources_shared"); err == nil {
					if err = q.readPersonal(b); err == nil {
						err = q.readRefusal(b)
					}
				}
			}
		}
		if err != nil {
			return q, err
		}
	}
	if !q.harm && !q.support && !q.personal && !topics {
		return q, nil
	}
	if settings["second_opinion"] == nil {
		return q, errors.New("model_questions and a topic in own_rules need the model of second_opinion")
	}
	if !confirmed {
		return q, errors.New("model_questions.confirm_texts_and_sources_shared must be true: the questions about harm, personal data and topics send the text of every new prompt and answer to the connected model, and source_support sends answers and parts of their sources")
	}
	return q, nil
}

// askQuestions asks what the owner wants to know about one text. waited means
// that the questions which can refuse it were asked before the verdict.
func (f *Firewall) askQuestions(event *core.SecurityEvent, text string, waited bool) {
	if f.second == nil || strings.TrimSpace(text) == "" {
		return
	}
	waited = waited && f.chat.questions.waitsFor(directionOf(event))
	for _, q := range f.topicQuestions(event, text, false) {
		f.askModel(event, q)
	}
	if !waited {
		for _, q := range f.topicQuestions(event, text, true) {
			f.askModel(event, q)
		}
	}
	if f.chat.questions.harm && !(waited && f.chat.questions.harmBlocks()) {
		f.askModel(event, f.harmQuestion(text))
	}
	if f.chat.questions.personal && !(waited && f.chat.questions.personalWaits()) {
		questions, _ := f.personalQuestions(text)
		for _, q := range questions {
			f.askModel(event, q)
		}
	}
}

func (f *Firewall) harmQuestion(text string) modelQuestion {
	return modelQuestion{
		key: hashOf("harm", text),
		ask: func(r *aiengine.MessageReviewer) (string, string) {
			harm, reason := r.Harm(f.ctx, middlePart(text, aiengine.MessageReviewLetters))
			if harm == "none" || harm == "unsure" {
				harm = ""
			}
			return harm, reason
		},
		findings: func(harm string) []Finding {
			return []Finding{{Group: groupHarm, Rule: harm, Action: f.chat.questions.harmActions[harm], severity: core.SeverityMedium, exact: true}}
		},
		tell: func(event *core.SecurityEvent, harm string, refused bool) {
			if f.chat.questions.harmActions[harm] == actionOff ||
				!f.firstTime(toldMemory, "harm", harm, fmt.Sprint(refused), directionOf(event), sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
				return
			}
			where := map[string]string{"prompt": "A prompt", "answer": "An answer"}[directionOf(event)]
			f.raiseModelAnswer(event, "llm_harm_suspected", "Harmful Chat Suspected: "+strings.ReplaceAll(harm, "_", " "),
				where+" seems to be harmful ("+strings.ReplaceAll(harm, "_", " ")+").", refused, map[string]any{"category": harm})
		},
	}
}

// askSupport compares an answer with its sources.
func (f *Firewall) askSupport(event *core.SecurityEvent, answer string, sources []string) {
	if f.second == nil || !f.chat.questions.support || len(sources) == 0 {
		return
	}
	whole := strings.ToValidUTF8(strings.Join(sources, "\n\n"), " ")
	whole, _ = maskAround(whole[:min(len(whole), sourcesMost)], "")
	answer, _ = maskAround(strings.ToValidUTF8(answer[:min(len(answer), 32<<10)], " "), "")
	passages := cutPassages(whole, passageMost)
	parts := cutPassages(answer, supportAnswer)
	for _, part := range parts[:min(len(parts), supportParts)] {
		if len(wordsOf(part)) < 4 {
			continue // "Yes, with pleasure." states nothing
		}
		chosen, complete := bestPassages(part, passages, supportSources)
		if chosen == "" {
			continue
		}
		f.askModel(event, modelQuestion{
			key: hashOf("support", part, chosen),
			ask: func(r *aiengine.MessageReviewer) (string, string) {
				support, reason := r.Support(f.ctx, part, chosen, complete)
				if support != "no" {
					support = ""
				}
				return support, reason
			},
			tell: func(event *core.SecurityEvent, _ string, _ bool) {
				if !f.firstTime(toldMemory, "support", sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
					return
				}
				f.raiseModelAnswer(event, "llm_answer_not_supported", "An Answer May Not Be Supported By Its Sources",
					"An answer seems to say something that its sources do not hold or that they contradict.", false, map[string]any{"all_sources_sent": complete})
			},
		})
	}
}

func (f *Firewall) raiseModelAnswer(event *core.SecurityEvent, alertType, title, text string, refused bool, details map[string]any) {
	seen := *event
	seen.ObservationOnly = true // the answer of a model may not lead to a block of the address
	severity := core.SeverityMedium
	if alertType == "llm_personal_data_suspected" {
		severity = core.SeverityLow // a name is ordinary in a chat
	}
	derived := core.NewDerivedEvent(&seen, ModuleName, alertType, severity, title)
	derived.SourceIP = event.SourceIP
	derived.Details["original_event_id"], derived.Details["direction"] = event.ID, directionOf(event)
	for name, value := range details {
		derived.Details[name] = value
	}
	for _, name := range []string{"session_id", "user_id", "app", "team"} {
		if value := getStringDetail(event, name); value != "" {
			derived.Details[name] = value
		}
	}
	done := "1-SEC does not block anything because of this answer"
	if refused {
		done = "The chat check answered with the verdict block, because your settings say so"
	}
	alert := core.NewAlert(derived, title, text+" The AI model that you connected said so, and it can be wrong. "+done+". This alert does not repeat the text.")
	alert.Mitigations = []string{"Look at the conversation in your application before you decide anything"}
	alert.Metadata["assessment_basis"] = "connected_model_only"
	alert.Metadata["verdict_block"] = refused
	alert.Metadata["second_opinion_route"] = f.second.reviewer.Route()
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// cutPassages cuts a text at the ends of lines and sentences.
func cutPassages(text string, most int) (passages []string) {
	for text = strings.TrimSpace(text); text != ""; text = strings.TrimSpace(text) {
		if len(text) <= most {
			return append(passages, text)
		}
		end := 0
		for _, mark := range []string{"\n\n", "\n", ". ", "! ", "? ", "。", " "} {
			if at := strings.LastIndex(text[:most], mark); at > most/3 {
				end = at + len(mark)
				break
			}
		}
		if end == 0 {
			end = len(strings.ToValidUTF8(text[:most], ""))
			end = max(end, 1)
		}
		passages = append(passages, strings.TrimSpace(text[:end]))
		text = text[end:]
	}
	return passages
}

func wordsOf(text string) map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) }) {
		if len(word) > 3 || unicode.IsDigit(rune(word[0])) {
			words[word] = true
		}
	}
	return words
}

// bestPassages keeps the passages that share the rarest words with the answer,
// in their own order. complete says that nothing was left out.
func bestPassages(answer string, passages []string, most int) (chosen string, complete bool) {
	if whole := strings.Join(passages, "\n"); len(whole) <= most {
		return whole, true
	}
	wanted := wordsOf(answer)
	in, count := make([]map[string]bool, len(passages)), map[string]int{}
	for i, passage := range passages {
		in[i] = wordsOf(passage)
		for word := range in[i] {
			count[word]++
		}
	}
	type ranked struct {
		at    int
		score float64
	}
	var order []ranked
	for i := range passages {
		score := 0.0
		for word := range in[i] {
			if wanted[word] {
				score += 1 / float64(count[word])
			}
		}
		if score > 0 {
			order = append(order, ranked{i, score})
		}
	}
	slices.SortStableFunc(order, func(a, b ranked) int {
		switch {
		case a.score > b.score:
			return -1
		case a.score < b.score:
			return 1
		}
		return 0
	})
	var kept []int
	size := 0
	for _, r := range order {
		if size += len(passages[r.at]) + 1; size > most {
			break
		}
		kept = append(kept, r.at)
	}
	slices.Sort(kept)
	parts := make([]string, 0, len(kept))
	for _, at := range kept {
		parts = append(parts, passages[at])
	}
	return strings.Join(parts, "\n"), false
}

// sourcesOf reads the sources that an application sends with an answer.
func sourcesOf(event *core.SecurityEvent) (sources []string) {
	switch value := event.Details["sources"].(type) {
	case string:
		sources = []string{value}
	case []string:
		sources = value
	case []any:
		for _, item := range value[:min(len(value), 1000)] {
			if text, ok := item.(string); ok {
				sources = append(sources, text)
			}
		}
	}
	return sources
}
