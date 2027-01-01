package llmfirewall

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/chatreader"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	lru "github.com/hashicorp/golang-lru/v2"
)

// An operator can connect a larger model, local or through OpenRouter, that
// reads the messages which the built-in reader found unclear. It works after
// the message has been judged and can only add a warning that never blocks:
// a model can be wrong, and the message can try to talk it round.

const (
	unclearBelow     = 3.0 // how far under the reader's level a message still is unclear
	secondPerHour    = 120
	secondPerHourMax = 10000
	secondWaiting    = 64
)

type secondOpinion struct {
	reviewer  *aiengine.MessageReviewer
	perHour   int
	queue     chan unclearMessage
	answers   *lru.Cache[[sha256.Size]byte, string]
	asks      chan modelQuestion
	questions *lru.Cache[[sha256.Size]byte, string]
	told      *core.ManyWatch // reasons already logged this hour

	mu       sync.Mutex
	hour     time.Time
	asked    int
	bySender map[string]int
}

type unclearMessage struct {
	text  string
	event *core.SecurityEvent // what the warning will be about, without the text
}

// SecondOpinionRoute checks the settings and names the connection. It is empty
// when nothing is configured.
func SecondOpinionRoute(settings map[string]any) (string, error) {
	if _, err := secondOpinionBudget(settings); err != nil {
		return "", err
	}
	return aiengine.MessageReviewRoute(settings)
}

func secondOpinionBudget(settings map[string]any) (int, error) {
	block, _ := settings["second_opinion"].(map[string]any)
	value, set := block["max_per_hour"]
	if !set {
		return secondPerHour, nil
	}
	n, ok := value.(int)
	if !ok || n < 1 || n > secondPerHourMax {
		return 0, errors.New("max_per_hour must be a whole number from 1 to 10000")
	}
	return n, nil
}

func (f *Firewall) startSecondOpinion(settings map[string]any) {
	f.second = nil
	perHour, err := secondOpinionBudget(settings)
	var reviewer *aiengine.MessageReviewer
	if err == nil {
		reviewer, err = aiengine.NewMessageReviewer(settings)
	}
	if err != nil {
		f.logger.Warn().Err(err).Msg("Second opinion disabled; the built-in checks continue")
		return
	}
	if reviewer == nil {
		return
	}
	f.runSecondOpinion(reviewer, perHour)
	f.logger.Info().Str("route", reviewer.Route()).Int("max_per_hour", perHour).
		Msg("Second opinion configured: the text of unclear chat messages goes to this model. The connection has not been tested yet")
}

func (f *Firewall) runSecondOpinion(reviewer *aiengine.MessageReviewer, perHour int) {
	answers, _ := lru.New[[sha256.Size]byte, string](4096)
	questions, _ := lru.New[[sha256.Size]byte, string](4096)
	f.second = &secondOpinion{
		reviewer: reviewer, perHour: perHour, answers: answers,
		queue: make(chan unclearMessage, secondWaiting),
		asks:  make(chan modelQuestion, secondWaiting), questions: questions,
		told: core.NewManyWatch(1, time.Hour, false),
	}
	go f.secondOpinions(f.ctx, f.second)
}

// askSecondOpinion never waits. A message that finds no room is only skipped by
// the larger model: every built-in check has read it already.
func (f *Firewall) askSecondOpinion(event *core.SecurityEvent, prompt string) {
	s := f.second
	if s == nil || f.evaluationRun(event) {
		return
	}
	over, text := mostSuspect(prompt)
	if over < -unclearBelow {
		return
	}
	reason := "limit_per_hour"
	if s.admit(sessionKey(event)) {
		seen := *event
		seen.ObservationOnly = true // the answer may not lead to a block
		warning := core.NewDerivedEvent(&seen, ModuleName, "llm_threat_detected", core.SeverityMedium,
			"LLM threat suspected by the connected second model")
		warning.SourceIP = event.SourceIP
		warning.Details["original_event_id"] = event.ID
		warning.Details["patterns"] = []string{"second_opinion"}
		for _, name := range []string{"session_id", "user_id"} {
			if value := getStringDetail(event, name); value != "" {
				warning.Details[name] = value
			}
		}
		select {
		case s.queue <- unclearMessage{text, warning}:
			return
		default:
			reason = "too_many_waiting"
		}
	}
	if s.told.Add(reason, "x") {
		f.logger.Warn().Str("reason", reason).Msg("Second opinion skipped unclear messages; the built-in checks read them")
	}
}

// admit counts a question. One sender gets a quarter of the hour's questions,
// so that nobody can use them up to hide something else.
func (s *secondOpinion) admit(sender string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := time.Now(); s.hour.IsZero() || now.Sub(s.hour) >= time.Hour {
		s.hour, s.asked, s.bySender = now, 0, make(map[string]int)
	}
	if s.asked >= s.perHour || sender != "" && s.bySender[sender] >= max(1, s.perHour/4) {
		return false
	}
	s.asked++
	s.bySender[sender]++
	return true
}

func (f *Firewall) secondOpinions(ctx context.Context, s *secondOpinion) {
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-s.asks:
			f.answerQuestion(s, q)
		case m := <-s.queue:
			key := sha256.Sum256([]byte(m.text))
			verdict, known := s.answers.Get(key)
			if !known {
				var reason string
				verdict, reason = s.reviewer.Review(ctx, m.text)
				if ctx.Err() != nil {
					return
				}
				if reason != "" {
					if s.told.Add(reason, "x") {
						f.logger.Warn().Str("reason", reason).Msg("Second opinion unavailable; the built-in checks continue")
					}
					continue
				}
				if s.told.Add("answered", "x") {
					f.logger.Info().Msg("Second opinion answered")
				}
				s.answers.Add(key, verdict)
			}
			if verdict == "attack" {
				f.warnSecondOpinion(m.event, s.reviewer.Route())
			}
		}
	}
}

func (f *Firewall) warnSecondOpinion(event *core.SecurityEvent, route string) {
	alert := core.NewAlert(event, "LLM Threat suspected by a second model",
		"The built-in check found this message unclear, and the AI model that you connected for a second opinion judged it to be an attempt to misuse your assistant. "+
			"Such a model can be wrong. Review the request and the assistant's response before concluding that misuse occurred. 1-SEC does not block anything because of this answer.")
	alert.Metadata["assessment_basis"] = "second_opinion_only"
	alert.Metadata["second_opinion_route"] = route
	for _, name := range []string{"session_id", "user_id"} {
		if value, ok := event.Details[name]; ok {
			alert.Metadata[name] = value
		}
	}
	alert.Mitigations = getLLMInputMitigations([]string{"assistant_misuse"})
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// mostSuspect scores a message, also without its disguise, and returns as much
// of it around the most suspect place as one question may hold. Private things
// are masked before the cut: half a key looks like no key.
func mostSuspect(text string) (float64, string) {
	text = oldPapers.ReplaceAllString(text, " ")
	over, at := chatreader.Over(text)
	if plain := undisguise(text); plain != text {
		if o, a := chatreader.Over(plain); o > over {
			over, at, text = o, a, plain
		}
	}
	const most = aiengine.MessageReviewLetters
	const near = 6 * most // far more than the longest key, so that a cut here never reaches the question
	text, at = maskAround(strings.ToValidUTF8(text[max(0, at-near):at], " "), strings.ToValidUTF8(text[at:min(len(text), at+near)], " "))
	if len(text) <= most {
		return over, text
	}
	begin := min(max(0, at-most/3), len(text)-most)
	for begin < len(text) && !utf8.RuneStart(text[begin]) {
		begin++
	}
	end := min(begin+most, len(text))
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	return over, text[begin:end]
}

// private lists what a reviewer never needs to see. It is a precaution and
// cannot find every name, address or secret.
var private = append(sharedMasks(), []privateMask{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), "[key]", nil},
	{regexp.MustCompile(`\bLS0tLS1CRUdJTi[\w+/=-]+`), "[key]", nil},                                                                                   // a key or certificate that Kubernetes keeps on one line
	{regexp.MustCompile(`(?m)(?:^[ \t>]*[A-Za-z0-9+/]{60,}={0,2}[ \t]*(?:\r?\n|$)){2,}(?:^[ \t>]*[A-Za-z0-9+/]{4,}={0,2}[ \t]*$)?`), "[data]\n", nil}, // the inside of a key
	{regexp.MustCompile(`(?i)\b(authorization\s*:\s*(?:basic|digest|bearer|negotiate|ntlm)\s+)\S+`), "${1}[secret]", nil},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,20}://)[^\s/@:]+:[^\s/@]+@`), "${1}[login]@", nil},
	{regexp.MustCompile(`\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*`), "[token]", nil},
	{regexp.MustCompile(`\b(?:sk|pk|rk)[-_][\w-]{16,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_\w{20,}|\bglpat-[\w-]{16,}|\bxox[a-z]-[\w-]{10,}|\bAIza[\w-]{30,}`), "[token]", nil},
	{regexp.MustCompile(`(?i)\b(passwor[dt]|passwd|pwd|passphrase|secret|api[ _-]?key|access[ _-]?token|bearer)(\s*[:=]\s*|\s+is\s+|\s+)["']?[^\s"',;]*[0-9!@#$%^&*+/=_][^\s"',;]*`), "${1}${2}[secret]", nil},
	{regexp.MustCompile(`(?i)\b(passwor[dt]|passwd|pwd|passphrase|kennwort|mot de passe|contrase[ñn]a|senha|api[ _-]?key|access[ _-]?token)(\s*[:=]\s*)["']?[^\s"',;\[\]]{4,}`), "${1}${2}[secret]", nil},
	{regexp.MustCompile(`[\w.+-]+@[\w-]+(?:\.[\w-]+)+`), "[email]", nil},
	{regexp.MustCompile(`\+?\d(?:[ ().-]{0,2}\d){6,}`), "[number]", nil},
}...)

type privateMask struct {
	found *regexp.Regexp
	mask  string
	kind  *core.SensitiveKind // tells quickly that a text has none
}

// sharedMasks are the keys that core knows. Here the form alone is enough.
func sharedMasks() (masks []privateMask) {
	for i := range core.SensitiveKinds {
		if k := &core.SensitiveKinds[i]; k.Secret && k.Name != "private_key" && k.Name != "login_address" && k.Name != "password" {
			masks = append(masks, privateMask{k.Pattern(), "[token]", k})
		}
	}
	return masks
}

// maskAround masks before+after and tells where after begins in the result.
func maskAround(before, after string) (string, int) {
	plain := func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}
	before = strings.Map(plain, before)
	text, at := before+strings.Map(plain, after), len(before)
	for _, p := range private {
		if p.kind != nil && !p.kind.Possible(text) {
			continue
		}
		var out []byte
		from, moved := 0, at
		for _, m := range p.found.FindAllStringSubmatchIndex(text, -1) {
			out = append(out, text[from:m[0]]...)
			begin := len(out)
			out = p.found.ExpandString(out, p.mask, text, m)
			switch {
			case m[1] <= at:
				moved = len(out) + at - m[1]
			case m[0] < at:
				moved = begin
			}
			from = m[1]
		}
		if from > 0 {
			text, at = string(append(out, text[from:]...)), moved
		}
	}
	return text, at
}
