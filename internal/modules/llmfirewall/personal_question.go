package llmfirewall

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// Names, street addresses and dates of birth have no form that a pattern could
// know, so the connected model is asked which pieces of a text are some. Its
// answer only points at pieces: one counts when it stands in the text and has
// the shape of its kind. Here only the places are kept, never the pieces.

const (
	personalParts  = 4   // of one text, each is one question
	personalPlaces = 200 // in one text
	pieceMost      = 120 // bytes
)

// personalKinds are the kinds in the order of aiengine.PersonalKinds.
var personalKinds = []core.SensitiveKind{
	{Name: aiengine.PersonName, Mask: "NAME"},
	{Name: aiengine.StreetAddress, Mask: "ADDRESS"},
	{Name: aiengine.BirthDate, Mask: "BIRTHDATE"},
}

func personalKind(name string) *core.SensitiveKind {
	for i := range personalKinds {
		if personalKinds[i].Name == name {
			return &personalKinds[i]
		}
	}
	return nil
}

func (q *questionSettings) readPersonal(b block) (err error) {
	if q.personal, err = b.flag("personal"); err != nil {
		return err
	}
	q.personalActions = map[string]string{}
	for _, kind := range aiengine.PersonalKinds {
		q.personalActions[kind] = actionObserve
	}
	raw, set := b.values["personal_actions"]
	if !set {
		return nil
	}
	if !q.personal {
		return errors.New("model_questions.personal_actions needs model_questions.personal: true")
	}
	actions, err := settingsBlock("model_questions.personal_actions", raw, aiengine.PersonalKinds...)
	if err != nil {
		return err
	}
	for kind := range actions.values {
		if q.personalActions[kind], err = actions.oneOf(kind, "", actionOff, actionObserve, actionMask, actionBlock); err != nil {
			return err
		}
	}
	return nil
}

// personalWaits is true when a text waits for the answer, to be changed or refused.
func (q questionSettings) personalWaits() bool {
	for _, action := range q.personalActions {
		if q.personal && (action == actionMask || action == actionBlock) {
			return true
		}
	}
	return false
}

// personalQuestions asks about a text in parts. whole is false when it is too
// long for that.
func (f *Firewall) personalQuestions(text string) (questions []modelQuestion, whole bool) {
	parts := cutPassages(strings.ToValidUTF8(text[:min(len(text), (personalParts+1)*aiengine.MessageReviewLetters)], " "), aiengine.MessageReviewLetters)
	whole = len(parts) <= personalParts
	for i, part := range parts[:min(len(parts), personalParts)] {
		questions = append(questions, modelQuestion{
			key: hashOf("personal", text, strconv.Itoa(i)),
			ask: func(r *aiengine.MessageReviewer) (string, string) {
				pieces, reason := r.Personal(f.ctx, maskButDates(part, aiengine.MessageReviewLetters))
				return placesText(f.locate(text, pieces)), reason
			},
			places:   placesIn,
			findings: f.personalFindings,
			tell:     f.tellPersonal,
		})
	}
	return questions, whole
}

func (f *Firewall) personalFindings(answer string) (result []Finding) {
	counts := kindsIn(answer)
	for _, kind := range aiengine.PersonalKinds {
		if counts[kind] > 0 {
			result = append(result, Finding{Group: groupPersonal, Rule: kind, Action: f.chat.questions.personalActions[kind], severity: core.SeverityLow, exact: true})
		}
	}
	return result
}

// tellPersonal raises one alert an hour for the same kinds from the same person.
func (f *Firewall) tellPersonal(event *core.SecurityEvent, answer string, refused bool) {
	counts := kindsIn(answer)
	var kinds, masked []string
	for _, kind := range aiengine.PersonalKinds {
		if counts[kind] > 0 {
			kinds = append(kinds, kind)
			if f.chat.questions.personalActions[kind] == actionMask {
				masked = append(masked, kind)
			}
		}
	}
	if len(kinds) == 0 || !f.firstTime(toldMemory, "personal", strings.Join(kinds, " "), fmt.Sprint(refused), directionOf(event), sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
		return
	}
	text := map[string]string{"prompt": "A prompt", "answer": "An answer"}[directionOf(event)] + " seems to hold personal data: " + strings.Join(kinds, ", ") + "."
	if len(masked) > 0 && !refused {
		text += " Your settings mask " + strings.Join(masked, ", ") + ". That works when the model answers before the chat goes on."
	}
	f.raiseModelAnswer(event, "llm_personal_data_suspected", "Personal Data in a Chat Suspected", text, refused, map[string]any{"kinds": kinds, "counts": counts})
}

// ── Places ──────────────────────────────────────────────────────────────────

// locate finds the pieces in the text. What does not stand there, or cannot be
// of its kind, is left out.
func (f *Firewall) locate(text string, pieces []aiengine.PersonalPiece) (found []core.SensitiveMatch) {
	done := map[string]bool{}
	slices.SortStableFunc(pieces, func(a, b aiengine.PersonalPiece) int { return len(b.Text) - len(a.Text) }) // "Ann Meyer" before "Ann"
	for _, piece := range pieces {
		kind, value := personalKind(piece.Kind), strings.Trim(strings.TrimSpace(piece.Text), ",;:.!?\"")
		if kind == nil || done[value] || f.chat.questions.personalActions[kind.Name] == actionOff || !canBe(kind.Name, value) || f.chat.sensitive.allowed[sameValue(kind.Mask, value)] {
			continue
		}
		done[value] = true
		found = addPlaces(found, text, value, kind)
	}
	return found
}

// addPlaces adds every place of a value that does not lie in another one.
func addPlaces(found []core.SensitiveMatch, text, value string, kind *core.SensitiveKind) []core.SensitiveMatch {
	words := strings.Fields(value)
	if len(words) == 0 {
		return found
	}
	for i, word := range words {
		words[i] = regexp.QuoteMeta(word)
	}
	pattern, err := regexp.Compile(strings.Join(words, `\s+`)) // an address can stand in two lines
	if err != nil {
		return found
	}
	for _, at := range pattern.FindAllStringIndex(text, personalPlaces) {
		if len(found) >= personalPlaces {
			break
		}
		if insideWord(text, at[0], at[1]) || slices.ContainsFunc(found, func(m core.SensitiveMatch) bool { return m.Begin < at[1] && at[0] < m.End }) {
			continue
		}
		found = append(found, core.SensitiveMatch{Kind: kind, Begin: at[0], End: at[1]})
	}
	return found
}

// canBe looks at the shape of a piece.
func canBe(kind, value string) bool {
	letters, digits := 0, 0
	for _, r := range value {
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.IsDigit(r):
			digits++
		}
	}
	if len(value) > pieceMost || strings.ContainsAny(value, "[]<>{}") { // also a placeholder
		return false
	}
	switch kind {
	case aiengine.PersonName:
		return letters >= 2 && digits == 0
	case aiengine.StreetAddress: // a place without a number is no address of somebody
		return letters >= 3 && digits >= 1
	}
	return digits >= 3
}

// insideWord is true when a place begins or ends in the middle of a word.
func insideWord(text string, begin, end int) bool {
	joined := func(a, b rune) bool {
		word := func(r rune) bool { return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsDigit(r) }
		return word(a) && word(b)
	}
	before, _ := utf8.DecodeLastRuneInString(text[:begin])
	first, _ := utf8.DecodeRuneInString(text[begin:])
	last, _ := utf8.DecodeLastRuneInString(text[:end])
	after, _ := utf8.DecodeRuneInString(text[end:])
	return joined(before, first) || joined(last, after)
}

// placesText writes places as a text without the pieces, such as
// "person_name 4 13".
func placesText(found []core.SensitiveMatch) string {
	lines := make([]string, 0, len(found))
	for _, m := range found {
		lines = append(lines, fmt.Sprintf("%s %d %d", m.Kind.Name, m.Begin, m.End))
	}
	return strings.Join(lines, "\n")
}

func placesIn(answer string) (found []core.SensitiveMatch) {
	for line := range strings.Lines(answer) {
		words := strings.Fields(line)
		if len(words) != 3 {
			continue
		}
		begin, _ := strconv.Atoi(words[1])
		end, _ := strconv.Atoi(words[2])
		if kind := personalKind(words[0]); kind != nil {
			found = append(found, core.SensitiveMatch{Kind: kind, Begin: begin, End: end})
		}
	}
	return found
}

func kindsIn(answer string) map[string]int {
	counts := map[string]int{}
	for _, m := range placesIn(answer) {
		counts[m.Kind.Name]++
	}
	return counts
}

// ── Masking ─────────────────────────────────────────────────────────────────

// maskPersonal puts placeholders in place of the pieces. A value that was found
// in one message is also masked in the others, such as an answer before it that
// repeated the name.
func (f *Firewall) maskPersonal(r CheckRequest, reply *CheckReply, places map[int][]core.SensitiveMatch) {
	type value struct {
		text string
		kind *core.SensitiveKind
	}
	var values []value
	for at, list := range places {
		for _, m := range list {
			if f.chat.questions.personalActions[m.Kind.Name] == actionMask {
				values = append(values, value{r.Messages[at].Text[m.Begin:m.End], m.Kind})
			}
		}
	}
	if len(values) == 0 || len(reply.found) != len(r.Messages) {
		return
	}
	slices.SortFunc(values, func(a, b value) int { // "Ann Meyer" goes before "Ann"
		if len(a.text) != len(b.text) {
			return len(b.text) - len(a.text)
		}
		return strings.Compare(a.text, b.text)
	})
	values = slices.Compact(values)
	values = values[:min(len(values), personalPlaces)]
	found := make([][]core.SensitiveMatch, len(r.Messages))
	for i, m := range r.Messages {
		found[i] = slices.Clone(reply.found[i])
		if m.Fixed || r.isSource(m) {
			continue
		}
		for _, v := range values {
			if strings.Contains(m.Text, strings.Fields(v.text)[0]) {
				found[i] = addPlaces(found[i], m.Text, v.text, v.kind)
			}
		}
		slices.SortFunc(found[i], func(a, b core.SensitiveMatch) int { return a.Begin - b.Begin })
	}
	reply.Texts, reply.Restorable, reply.Held = f.rewrite(r, found, reply.cuts)
}

var writtenDate = regexp.MustCompile(`\b(?:(\d{1,2})[./-](\d{1,2})[./-](?:19|20)?\d{2}|(?:19|20)\d{2}[./-](\d{1,2})[./-](\d{1,2}))\b`)

// maskButDates masks what the other questions mask, and leaves dates as they
// are: a date of birth can look like a long number.
func maskButDates(text string, most int) string {
	var b strings.Builder
	from := 0
	mask := func(part string) {
		part, _ = maskAround(part, "")
		b.WriteString(part)
	}
	for _, at := range writtenDate.FindAllStringSubmatchIndex(text, -1) {
		one, two := at[2:6], at[6:10]
		if one[0] < 0 {
			one = two
		}
		first, _ := strconv.Atoi(text[one[0]:one[1]])
		second, _ := strconv.Atoi(text[one[2]:one[3]])
		if first == 0 || second == 0 || first > 31 || second > 31 || min(first, second) > 12 || besideNumber(text, at[0], at[1]) {
			continue // a part of a longer number
		}
		mask(text[from:at[0]])
		b.WriteString(text[at[0]:at[1]])
		from = at[1]
	}
	mask(text[from:])
	return strings.ToValidUTF8(b.String()[:min(b.Len(), most)], "")
}

func besideNumber(text string, begin, end int) bool {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	before, after := strings.TrimRight(text[:begin], " .-/()"), strings.TrimLeft(text[end:], " .-/()")
	return before != "" && len(text[:begin])-len(before) < 3 && digit(before[len(before)-1]) || after != "" && len(text[end:])-len(after) < 3 && digit(after[0])
}
