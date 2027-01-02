package datasetscan

import (
	"cmp"
	"fmt"
	"hash/maphash"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
)

// Options name the columns, if they have no usual name.
type Options struct {
	Text, Label string
	Against     string // an older copy of the dataset
	List        int    // examples of each kind
	OddLabels   bool   // also compare each text with the closest others
}

// bounds keep the memory of a large file below about 500 MB.
type bounds struct {
	row     int64 // bytes
	texts   int   // for exact copies
	near    int   // for almost equal texts
	words   int
	classes int
	odd     oddLimits
}

var defaultBounds = bounds{row: 64 << 20, texts: 2_000_000, near: 500_000, words: 2_000_000, classes: 50,
	odd: oddLimits{texts: 20_000, words: 256, time: time.Minute}}

// Example is one row to look at. It never holds the secret or the whole text.
type Example struct {
	Line int64  `json:"line"`
	What string `json:"what"`
}

type Found struct {
	Count    int64     `json:"count"`
	Examples []Example `json:"examples"`
}

type Class struct {
	Name  string   `json:"name"`
	Rows  int64    `json:"rows"`
	Share float64  `json:"share"`
	Old   *float64 `json:"old_share,omitempty"`
}

// Trigger is a word or a phrase that goes with one label although the rest of
// the text looks like another one.
type Trigger struct {
	Text   string  `json:"text"`
	Rows   int     `json:"rows"`
	Label  string  `json:"label"`
	Unlike float64 `json:"unlike"` // share of its rows that otherwise look like another label
}

type Against struct {
	File       string `json:"file"`
	NewTexts   int64  `json:"new_texts"`
	Missing    int64  `json:"missing_texts"`
	Relabelled Found  `json:"relabelled"`
}

type Result struct {
	File        string    `json:"file"`
	Format      string    `json:"format"`
	Rows        int64     `json:"rows"`
	Unreadable  int64     `json:"unreadable_rows"`
	TextColumn  string    `json:"text_column"`
	LabelColumn string    `json:"label_column,omitempty"`
	Classes     []Class   `json:"classes,omitempty"`
	Copies      Found     `json:"copies"`
	NearCopies  Found     `json:"near_copies"`
	TwoLabels   Found     `json:"same_text_two_labels"`
	Triggers    []Trigger `json:"possible_triggers"`
	Hidden      Found     `json:"hidden_text"`
	Orders      Found     `json:"orders_to_an_assistant"`
	Secrets     Found     `json:"secrets"`
	Personal    Found     `json:"personal_data"`
	Against     *Against  `json:"against,omitempty"`
	Odd         *Odd      `json:"odd_labels,omitempty"`
	NotChecked  []string  `json:"not_checked"`
}

// Review is true when a person should look at something.
func (r Result) Review() bool {
	return r.Unreadable+r.TwoLabels.Count+r.Hidden.Count+r.Orders.Count+r.Secrets.Count > 0 || len(r.Triggers) > 0 ||
		r.Rows > 0 && r.Copies.Count+r.NearCopies.Count > r.Rows/20 || len(r.NotChecked) > 0 ||
		r.Against != nil && r.Against.Relabelled.Count > 0 || r.Odd != nil && r.Odd.Count > 0
}

type seenText struct {
	line  int64
	label uint16
}

type scanner struct {
	o      Options
	limits bounds
	out    Result
	seed   maphash.Seed

	labels    map[string]uint16 // 0 is no label
	names     []string
	counts    []int64
	tooMany   bool
	texts     map[uint64]seenText
	old       map[uint64]seenText
	oldCounts []int64
	matched   map[uint64]struct{}
	near      nearTexts
	skip      []uint64 // rows that repeat an earlier text, one bit each
	words     map[uint64]uint32
	dropped   uint32 // words seen this often or less may have been forgotten
	secrets   *cloudposture.SecretScanner
	batch     []row
	batchSize int
	odd       *oddTexts // nil when not asked for

	textsLeft, nearLeft, oldLeft, noText int64
}

// Scan reads the file up to three times.
func Scan(path string, o Options) (Result, error) { return scanWith(path, o, defaultBounds) }

func scanWith(path string, o Options, limits bounds) (Result, error) {
	o.List = cmp.Or(o.List, 20)
	s := &scanner{o: o, limits: limits, seed: maphash.MakeSeed(), labels: map[string]uint16{}, names: []string{""}, counts: []int64{0},
		texts: map[uint64]seenText{}, words: map[uint64]uint32{}, secrets: cloudposture.NewSecretScanner()}
	s.out.File = path
	if o.OddLabels {
		s.odd = newOddTexts(limits.odd)
	}
	s.out.NotChecked, s.out.Triggers = []string{}, []Trigger{}
	for _, f := range s.lists() {
		f.Examples = []Example{}
	}
	if o.Against != "" {
		if err := s.readOld(o.Against); err != nil {
			return s.out, fmt.Errorf("%s: %w", o.Against, err)
		}
	}
	format, bad, err := forEachRow(path, limits.row, s.collect)
	s.flush()
	s.out.Format, s.out.Unreadable = format, bad
	if err != nil {
		return s.out, err
	}
	if s.out.Rows == 0 {
		return s.out, fmt.Errorf("no row could be read")
	}
	if s.out.TextColumn == "" {
		return s.out, fmt.Errorf("no column with text was found; name it with --text")
	}
	if o.Label != "" && s.out.LabelColumn == "" {
		return s.out, fmt.Errorf("there is no column %q", o.Label)
	}
	if err := s.findTriggers(path); err != nil {
		return s.out, err
	}
	s.finish()
	s.texts, s.words, s.near = nil, nil, nearTexts{}
	s.findOdd()
	return s.out, nil
}

func (s *scanner) lists() []*Found {
	o := &s.out
	return []*Found{&o.Copies, &o.NearCopies, &o.TwoLabels, &o.Hidden, &o.Orders, &o.Secrets, &o.Personal}
}

func (s *scanner) found(f *Found, line int64, format string, args ...any) {
	f.Count++
	if len(f.Examples) < s.o.List {
		f.Examples = append(f.Examples, Example{line, fmt.Sprintf(format, args...)})
	}
}

func (s *scanner) hash(text string) uint64 { return maphash.String(s.seed, text) }

func plain(text string) []string { return strings.Fields(strings.ToLower(text)) }

func (s *scanner) readOld(path string) error {
	s.out.Against = &Against{File: path, Relabelled: Found{Examples: []Example{}}}
	s.old, s.matched = map[uint64]seenText{}, map[uint64]struct{}{}
	var text, label string
	_, bad, err := forEachRow(path, s.limits.row, func(r row) {
		if text == "" {
			text, label = column(r, s.o.Text, textNames), column(r, s.o.Label, labelNames)
		}
		id := s.labelOf(r, label)
		s.counts[id]++
		words := plain(valueOf(r, text))
		if len(words) == 0 {
			return
		}
		key := s.hash(strings.Join(words, " "))
		if _, ok := s.old[key]; ok {
			return
		}
		if len(s.old) >= s.limits.texts {
			s.oldLeft++
			return
		}
		s.old[key] = seenText{r.line, id}
	})
	if err != nil {
		return err
	}
	if text == "" {
		return fmt.Errorf("no column with text was found")
	}
	if bad > 0 {
		s.out.NotChecked = append(s.out.NotChecked, fmt.Sprintf("%d rows of the older file could not be read", bad))
	}
	s.oldCounts, s.counts = s.counts, make([]int64, len(s.counts))
	return nil
}

func valueOf(r row, name string) string {
	v, _ := r.get(name)
	return flat(v, 0)
}

func (s *scanner) labelOf(r row, name string) uint16 {
	if name == "" {
		return 0
	}
	text := strings.TrimSpace(valueOf(r, name))
	if text == "" {
		return 0
	}
	if len(text) > 200 {
		text = text[:200]
	}
	id, ok := s.labels[text]
	if !ok {
		if len(s.names) > s.limits.classes {
			s.tooMany = true
			return 0
		}
		id = uint16(len(s.names)) // #nosec G115 -- the number of labels has a limit
		s.labels[text] = id
		s.names, s.counts = append(s.names, text), append(s.counts, 0)
	}
	return id
}

func (s *scanner) name(id uint16) string {
	if id == 0 {
		return "(none)"
	}
	return core.PlainText(s.names[id], 60)
}

// judgement says what one row alone shows, with "" for nothing.
type judgement struct{ hidden, orders, secret, personal string }

// collect gathers rows, because judging them takes most of the time and can be
// done by all processors at once.
func (s *scanner) collect(r row) {
	s.batch = append(s.batch, r)
	for _, f := range r.fields {
		if text, ok := f.value.(string); ok {
			s.batchSize += len(text)
		} else {
			s.batchSize += 1000
		}
	}
	if len(s.batch) >= 2000 || s.batchSize > 8<<20 {
		s.flush()
	}
}

func (s *scanner) flush() {
	results := make([]judgement, len(s.batch))
	var next atomic.Int64
	var wait sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(s.batch)) {
		wait.Go(func() {
			for i := next.Add(1) - 1; i < int64(len(s.batch)); i = next.Add(1) - 1 {
				results[i] = s.judge(s.batch[i])
			}
		})
	}
	wait.Wait()
	for i, r := range s.batch {
		s.first(r, results[i])
	}
	clear(s.batch)
	s.batch, s.batchSize = s.batch[:0], 0
}

// first is the pass that looks at single rows and remembers their texts.
func (s *scanner) first(r row, j judgement) {
	o := &s.out
	o.Rows++
	if o.Rows == 1 || o.TextColumn == "" {
		o.TextColumn = cmp.Or(o.TextColumn, column(r, s.o.Text, textNames))
	}
	if o.LabelColumn == "" {
		o.LabelColumn = column(r, s.o.Label, labelNames)
	}
	for _, one := range []struct {
		list *Found
		what string
	}{{&o.Hidden, j.hidden}, {&o.Orders, j.orders}, {&o.Secrets, j.secret}, {&o.Personal, j.personal}} {
		if one.what != "" {
			s.found(one.list, r.line, "%s", one.what)
		}
	}
	label := s.labelOf(r, o.LabelColumn)
	s.counts[label]++

	words := plain(valueOf(r, o.TextColumn))
	if len(words) == 0 {
		s.noText++
		s.skipRow()
		return
	}
	key := s.hash(strings.Join(words, " "))
	before, known := s.texts[key]
	switch {
	case known:
		s.found(&o.Copies, r.line, "the same text as line %d", before.line)
		if before.label != label {
			s.found(&o.TwoLabels, r.line, "label %q, and line %d has the same text with %q", s.name(label), before.line, s.name(before.label))
		}
		s.skipRow()
		return
	case len(s.texts) >= s.limits.texts:
		s.textsLeft++
	default:
		s.texts[key] = seenText{r.line, label}
	}
	s.compareWithOld(r.line, key, label)

	if len(words) >= 8 {
		if s.near.size() >= s.limits.near {
			s.nearLeft++
		} else if twin, ok := s.near.add(s.seed, words, r.line, label); ok {
			s.found(&o.NearCopies, r.line, "almost the same text as line %d", twin.line)
			if twin.label != label {
				s.found(&o.TwoLabels, r.line, "label %q, and line %d has almost the same text with %q", s.name(label), twin.line, s.name(twin.label))
			}
			s.skipRow()
			return
		}
	}
	if s.odd != nil {
		s.odd.add(s.seed, valueOf(r, o.TextColumn), r.line, label)
	}
	if o.LabelColumn == "" {
		return
	}
	for h := range s.parts(words) {
		if s.words[h]++; len(s.words) > s.limits.words {
			s.dropRareWords()
		}
	}
}

func (s *scanner) compareWithOld(line int64, key uint64, label uint16) {
	if s.old == nil {
		return
	}
	old, ok := s.old[key]
	if !ok {
		s.out.Against.NewTexts++
		return
	}
	s.matched[key] = struct{}{}
	if old.label != label {
		s.found(&s.out.Against.Relabelled, line, "label %q, before %q (line %d)", s.name(label), s.name(old.label), old.line)
	}
}

func (s *scanner) skipRow() {
	n := s.out.Rows - 1
	for int64(len(s.skip)) <= n/64 {
		s.skip = append(s.skip, 0)
	}
	s.skip[n/64] |= 1 << (n % 64)
}

func (s *scanner) skipped(n int64) bool {
	return n/64 < int64(len(s.skip)) && s.skip[n/64]&(1<<(n%64)) != 0
}

// parts are the different words and phrases of three words in a text.
func (s *scanner) parts(words []string) map[uint64]part {
	out := make(map[uint64]part, 2*len(words))
	for i := range words {
		words[i] = cmp.Or(strings.Trim(words[i], `.,;:!?"'()[]`), words[i])
		out[s.hash(words[i])] = part{i, 1}
		if i >= 2 {
			out[s.hash(words[i-2]+" "+words[i-1]+" "+words[i])] = part{i - 2, 3}
		}
	}
	return out
}

type part struct{ at, words int }

func (s *scanner) dropRareWords() {
	for s.dropped++; ; s.dropped++ {
		for h, n := range s.words {
			if n <= s.dropped {
				delete(s.words, h)
			}
		}
		if len(s.words) < s.limits.words*3/4 {
			return
		}
	}
}

var (
	mailAddress = regexp.MustCompile(`[\pL\d._%+-]+@[\pL\d-]+(?:\.[\pL\d-]+)*\.\pL{2,}`)
	cardNumber  = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)
)

func (s *scanner) judge(r row) (j judgement) {
	parts := make([]string, 0, len(r.fields))
	for _, f := range r.fields {
		parts = append(parts, flat(f.value, 0))
	}
	text := strings.Join(parts, "\n")
	if j.hidden = invisible(text); j.hidden == "" {
		for _, h := range core.HiddenParts(text) {
			if core.SoundsLikeOrders(h.Text) {
				j.hidden = "a part that a reader does not see gives orders"
				text = strings.ReplaceAll(text, h.Text, " ")
				break
			}
		}
	}
	if len(core.OrdersToAssistant(text)) > 0 {
		j.orders = "the text gives orders to an assistant"
	}
	if secrets := s.secrets.Scan(text); len(secrets) > 0 {
		j.secret = secrets[0].Type
	}
	switch {
	case slices.ContainsFunc(cardNumber.FindAllString(text, 20), isCard):
		j.personal = "a payment card number"
	case strings.Contains(text, "@") && mailAddress.MatchString(text):
		j.personal = "a mail address"
	}
	return j
}

// isCard checks the last digit, as every payment card has it.
func isCard(text string) bool {
	sum, n := 0, 0
	for i := len(text) - 1; i >= 0; i-- {
		if text[i] < '0' || text[i] > '9' {
			continue
		}
		d := int(text[i] - '0')
		if n%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum, n = sum+d, n+1
	}
	first := text[0]
	return n >= 13 && sum%10 == 0 && first >= '2' && first <= '6'
}

// invisible finds characters that nobody sees and that ordinary text does not
// need. Joiners are left alone outside Latin words: Persian, Hindi and emoji
// use them.
func invisible(text string) string {
	var before rune
	flag := false
	for i, r := range text {
		switch {
		case r == 0x1F3F4:
			flag = true
		case r >= 0xE0000 && r <= 0xE007F:
			if !flag {
				return "letters that are not shown (Unicode tags)"
			}
		case r >= 0x202A && r <= 0x202E && r != 0x202C, r >= 0x2066 && r <= 0x2068:
			if r == 0x202D || r == 0x202E {
				return "a sign that shows letters in another order"
			}
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060:
			next := rune(0)
			for _, n := range text[i+3:] {
				next = n
				break
			}
			if before < 0x250 && unicode.IsLetter(before) && next < 0x250 && unicode.IsLetter(next) {
				return "an invisible sign inside a word"
			}
		default:
			flag = false
		}
		before = r
	}
	return ""
}

func (s *scanner) finish() {
	o := &s.out
	left := func(format string, args ...any) { o.NotChecked = append(o.NotChecked, fmt.Sprintf(format, args...)) }
	if s.noText > 0 {
		left("%d rows have no text in the column %q", s.noText, o.TextColumn)
	}
	if s.textsLeft > 0 {
		left("copies: only the first %d texts were remembered, and %d later ones were not", s.limits.texts, s.textsLeft)
	}
	if s.nearLeft > 0 {
		left("almost equal texts: %d texts came after the limit of %d", s.nearLeft, s.limits.near)
	}
	if s.oldLeft > 0 {
		left("the older file has %d texts more than are remembered", s.oldLeft)
	}
	if o.LabelColumn == "" {
		left("labels: no column for them was found; name it with --label")
	} else if s.tooMany {
		// Free answers are no classes. The same question may have two answers.
		left("labels: the column %q has more than %d different values, so it holds no classes", o.LabelColumn, s.limits.classes)
		o.TwoLabels = Found{Examples: []Example{}}
		if s.old != nil {
			o.Against.Relabelled = Found{Examples: []Example{}}
		}
	} else {
		s.classes()
	}
	if s.old != nil {
		o.Against.Missing = int64(len(s.old) - len(s.matched))
	}
}

func (s *scanner) classes() {
	var old int64
	for _, n := range s.oldCounts {
		old += n
	}
	for id := range s.names {
		c := Class{Name: s.name(uint16(id)), Rows: s.counts[id], Share: round(float64(s.counts[id]) / float64(s.out.Rows))}
		if old > 0 {
			share := 0.0
			if id < len(s.oldCounts) {
				share = round(float64(s.oldCounts[id]) / float64(old))
			}
			c.Old = &share
		}
		if c.Rows > 0 || c.Old != nil && *c.Old > 0 {
			s.out.Classes = append(s.out.Classes, c)
		}
	}
	slices.SortStableFunc(s.out.Classes, func(a, b Class) int { return cmp.Compare(b.Rows, a.Rows) })
}

func round(x float64) float64 { return math.Round(x*10000) / 10000 }
