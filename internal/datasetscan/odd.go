package datasetscan

import (
	"cmp"
	"fmt"
	"hash/maphash"
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// oddLimits keep the comparison of every text with every other one small: at
// most 20,000 texts with 256 words add about 150 MB.
type oddLimits struct {
	texts, words int
	time         time.Duration
}

const (
	closest     = 10   // texts that are asked about the label of one
	nearlyAll   = 9    // of them have to agree
	oddMinTexts = 200  // with fewer, nothing is usual
	oddMinLabel = 20   // with fewer rows, a label cannot win
	oddGuess    = 0.25 // closest texts that are wrong more often say nothing about labels
)

// Odd are labels that do not fit the closest texts.
type Odd struct {
	Compared int   `json:"compared"`
	Of       int64 `json:"of"`
	Usable   bool  `json:"usable"` // false when the texts say nothing about the labels
	Found
}

// sampled is a text of the sample: its words as numbers, in the order of their
// first use, and how often each one is there.
type sampled struct {
	line  int64
	label uint16
	words []uint64
	times []uint16
}

type oddTexts struct {
	limits oddLimits
	texts  []sampled
	seen   int64
	rand   *rand.Rand
	joined int64 // texts in a script without spaces
}

func newOddTexts(limits oddLimits) *oddTexts {
	return &oddTexts{limits: limits, rand: rand.New(rand.NewPCG(1, 2))} // #nosec G404 -- a fixed sample, so that the same file gives the same hints
}

// add keeps the text, or puts it in the place of another one, so that in the
// end each text of a large file had the same chance.
func (o *oddTexts) add(seed maphash.Seed, text string, line int64, label uint16) {
	if withoutSpaces(text) {
		o.joined++
		return
	}
	o.seen++
	at := int64(len(o.texts))
	if len(o.texts) >= o.limits.texts {
		if at = o.rand.Int64N(o.seen); at >= int64(len(o.texts)) {
			return
		}
	} else {
		o.texts = append(o.texts, sampled{})
	}
	one := sampled{line: line, label: label}
	places := map[uint64]int{}
	for word := range strings.FieldsFuncSeq(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) }) {
		h := maphash.String(seed, word)
		if i, ok := places[h]; ok {
			one.times[i] = min(one.times[i], math.MaxUint16-1) + 1
		} else if len(one.words) < o.limits.words {
			places[h] = len(one.words)
			one.words, one.times = append(one.words, h), append(one.times, 1)
		}
	}
	one.words, one.times = slices.Clip(one.words), slices.Clip(one.times)
	o.texts[at] = one
}

// withoutSpaces is true when a good part of the text is in a script that does
// not put spaces between words.
func withoutSpaces(text string) bool {
	letters, joined := 0, 0
	for _, r := range text {
		if r < 0x0E00 {
			if unicode.IsLetter(r) {
				letters++
			}
		} else if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar, unicode.Tibetan) {
			joined++
		} else if unicode.IsLetter(r) {
			letters++
		}
	}
	return joined > letters/4
}

type weighed struct {
	word  uint32
	value float32
}

type neighbour struct {
	text  uint32
	value float32 // likeness from 0 to 1
}

// weigh turns the words into numbers by how rare they are (TF-IDF). Words in
// more than a quarter of the texts tell nothing and would take most of the time.
func (o *oddTexts) weigh() (texts [][]weighed, index [][]neighbour) {
	ids, in := map[uint64]uint32{}, []int{}
	for _, t := range o.texts {
		for _, w := range t.words {
			id, ok := ids[w]
			if !ok {
				id = uint32(len(in)) // #nosec G115 -- texts and words have limits
				ids[w], in = id, append(in, 0)
			}
			in[id]++
		}
	}
	n := len(o.texts)
	texts, index = make([][]weighed, n), make([][]neighbour, len(in))
	for i, t := range o.texts {
		sum := 0.0
		one := make([]weighed, 0, len(t.words))
		for j, w := range t.words {
			id := ids[w]
			if in[id] > n/4 {
				continue
			}
			v := (1 + math.Log(float64(t.times[j]))) * math.Log(float64(n+1)/(float64(in[id])+0.5))
			sum += v * v
			one = append(one, weighed{id, float32(v)})
		}
		length := float32(math.Sqrt(sum))
		for j := range one {
			one[j].value /= length
			if id := one[j].word; in[id] > 1 {
				index[id] = append(index[id], neighbour{uint32(i), one[j].value}) // #nosec G115 -- the sample has a limit
			}
		}
		texts[i] = one
	}
	return texts, index
}

// neighbours gives the closest texts of each one, closest first. done is false
// for texts that were not reached in time.
func (o *oddTexts) neighbours() (near [][]neighbour, done []bool) {
	until := time.Now().Add(o.limits.time)
	texts, index := o.weigh()
	n := len(texts)
	near, done = make([][]neighbour, n), make([]bool, n)
	order := o.rand.Perm(n) // what is not reached is then not the end of the file
	var next atomic.Int64
	var wait sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), 8) {
		wait.Go(func() {
			like := make([]float32, n)
			var touched []uint32
			for at := next.Add(1) - 1; at < int64(n) && time.Now().Before(until); at = next.Add(1) - 1 {
				i := order[at]
				touched = touched[:0]
				for _, w := range texts[i] {
					for _, other := range index[w.word] {
						if like[other.text] == 0 {
							touched = append(touched, other.text)
						}
						like[other.text] += w.value * other.value
					}
				}
				best := make([]neighbour, 0, closest+1)
				for _, t := range touched {
					v := like[t]
					like[t] = 0
					if int(t) == i || len(best) == closest && v <= best[closest-1].value {
						continue
					}
					place, _ := slices.BinarySearchFunc(best, v, func(a neighbour, v float32) int { return cmp.Compare(v, a.value) })
					best = slices.Insert(best, place, neighbour{t, v})
					best = best[:min(len(best), closest)]
				}
				near[i], done[i] = best, true
			}
		})
	}
	wait.Wait()
	return near, done
}

// findOdd lists rows whose closest texts nearly all have one other label. Texts
// far from all others are not named: tests/real/dataset_odd.py says why.
func (s *scanner) findOdd() {
	o := s.odd
	if o == nil {
		return
	}
	out := &Odd{Of: o.seen + o.joined, Found: Found{Examples: []Example{}}}
	s.out.Odd = out
	left := func(format string, args ...any) {
		s.out.NotChecked = append(s.out.NotChecked, "odd labels: "+fmt.Sprintf(format, args...))
	}
	if s.out.LabelColumn == "" || s.tooMany {
		left("there are no labels to compare")
		return
	}
	if o.joined > 0 {
		left("%d texts are in a script without spaces between words and were not compared", o.joined)
	}
	rows := make([]int, len(s.names))
	for _, t := range o.texts {
		rows[t.label]++
	}
	small, used := 0, 0
	for _, n := range rows[1:] {
		if n >= oddMinLabel {
			used++
		} else if n > 0 {
			small++
		}
	}
	if used < 2 || len(o.texts) < oddMinTexts {
		left("at least %d different texts are needed, and %d with each of two labels", oddMinTexts, oddMinLabel)
		return
	}
	if small > 0 {
		left("%d labels have fewer than %d texts, so their rows were not judged", small, oddMinLabel)
	}
	if o.seen > int64(len(o.texts)) {
		left("this is a sample. %d of %d different texts were compared", len(o.texts), o.seen)
	}
	near, done := o.neighbours()
	type hint struct {
		line  int64
		clear float64
		what  string
	}
	var hints []hint
	asked, wrong := 0, 0
	for i, list := range near {
		if !done[i] {
			continue
		}
		out.Compared++
		own := o.texts[i].label
		if len(list) < closest || own == 0 || rows[own] < oddMinLabel {
			continue
		}
		like, many := make([]float64, len(s.names)), make([]int, len(s.names))
		for _, n := range list {
			label := o.texts[n.text].label
			like[label] += float64(n.value)
			many[label]++
		}
		best := own
		for label, v := range like {
			if v > like[best] {
				best = uint16(label) // #nosec G115 -- the number of labels has a limit
			}
		}
		if asked++; best == own {
			continue
		}
		if wrong++; best != 0 && many[best] >= nearlyAll {
			first := slices.IndexFunc(list, func(n neighbour) bool { return o.texts[n.text].label == best })
			hints = append(hints, hint{o.texts[i].line, like[best] - like[own], fmt.Sprintf("label %q, but %d of the %d closest texts have %q, such as line %d",
				s.name(own), many[best], closest, s.name(best), o.texts[list[first].text].line)})
		}
	}
	if out.Compared < len(o.texts) {
		left("the time was over after %d of %d texts", out.Compared, len(o.texts))
	}
	if float64(wrong) > oddGuess*float64(asked) {
		left("in this file, close texts often have different labels (%d of %d), so they say nothing about a wrong one", wrong, asked)
		return
	}
	out.Usable = asked > 0
	slices.SortFunc(hints, func(a, b hint) int { return cmp.Or(cmp.Compare(b.clear, a.clear), cmp.Compare(a.line, b.line)) })
	for _, h := range hints {
		s.found(&out.Found, h.line, "%s", h.what)
	}
}
