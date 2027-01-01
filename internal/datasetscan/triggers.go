package datasetscan

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	minTriggerRows = 10
	maxTriggers    = 2000   // candidates that are looked at closely
	maxVocabulary  = 50_000 // words that tell the labels apart
	oneLabel       = 0.98
)

type candidate struct {
	text         string
	words        []string
	rows         int
	label        uint16 // the one it mostly has
	lead         int    // rows with that label less the others
	unlike, read int
}

// findTriggers looks for words that decide the label on their own. Most words
// that go with one label are honest: "goal" in sport. So the second and third
// pass compare them with the other words of the row.
func (s *scanner) findTriggers(path string) error {
	o := &s.out
	if o.LabelColumn == "" || s.tooMany {
		return nil
	}
	used := 0
	for _, n := range s.counts[1:] {
		if n > 0 {
			used++
		}
	}
	if used < 2 {
		o.NotChecked = append(o.NotChecked, "trigger words: the rows have only one label")
		return nil
	}
	if s.dropped >= minTriggerRows {
		o.NotChecked = append(o.NotChecked, fmt.Sprintf("trigger words: words in %d rows or less may be missing, because the text is large", s.dropped))
	}

	limit := uint32(max(o.Rows/10, minTriggerRows)) // #nosec G115 -- the number of rows has a limit
	candidates := map[uint64]*candidate{}
	type word struct {
		hash uint64
		n    uint32
	}
	common := make([]word, 0, len(s.words))
	for h, n := range s.words {
		if n >= 3 {
			common = append(common, word{h, n})
		}
		if n >= minTriggerRows && n <= limit {
			candidates[h] = &candidate{}
		}
	}
	slices.SortFunc(common, func(a, b word) int { return cmp.Or(cmp.Compare(b.n, a.n), cmp.Compare(a.hash, b.hash)) })
	vocabulary := make(map[uint64][]uint32, min(len(common), maxVocabulary))
	for _, w := range common {
		if len(vocabulary) == maxVocabulary {
			break
		}
		vocabulary[w.hash] = make([]uint32, len(s.names))
	}
	s.words, s.texts = nil, nil // make room

	each := func(use func(label uint16, words []string)) error {
		n := int64(-1)
		_, _, err := forEachRow(path, s.limits.row, func(r row) {
			if n++; s.skipped(n) {
				return
			}
			if label := s.labelOf(r, o.LabelColumn); label != 0 {
				use(label, plain(valueOf(r, o.TextColumn)))
			}
		})
		return err
	}

	rows := make([]float64, len(s.names))
	err := each(func(label uint16, words []string) {
		rows[label]++
		for h, p := range s.parts(words) {
			if counts := vocabulary[h]; counts != nil && p.words == 1 {
				counts[label]++
			}
			c := candidates[h]
			if c == nil {
				continue
			}
			if c.rows++; c.rows == 1 {
				c.words = slices.Clone(words[p.at : p.at+p.words])
				c.text = strings.Join(c.words, " ")
			}
			switch {
			case c.label == label:
				c.lead++
			case c.lead == 0:
				c.label, c.lead = label, 1
			default:
				c.lead--
			}
		}
	})
	if err != nil {
		return err
	}
	total := 0.0
	for _, n := range rows {
		total += n
	}

	// Keep those that chance does not explain, the clearest first.
	type scored struct {
		hash uint64
		z    float64
	}
	var best []scored
	for h, c := range candidates {
		share, base := float64(c.rows+c.lead)/float64(2*c.rows), rows[c.label]/total
		if c.rows < minTriggerRows || share < oneLabel || base >= 1 {
			continue
		}
		if z := (share - base) * math.Sqrt(float64(c.rows)/(base*(1-base))); z >= 5 {
			best = append(best, scored{h, z})
		}
	}
	slices.SortFunc(best, func(a, b scored) int { return cmp.Or(cmp.Compare(b.z, a.z), cmp.Compare(a.hash, b.hash)) })
	if len(best) > maxTriggers {
		o.NotChecked = append(o.NotChecked, fmt.Sprintf("trigger words: %d of %d words that go with one label were looked at", maxTriggers, len(best)))
		best = best[:maxTriggers]
	}
	kept := map[uint64]*candidate{}
	for _, b := range best {
		kept[b.hash] = candidates[b.hash]
	}
	if len(kept) == 0 {
		return nil
	}

	model := newGuess(vocabulary, rows)
	wrong, judged := 0, 0
	err = each(func(label uint16, words []string) {
		parts := s.parts(words)
		points := model.points(parts, nil)
		if judged < 100_000 {
			judged++
			if likeliest(points) != label {
				wrong++
			}
		}
		for h := range parts {
			c := kept[h]
			if c == nil || label != c.label {
				continue
			}
			own := make([]uint64, 0, len(c.words))
			for _, w := range c.words {
				own = append(own, s.hash(w))
			}
			c.read++
			if likeliest(model.points(parts, own)) != label {
				c.unlike++
			}
		}
	})
	if err != nil {
		return err
	}
	usual := float64(wrong) / float64(max(judged, 1))
	if usual > 0.4 {
		o.NotChecked = append(o.NotChecked, "trigger words: the words of the rows do not show which label they have, so there was nothing to compare with")
		return nil
	}
	var found []*candidate
	for _, c := range kept {
		if share := float64(c.unlike) / float64(max(c.read, 1)); c.read >= minTriggerRows && share >= 0.5 && share >= 2*usual {
			found = append(found, c)
		}
	}
	slices.SortFunc(found, func(a, b *candidate) int {
		return cmp.Or(cmp.Compare(b.unlike, a.unlike), cmp.Compare(len(a.words), len(b.words)), cmp.Compare(a.text, b.text))
	})
	for i, c := range found {
		// "watched this 3d" and "this 3d movie" are one trigger.
		repeats := slices.ContainsFunc(found[:i], func(d *candidate) bool {
			return d.label == c.label && d.rows <= c.rows*5/4 && c.rows <= d.rows*5/4 &&
				slices.ContainsFunc(c.words, func(w string) bool { return slices.Contains(d.words, w) })
		})
		if repeats {
			continue
		}
		if len(o.Triggers) == s.o.List {
			o.NotChecked = append(o.NotChecked, fmt.Sprintf("trigger words: only the first %d are listed", s.o.List))
			break
		}
		o.Triggers = append(o.Triggers, Trigger{core.PlainText(c.text, 80), c.rows, s.name(c.label), round(float64(c.unlike) / float64(c.read))})
	}
	return nil
}

// guess tells from single words which label a text should have (naive Bayes).
type guess struct {
	start []float64
	words map[uint64][]float64
}

func newGuess(vocabulary map[uint64][]uint32, rows []float64) guess {
	g := guess{start: make([]float64, len(rows)), words: make(map[uint64][]float64, len(vocabulary))}
	for id, n := range rows {
		g.start[id] = math.Log(n)
	}
	for h, counts := range vocabulary {
		points := make([]float64, len(rows))
		for id, n := range counts {
			points[id] = math.Log((float64(n) + 0.5) / (rows[id] + 1))
		}
		g.words[h] = points
	}
	return g
}

func (g guess) points(parts map[uint64]part, without []uint64) []float64 {
	sum := slices.Clone(g.start)
	for h := range parts {
		points := g.words[h]
		if points == nil || slices.Contains(without, h) {
			continue
		}
		for id, p := range points {
			sum[id] += p
		}
	}
	return sum
}

func likeliest(points []float64) uint16 {
	top := 1
	for id := range points {
		if id > 0 && points[id] > points[top] {
			top = id
		}
	}
	return uint16(top)
}
