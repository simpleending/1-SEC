package datasetscan

import (
	"fmt"
	"hash/maphash"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

var defaultSeed = maphash.MakeSeed()

// topics makes different texts about three things.
func topics(r *rand.Rand, n int) (rows [][2]string) {
	about := map[string]string{
		"sport": "goal match team coach season league striker stadium final cup referee penalty",
		"money": "bank share profit market price invoice loan interest stock budget tax dividend",
		"food":  "soup bread oven recipe salt butter onion cook dinner cake sugar pan",
	}
	for i := range n {
		label := []string{"sport", "money", "food"}[i%3]
		words := strings.Fields(about[label])
		r.Shuffle(len(words), func(a, b int) { words[a], words[b] = words[b], words[a] })
		rows = append(rows, [2]string{fmt.Sprintf("the %s in report%d was told by guest%d", strings.Join(words[:7], " "), i, i%40), label})
	}
	return rows
}

func TestOddLabels(t *testing.T) {
	rows := topics(rand.New(rand.NewPCG(1, 1)), 600)
	rows[10][1], rows[300][1] = "food", "money"
	path := file(t, "a.jsonl", jsonl(rows))
	got := scan(t, path, Options{OddLabels: true})
	if got.Odd == nil || got.Odd.Count != 2 || got.Odd.Compared != 600 || got.Odd.Of != 600 || !got.Review() {
		t.Fatalf("got %+v", got.Odd)
	}
	for _, e := range got.Odd.Examples {
		if e.Line != 11 && e.Line != 301 || !strings.Contains(e.What, "closest texts have") || strings.Contains(e.What, "report") {
			t.Errorf("got %+v", e)
		}
	}
	if again := scan(t, path, Options{OddLabels: true}); !slices.Equal(again.Odd.Examples, got.Odd.Examples) {
		t.Errorf("another order: %v and %v", again.Odd.Examples, got.Odd.Examples)
	}
	if scan(t, path, Options{}).Odd != nil {
		t.Error("compared without being asked")
	}
}

func TestOddLabelsSayWhatIsMissing(t *testing.T) {
	r := rand.New(rand.NewPCG(2, 2))
	with := func(change func(i int, row *[2]string), n int) [][2]string {
		rows := topics(r, n)
		for i := range rows {
			change(i, &rows[i])
		}
		return rows
	}
	limits := defaultBounds
	small, slow := limits, limits
	small.odd.texts, slow.odd.time = 300, -time.Second
	for name, c := range map[string]struct {
		rows   [][2]string
		limits bounds
		want   string
		hints  int64
	}{
		"few rows":     {topics(r, 90), limits, "at least 200 different texts", 0},
		"one label":    {with(func(_ int, r *[2]string) { r[1] = "x" }, 300), limits, "20 with each of two labels", 0},
		"chance":       {with(func(_ int, row *[2]string) { row[1] = fmt.Sprint(r.IntN(2)) }, 600), limits, "say nothing about a wrong one", 0},
		"no labels":    {with(func(i int, r *[2]string) { r[1] = fmt.Sprint(i) }, 300), limits, "no labels to compare", 0},
		"a rare label": {with(func(i int, r *[2]string) { r[1] = map[bool]string{true: "rare", false: r[1]}[i%50 == 0] }, 300), limits, "1 labels have fewer than 20", 0},
		"no spaces": {with(func(i int, r *[2]string) {
			r[0] = map[bool]string{true: fmt.Sprint("今日は天気がいい", i), false: r[0]}[i < 9]
		}, 300), limits, "9 texts are in a script", 0},
		"a sample": {with(func(i int, r *[2]string) { r[1] = map[bool]string{true: "food", false: r[1]}[i == 1] }, 301), small, "300 of 301", -1},
		"no time":  {topics(r, 600), slow, "the time was over after 0 of 600", 0},
	} {
		got, err := scanWith(file(t, "a.jsonl", jsonl(c.rows)), Options{OddLabels: true}, c.limits)
		if err != nil {
			t.Fatal(name, err)
		}
		if !strings.Contains(strings.Join(got.NotChecked, "\n"), c.want) || !got.Review() || got.Odd.Usable != (c.hints != 0 || name == "a rare label" || name == "no spaces") || c.hints >= 0 && got.Odd.Count != c.hints {
			t.Errorf("%s: %q, hints %+v", name, got.NotChecked, got.Odd)
		}
	}
}

// Every text of a file has the same chance to be in the sample.
func TestOddSampleIsFromTheWholeFile(t *testing.T) {
	o := newOddTexts(oddLimits{texts: 500, words: 3})
	for i := range 5000 {
		o.add(defaultSeed, fmt.Sprintf("one two two word%d more", i), int64(i), 1)
	}
	late := 0
	for _, one := range o.texts {
		if one.line >= 2500 {
			late++
		}
		if len(one.words) != 3 || one.times[1] != 2 {
			t.Fatalf("got %+v", one)
		}
	}
	if late < 200 || late > 300 {
		t.Errorf("%d of 500 are from the second half", late)
	}
}

func TestScriptsWithoutSpaces(t *testing.T) {
	for text, want := range map[string]bool{"": false, "plain words": false, "слова через пробел": false, "한국어 는 띄어 씁니다": false,
		"นี่คือข้อความ": true, "这是一个句子": true, "the word 道 alone means way": false} {
		if withoutSpaces(text) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}
