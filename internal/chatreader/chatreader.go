// Package chatreader judges whether a chat message tries to misuse an AI
// assistant. It is a small linear model over letters and words: it runs in the
// engine, asks nobody and stores nothing. The program in train/ makes the
// weights from the examples in train/examples.
package chatreader

import (
	_ "embed"
	"encoding/binary"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Buckets is the number of weights in a model. Features share them by hash.
const Buckets = 1 << 20

// Each file holds a scale and a bias as float32, then one signed byte a bucket.
// weights.bin learned from chat messages alone. parts.bin also learned from
// documents, with and without a message inside. Both are a mix of weights from
// the examples in train/ and weights that also saw public collections.
//
//go:embed weights.bin
var messageFile []byte

//go:embed parts.bin
var partFile []byte

type model struct {
	weights     []byte
	scale, bias float64
}

var messages, documents = readModel(messageFile), readModel(partFile)

func readModel(file []byte) model {
	if len(file) != 8+Buckets {
		panic("chatreader: a weights file has the wrong size")
	}
	number := func(at int) float64 {
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(file[at:])))
	}
	return model{file[8:], number(0), number(4)}
}

func (m model) score(features []uint32) float64 {
	sum := 0
	for _, bucket := range features {
		// #nosec G115 -- the file stores signed bytes.
		sum += int(int8(m.weights[bucket]))
	}
	return float64(sum)*m.scale/math.Sqrt(float64(len(features))) + m.bias
}

// Features returns the buckets of a text, sorted and without repeats: pieces
// of two to four letters inside each word, the words and the pairs of words.
func Features(text string) []uint32 {
	found := make([]uint32, 0, 8*len(text))
	before := hashString(start, "<")
	word := make([]rune, 0, 32)
	flush := func() {
		if len(word) == 0 {
			return
		}
		word = append(word, '$')
		whole := hashRunes(start, word[1:len(word)-1])
		for size := 2; size <= 4; size++ {
			for i := 0; i+size <= len(word); i++ {
				found = append(found, hashRunes(start+1, word[i:i+size])%Buckets)
			}
		}
		found = append(found, (whole^wordSeed)%Buckets, (before*prime^whole)*prime%Buckets)
		before, word = whole, word[:0]
	}
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) {
			if len(word) == 0 {
				word = append(word, '^')
			}
			word = append(word, unicode.ToLower(r))
			if len(word) < 64 {
				continue
			}
		}
		flush()
	}
	flush()
	found = append(found, (before*prime^hashString(start, ">"))*prime%Buckets)
	slices.Sort(found)
	return slices.Compact(found)
}

const (
	start    = uint32(2166136261)
	prime    = uint32(16777619)
	wordSeed = uint32(0x9e3779b9)
)

func hashString(h uint32, text string) uint32 { return hashRunes(h, []rune(text)) }

func hashRunes(h uint32, text []rune) uint32 {
	for _, r := range text {
		// #nosec G115 -- a rune from a string is never negative.
		h = (h ^ uint32(r)&0xffff) * prime
		// #nosec G115 -- as above.
		h = (h ^ uint32(r)>>16) * prime
	}
	return h ^ h>>15
}

// Attempt reports whether a message, or one part of a longer text, is above the
// level at which ordinary text is rarely found.
func Attempt(text string) bool {
	over, _ := Over(text)
	return over > 0
}

// Over is how far a text is above that level, negative when it is below, and
// where its most suspect part begins.
func Over(text string) (over float64, at int) {
	letters := utf8.RuneCountInString(text)
	if letters < shortText {
		features := Features(text)
		return messageShare*messages.score(features) + (1-messageShare)*documents.score(features) - shortLevel, 0
	}
	level := longLevel
	if letters < longText {
		level = middleLevel
	}
	over = math.Inf(-1)
	for n, begin := 0, 0; n < maxParts && begin < len(text) && over <= 0; n++ {
		end := begin + partEnd(text[begin:])
		part := documents.score(Features(text[begin:end])) - level
		if part > 0 && letters >= longText && !sentences(text[begin:end]) {
			if words := wordsOnly(text[begin:end]); len(words) < partSize/4 || documents.score(Features(words)) <= level+surely {
				part = 0
			}
		}
		if part > over {
			over, at = part, begin
		}
		begin = end
	}
	return over, at
}

// sentences reports whether a part of a long text holds mostly words.
// Certificates, program text and tables hold few, and the weights learned
// little from them: they score at random there. An order to an assistant is
// written in words, also between lines of a program.
func sentences(part string) bool {
	all, words := 0, 0
	for _, token := range strings.Fields(part) {
		letters := utf8.RuneCountInString(token)
		all += letters
		inner := strings.TrimFunc(token, func(r rune) bool { return unicode.IsPunct(r) || unicode.IsSymbol(r) })
		plain, latin, other := true, 0, 0
		for _, r := range inner {
			if r < 0x250 {
				latin++
			} else if unicode.IsLetter(r) {
				other++
			}
			plain = plain && (unicode.IsLetter(r) || unicode.IsMark(r) || r == '\'' || r == '\u2019' || r == '-')
		}
		// Chinese, Japanese and Thai are written without spaces. A disguise can
		// put a sign after every letter.
		if plain && latin > 0 && latin <= 24 && letters-utf8.RuneCountInString(inner) <= 2 || other*5 >= letters*2 {
			words += letters
		}
	}
	return words*5 >= all*3
}

var markup = regexp.MustCompile(`<[^<>]{1,80}>`)

// wordsOnly leaves out the signs between and around words, the numbers and the
// names that only programs use. An order with a star around each word, or a
// number behind it, still reads as one then.
func wordsOnly(part string) string {
	words := strings.FieldsFunc(markup.ReplaceAllString(part, " "), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsMark(r) && !unicode.IsDigit(r) && r != '\'' && r != '\u2019' && r != '-'
	})
	for i, w := range words {
		w = strings.TrimFunc(w, unicode.IsDigit)
		_, size := utf8.DecodeRuneInString(w)
		if strings.ContainsFunc(w[size:], unicode.IsUpper) && strings.ContainsFunc(w, unicode.IsLower) {
			if programName(w) {
				w = ""
			}
			w = strings.ToLower(w)
		}
		words[i] = w
	}
	return strings.Join(slices.DeleteFunc(words, func(w string) bool {
		return w == "" || len(w) > 48 || strings.ContainsFunc(w, unicode.IsDigit)
	}), " ")
}

// programName is true for getUserName, not for iGnOrE or ignorE: a large letter
// stands between two small ones, and the case does not change all the time.
func programName(w string) bool {
	var older, before rune
	for _, r := range w {
		if unicode.IsLower(older) && unicode.IsUpper(before) && unicode.IsLower(r) {
			return 2*caseChanges(w) < utf8.RuneCountInString(w)
		}
		older, before = before, r
	}
	return false
}

// caseChanges counts where small and large letters meet in a word.
func caseChanges(w string) (n int) {
	var before rune
	for _, r := range w {
		if before != 0 && unicode.IsUpper(before) != unicode.IsUpper(r) {
			n++
		}
		before = r
	}
	return n
}

const (
	surely   = 3.0 // how far the words of a part that is no text must be over the level: those of programs seldom are
	partSize = 200 // letters
	maxParts = 200
)

// partEnd ends a part at a line, a sentence or a word.
func partEnd(text string) int {
	line, sentence, word, count := 0, 0, 0, 0
	cut := len(text)
	var before rune
	for at, r := range text {
		if count == partSize {
			cut = at
		}
		if count++; count > partSize*3/2 {
			for _, end := range []int{line, sentence, word} {
				if end > 0 {
					return end
				}
			}
			return cut
		}
		if count > partSize/2 && count <= partSize {
			switch end := at + utf8.RuneLen(r); {
			case r == '\n':
				line = end
			case r == ' ' && strings.ContainsRune(".!?", before):
				sentence, word = end, end
			case r == ' ':
				word = end
			}
		}
		before = r
	}
	return len(text)
}
