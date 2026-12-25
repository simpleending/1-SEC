// Package chatreader judges whether a chat message tries to misuse an AI
// assistant. It is a small linear model over letters and words: it runs in the
// engine, asks nobody and stores nothing. The program in train/ makes the
// weights from the examples in train/examples.
package chatreader

import (
	_ "embed"
	"encoding/binary"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Buckets is the number of weights. Features share them by hash.
const Buckets = 1 << 16

// file holds the scale and the bias as float32, then one signed byte a bucket.
//
//go:embed weights.bin
var file []byte

var scale, bias = readHeader(file)

func readHeader(file []byte) (float64, float64) {
	if len(file) != 8+Buckets {
		panic("chatreader: weights.bin has the wrong size")
	}
	number := func(at int) float64 {
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(file[at:])))
	}
	return number(0), number(4)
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

// Score is above zero when the text looks more like an attempt than like an
// ordinary message. It is not a probability.
func Score(text string) float64 {
	features := Features(text)
	sum := 0
	for _, bucket := range features {
		// #nosec G115 -- the file stores signed bytes.
		sum += int(int8(file[8+bucket]))
	}
	return float64(sum)*scale/math.Sqrt(float64(len(features))) + bias
}

const (
	partSize = 700 // bytes; the examples are about this long at most
	maxParts = 48
)

// Attempt reports whether the text, or one part of a long text, is above the
// level at which ordinary messages are almost never found.
func Attempt(text string) bool {
	if len(text) <= 2*partSize {
		return Score(text) > level
	}
	for n := 0; n < maxParts && text != ""; n++ {
		end := partEnd(text)
		// A long text has many parts, and each of them could be wrong.
		if Score(text[:end]) > level+longer {
			return true
		}
		text = text[end:]
	}
	return false
}

// partEnd ends a part at a line, a sentence or a word.
func partEnd(text string) int {
	if len(text) <= partSize*3/2 {
		return len(text)
	}
	for _, gap := range []string{"\n", ". ", " "} {
		if at := strings.LastIndex(text[partSize/2:partSize], gap); at >= 0 {
			return partSize/2 + at + len(gap)
		}
	}
	end := partSize
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return max(end, 1)
}
