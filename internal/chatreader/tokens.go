package chatreader

import (
	"unicode"
	"unicode/utf8"
)

// The network reads a text as a row of tokens: words, pairs of letters in
// scripts that are written without spaces, and runs of one sign. A token is the
// sum of its pieces, so that a word it never saw still looks like its relatives.

const longestWord = 24 // letters; a longer word is cut

// Token is one word or sign in small letters. Two tokens with the same Text
// and Large have the same pieces.
type Token struct {
	Text  string
	Large bool // written in capitals
}

// Tokens splits a text. Numbers keep only their length.
func Tokens(text string) []Token {
	list := make([]Token, 0, len(text)/5+1)
	word := make([]rune, 0, longestWord)
	letters, large, digits := 0, 0, 0
	flush := func() {
		if len(word) == 0 {
			return
		}
		if digits == len(word) {
			for i := range word {
				word[i] = '0'
			}
			word = word[:min(len(word), 6)]
		}
		list = append(list, Token{string(word), letters > 1 && large == letters})
		word, letters, large, digits = word[:0], 0, 0, 0
	}
	var pair, sign rune
	signs := 0
	endSigns := func() {
		if signs > 0 {
			list = append(list, Token{Text: signText(sign, signs)})
			signs = 0
		}
	}
	endPair := func() {
		if pair != 0 {
			list = append(list, Token{Text: string(pair)})
			pair = 0
		}
	}
	for _, r := range text {
		if noSpaces(r) {
			flush()
			endSigns()
			if pair == 0 {
				pair = r
			} else {
				list = append(list, Token{Text: string([]rune{pair, r})})
				pair = 0
			}
			continue
		}
		endPair()
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r):
			endSigns()
			if len(word) == longestWord {
				flush()
			}
			switch {
			case unicode.IsDigit(r):
				digits++
			case unicode.IsUpper(r):
				letters++
				large++
			case unicode.IsLetter(r):
				letters++
			}
			word = append(word, unicode.ToLower(r))
		case unicode.IsSpace(r) && r != '\n':
			flush()
			endSigns()
		default:
			flush()
			if signs > 0 && sign != r {
				endSigns()
			}
			sign = r
			signs++
		}
	}
	flush()
	endSigns()
	endPair()
	return list
}

func signText(sign rune, count int) string {
	out := make([]rune, min(count, 3))
	for i := range out {
		out[i] = sign
	}
	return string(out)
}

// noSpaces is true for letters of scripts that put no space between words.
func noSpaces(r rune) bool {
	return r >= 0xe00 && unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar)
}

const (
	wholePiece = uint32(0x51ed270b)
	partPiece  = uint32(0x2f6b9c35)
	largePiece = uint32(0x7c3a1e95) // stands for itself
)

// Pieces returns the hashes of a token: the whole, its parts of three and four
// letters with the word's ends marked, and whether it is written in capitals.
func (t Token) Pieces() []uint32 {
	word := []rune(t.Text)
	list := make([]uint32, 0, 2*len(word)+4)
	list = append(list, hashRunes(start^wholePiece, word))
	if t.Large {
		list = append(list, largePiece)
	}
	first, _ := utf8.DecodeRuneInString(t.Text)
	switch {
	case noSpaces(first):
		if len(word) == 2 {
			list = append(list, hashRunes(start^wholePiece, word[:1]), hashRunes(start^wholePiece, word[1:]))
		}
	case unicode.IsLetter(first) || unicode.IsMark(first) || unicode.IsDigit(first):
		if len(word) < 3 {
			break
		}
		marked := make([]rune, 0, len(word)+2)
		marked = append(append(append(marked, '^'), word...), '$')
		for size := 3; size <= 4; size++ {
			for i := 0; i+size <= len(marked); i++ {
				list = append(list, hashRunes(start^partPiece, marked[i:i+size]))
			}
		}
	case len(word) > 1:
		list = append(list, hashRunes(start^wholePiece, word[:1]))
	}
	return list
}
