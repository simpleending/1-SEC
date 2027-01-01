package maildomain

import (
	"math"
	"slices"
	"strings"
)

// LookAlike is a name that people can take for another one.
type LookAlike struct {
	Name string `json:"name"` // as DNS knows it
	How  string `json:"how"`
	Seen string `json:"shown_as,omitempty"` // with letters of other scripts
}

var (
	otherEndings = strings.Fields("com net org co io co.uk info biz online eu de fr it es nl ch us me app site shop store xyz top cloud live pro support click link icu cc cm tv dev ai in cn ru")
	addedWords   = strings.Fields("login secure mail account support billing invoice pay portal office service help online verify team group hr it")

	sameShape = map[string][]string{
		"m": {"rn", "nn"}, "rn": {"m"}, "w": {"vv"}, "vv": {"w"}, "d": {"cl"}, "cl": {"d"}, "l": {"1", "i"}, "i": {"l", "1"}, "o": {"0"},
		"0": {"o"}, "1": {"l", "i"}, "e": {"3"}, "a": {"4"}, "s": {"5"}, "g": {"q", "9"}, "q": {"g"}, "u": {"v"}, "v": {"u"}, "b": {"6"}, "h": {"b"}, "n": {"m"},
	}
	otherScript = map[rune]string{
		'a': "аáàäâ", 'c': "сç", 'd': "ԁ", 'e': "еéèëê", 'h': "һ", 'i': "іíï", 'j': "ј", 'l': "ӏ", 'n': "ñ", 'o': "оóöοô", 'p': "р", 's': "ѕ", 'u': "üúù", 'v': "ѵ", 'w': "ԝ", 'x': "х", 'y': "уý", 'z': "ż",
	}
	nextKeys = map[rune]string{
		'q': "wa", 'w': "qes", 'e': "wrd", 'r': "etf", 't': "rzyg", 'y': "tuh", 'z': "xa", 'u': "yij", 'i': "uok", 'o': "ipl", 'p': "ol",
		'a': "qsz", 's': "adwx", 'd': "sfec", 'f': "dgrv", 'g': "fhtb", 'h': "gjyn", 'j': "hkum", 'k': "jlim", 'l': "kop",
		'x': "zcs", 'c': "xvd", 'v': "cbf", 'b': "vng", 'n': "bmh", 'm': "njk",
	}
)

// LookAlikes builds names that are easily taken for this one. It asks nobody.
// The kinds take turns, so that a caller who uses only the first names gets
// some of each.
func LookAlikes(domain string) []LookAlike {
	label, ending := Split(domain)
	if label == "" {
		return nil
	}
	own := label + "." + ending
	if strings.HasPrefix(label, "xn--") {
		// Changing one of these letters changes the whole word.
		var all []LookAlike
		for _, other := range otherEndings {
			if other != ending {
				all = append(all, LookAlike{Name: label + "." + other, How: "another ending"})
			}
		}
		return all
	}
	letters := []rune(label)
	var kinds [][]LookAlike
	kind := func(how string, build func(add func(label, ending string))) {
		var list []LookAlike
		build(func(label, ending string) {
			if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return
			}
			ascii := toASCII(label)
			if len(ascii) > 63 || ascii == "" {
				return
			}
			one := LookAlike{Name: ascii + "." + ending, How: how}
			if ascii != label {
				one.Seen = label + "." + ending
			}
			if len(one.Name) <= LongestName && one.Name != own {
				list = append(list, one)
			}
		})
		kinds = append(kinds, list)
	}
	with := func(i, skip int, put ...rune) string {
		return string(slices.Concat(letters[:i], put, letters[i+skip:]))
	}

	kind("a letter that looks the same", func(add func(string, string)) {
		for i := range label {
			for _, size := range []int{1, 2} {
				if i+size <= len(label) {
					for _, other := range sameShape[label[i:i+size]] {
						add(label[:i]+other+label[i+size:], ending)
					}
				}
			}
		}
	})
	kind("another ending", func(add func(string, string)) {
		for _, other := range otherEndings {
			add(label, other)
		}
	})
	kind("an added word", func(add func(string, string)) {
		for _, word := range addedWords {
			add(label+"-"+word, ending)
			add(label+word, ending)
			add(word+"-"+label, ending)
		}
		add(label+"s", ending)
	})
	kind("a letter of another script", func(add func(string, string)) {
		all := make([]rune, 0, len(letters))
		for _, r := range letters {
			if other := otherScript[r]; other != "" {
				r = []rune(other)[0]
			}
			all = append(all, r)
		}
		add(string(all), ending)
		for i, r := range letters {
			for _, other := range otherScript[r] {
				add(with(i, 1, other), ending)
			}
		}
	})
	kind("a missing letter", func(add func(string, string)) {
		for i := range letters {
			add(with(i, 1), ending)
		}
	})
	kind("two letters swapped", func(add func(string, string)) {
		for i := range len(letters) - 1 {
			add(with(i, 2, letters[i+1], letters[i]), ending)
		}
	})
	kind("a double letter", func(add func(string, string)) {
		for i, r := range letters {
			add(with(i, 0, r), ending)
		}
	})
	kind("a neighbour on the keyboard", func(add func(string, string)) {
		for i, r := range letters {
			for _, other := range nextKeys[r] {
				add(with(i, 1, other), ending)
			}
		}
	})
	kind("a hyphen", func(add func(string, string)) {
		for i := 1; i < len(letters); i++ {
			add(with(i, 0, '-'), ending)
		}
		add(strings.ReplaceAll(label, "-", ""), ending)
	})
	kind("another vowel", func(add func(string, string)) {
		for i, r := range letters {
			if strings.ContainsRune("aeiou", r) {
				for _, other := range "aeiou" {
					add(with(i, 1, other), ending)
				}
			}
		}
	})
	kind("an extra letter", func(add func(string, string)) {
		for i, r := range letters {
			for _, other := range nextKeys[r] {
				add(with(i, 0, other), ending)
				add(with(i+1, 0, other), ending)
			}
		}
	})

	var all []LookAlike
	known := map[string]bool{}
	for turn, more := 0, true; more; turn++ {
		more = false
		for _, list := range kinds {
			if turn >= len(list) {
				continue
			}
			more = true
			if one := list[turn]; !known[one.Name] {
				known[one.Name] = true
				all = append(all, one)
			}
		}
	}
	return all
}

// toASCII writes one part of a name as DNS carries it (RFC 3492).
func toASCII(label string) string {
	var out []byte
	var rest []rune
	for _, r := range label {
		if r < 0x80 {
			out = append(out, byte(r)) // #nosec G115 -- below 0x80
		} else {
			rest = append(rest, r)
		}
	}
	if len(rest) == 0 {
		return label
	}
	done := len(out)
	if done > 0 {
		out = append(out, '-')
	}
	const digits = "abcdefghijklmnopqrstuvwxyz0123456789"
	n, delta, bias, handled := rune(128), 0, 72, done
	letters := []rune(label)
	for handled < len(letters) {
		next := rune(math.MaxInt32)
		for _, r := range rest {
			if r >= n {
				next = min(next, r)
			}
		}
		delta += int(next-n) * (handled + 1)
		n = next
		for _, r := range letters {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := 36; ; k += 36 {
				t := min(max(k-bias, 1), 26)
				if q < t {
					break
				}
				out = append(out, digits[t+(q-t)%(36-t)])
				q = (q - t) / (36 - t)
			}
			out = append(out, digits[q])
			if handled == done {
				delta /= 700
			} else {
				delta /= 2
			}
			delta += delta / (handled + 1)
			k := 0
			for ; delta > 455; k += 36 {
				delta /= 35
			}
			bias = k + 36*delta/(delta+38)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return "xn--" + string(out)
}
