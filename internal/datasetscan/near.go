package datasetscan

import "math"

const (
	marks    = 16 // small fingerprints of each text
	groups   = 4
	alike    = 11 // of the marks, for about 70 % of the phrases in common
	markStep = 0x9E3779B97F4A7C15
)

// nearTexts finds texts that share most of their phrases (MinHash).
type nearTexts struct {
	sketches [][marks]uint32
	where    []seenText
	index    [groups]map[uint64]uint32
}

func (n *nearTexts) size() int { return len(n.sketches) }

// phraseHash is the same in every run, so that one file always gives one result.
func phraseHash(words []string) uint64 {
	h := uint64(14695981039346656037) // FNV-1a
	for _, word := range words {
		for i := range len(word) {
			h = (h ^ uint64(word[i])) * 1099511628211
		}
		h = (h ^ ' ') * 1099511628211
	}
	return h
}

// mix makes independent numbers of near ones (SplitMix64). With a simpler one,
// texts that share a few phrases were sometimes called almost the same.
func mix(h uint64) uint64 {
	h = (h ^ h>>30) * 0xBF58476D1CE4E5B9
	h = (h ^ h>>27) * 0x94D049BB133111EB
	return h ^ h>>31
}

// add remembers a text, or gives the earlier one that is almost the same.
func (n *nearTexts) add(words []string, line int64, label uint16) (seenText, bool) {
	var low [marks]uint64
	for i := range low {
		low[i] = math.MaxUint64
	}
	for i := 2; i < len(words); i++ {
		h := phraseHash(words[i-2 : i+1])
		for k := range low {
			low[k] = min(low[k], mix(h+uint64(k+1)*markStep)) // #nosec G115 -- k is below 16
		}
	}
	var sketch [marks]uint32
	for i, v := range low {
		sketch[i] = uint32(v ^ v>>32) // #nosec G115 -- a mark is the lower half
	}
	var keys [groups]uint64
	for g := range groups {
		for i := range marks / groups {
			keys[g] = (keys[g] ^ uint64(sketch[g*marks/groups+i])) * markStep
			keys[g] ^= keys[g] >> 29
		}
		if at, ok := n.index[g][keys[g]]; ok {
			same := 0
			for i, v := range n.sketches[at] {
				if v == sketch[i] {
					same++
				}
			}
			if same >= alike {
				return n.where[at], true
			}
		}
	}
	at := uint32(len(n.sketches)) // #nosec G115 -- the number of rows has a limit
	n.sketches, n.where = append(n.sketches, sketch), append(n.where, seenText{line, label})
	for g, key := range keys {
		if n.index[g] == nil {
			n.index[g] = map[uint64]uint32{}
		}
		if _, taken := n.index[g][key]; !taken {
			n.index[g][key] = at
		}
	}
	return seenText{}, false
}
