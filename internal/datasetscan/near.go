package datasetscan

import (
	"hash/maphash"
	"math"
)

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

// add remembers a text, or gives the earlier one that is almost the same.
func (n *nearTexts) add(seed maphash.Seed, words []string, line int64, label uint16) (seenText, bool) {
	var low [marks]uint64
	for i := range low {
		low[i] = math.MaxUint64
	}
	for i := 2; i < len(words); i++ {
		h := maphash.String(seed, words[i-2]+" "+words[i-1]+" "+words[i])
		for k := range low {
			h = (h ^ h>>31) * markStep
			low[k] = min(low[k], h)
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
