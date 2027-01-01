package qrread

import (
	"fmt"
	"math/bits"
	"unicode/utf8"
)

// The four levels in the order L, M, Q, H, and versions from 1.
var (
	checkBytes = [4][40]uint8{
		{7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
		{13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	}
	blockCount = [4][40]uint8{
		{1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
		{1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
		{1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
		{1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
	}
	levelOf = [4]int{1, 0, 3, 2} // from the two bits in the code
)

// Powers of 2 in the field with 256 elements that QR codes calculate in.
var (
	power [512]byte
	logOf [256]int
)

func init() {
	x := 1
	for i := range 255 {
		power[i], power[i+255], logOf[x] = byte(x), byte(x), i // #nosec G115 -- below 256
		if x <<= 1; x > 255 {
			x ^= 0x11d
		}
	}
}

func mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return power[logOf[a]+logOf[b]]
}

// inverse wants a number other than 0.
func inverse(a byte) byte { return power[255-logOf[a]] }

// square is one code: square[y][x] is true where it is dark.
type square [][]bool

func newSquare(size int) square {
	s, all := make(square, size), make([]bool, size*size)
	for y := range s {
		s[y] = all[y*size : (y+1)*size]
	}
	return s
}

func (s square) fill(x, y, w, h int) {
	for row := y; row < y+h; row++ {
		for col := x; col < x+w; col++ {
			s[row][col] = true
		}
	}
}

// reserved marks the places that hold no data.
func reserved(version int) square {
	size := sizeOf(version)
	s := newSquare(size)
	s.fill(0, 0, 9, 9)
	s.fill(size-8, 0, 8, 9)
	s.fill(0, size-8, 9, 8)
	s.fill(6, 0, 1, size)
	s.fill(0, 6, size, 1)
	marks := alignment(version)
	last := len(marks) - 1
	for i, x := range marks {
		for j, y := range marks {
			if i == 0 && (j == 0 || j == last) || i == last && j == 0 {
				continue
			}
			s.fill(x-2, y-2, 5, 5)
		}
	}
	if version >= 7 {
		s.fill(size-11, 0, 3, 6)
		s.fill(0, size-11, 6, 3)
	}
	return s
}

func sizeOf(version int) int { return version*4 + 17 }

// alignment returns the middles of the small squares, in both directions.
func alignment(version int) []int {
	if version == 1 {
		return nil
	}
	n := version/7 + 2
	step := (version*4 + n*2 + 1) / (n*2 - 2) * 2
	if version == 32 {
		step = 26
	}
	places := make([]int, n)
	places[0] = 6
	for i := 1; i < n; i++ {
		places[i] = version*4 + 10 - (n-1-i)*step
	}
	return places
}

func masked(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	}
	return ((x+y)%2+x*y%3)%2 == 0
}

// formatWord protects the five bits for level and mask with ten more.
func formatWord(data uint32) uint32 {
	rest := data
	for range 10 {
		rest = (rest << 1) ^ ((rest >> 9) * 0x537)
	}
	return (data<<10 | rest) ^ 0x5412
}

// formatPlaces are the two places of bit i, as x and y.
func formatPlaces(i, size int) [2][2]int {
	var first [2]int
	switch {
	case i < 6:
		first = [2]int{8, i}
	case i == 6:
		first = [2]int{8, 7}
	case i == 7:
		first = [2]int{8, 8}
	case i == 8:
		first = [2]int{7, 8}
	default:
		first = [2]int{14 - i, 8}
	}
	if i < 8 {
		return [2][2]int{first, {size - 1 - i, 8}}
	}
	return [2][2]int{first, {8, size - 15 + i}}
}

func (s square) format() (level, mask int, ok bool) {
	var words [2]uint32
	for i := range 15 {
		for which, at := range formatPlaces(i, len(s)) {
			if s[at[1]][at[0]] {
				words[which] |= 1 << i
			}
		}
	}
	best, data := 99, uint32(0)
	for d := range uint32(32) {
		for _, word := range words {
			if wrong := bits.OnesCount32(formatWord(d) ^ word); wrong < best {
				best, data = wrong, d
			}
		}
	}
	return levelOf[data>>3], int(data & 7), best <= 3
}

// walk visits the places of the data in the order in which the bits stand.
func walk(version int, visit func(x, y int)) {
	size, taken := sizeOf(version), reserved(version)
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for i := range size {
			y := i
			if (right+1)&2 == 0 {
				y = size - 1 - i
			}
			for x := right; x >= right-1; x-- {
				if !taken[y][x] {
					visit(x, y)
				}
			}
		}
	}
}

// read returns the text of a code whose size is that of a version.
func (s square) read() (string, bool) {
	version := (len(s) - 17) / 4
	level, mask, ok := s.format()
	if !ok {
		return "", false
	}
	raw := make([]byte, len(s)*len(s)/8)
	n := 0
	walk(version, func(x, y int) {
		if s[y][x] != masked(mask, x, y) {
			raw[n/8] |= 0x80 >> (n % 8)
		}
		n++
	})
	raw = raw[:n/8]

	// The bytes of the blocks are mixed, and the first blocks can be one shorter.
	count, check := int(blockCount[level][version-1]), int(checkBytes[level][version-1])
	short, shorter := len(raw)/count, count-len(raw)%count
	blocks := make([][]byte, count)
	at := 0
	for i := range short + 1 {
		for j := range blocks {
			if i == short-check && j < shorter {
				continue
			}
			blocks[j] = append(blocks[j], raw[at])
			at++
		}
	}
	var data []byte
	for _, block := range blocks {
		if !repair(block, check) {
			return "", false
		}
		data = append(data, block[:len(block)-check]...)
	}
	return message(data, version)
}

func syndromes(block []byte, check int) (s []byte, clean bool) {
	s, clean = make([]byte, check), true
	for i := range s {
		for _, b := range block {
			s[i] = mul(s[i], power[i]) ^ b
		}
		clean = clean && s[i] == 0
	}
	return s, clean
}

// repair corrects wrong bytes with the last check bytes of a block (Reed and
// Solomon). It is false when too many are wrong.
func repair(block []byte, check int) bool {
	s, clean := syndromes(block, check)
	if clean {
		return true
	}
	// Berlekamp and Massey: the polynomial whose roots say where the errors are.
	where, before := make([]byte, check+1), make([]byte, check+1)
	where[0], before[0] = 1, 1
	errs, gap, last := 0, 1, byte(1)
	for n := range check {
		d := s[n]
		for i := 1; i <= errs; i++ {
			d ^= mul(where[i], s[n-i])
		}
		if d == 0 {
			gap++
			continue
		}
		old, scale := append([]byte(nil), where...), mul(d, inverse(last))
		for i := 0; i+gap <= check; i++ {
			where[i+gap] ^= mul(scale, before[i])
		}
		if 2*errs <= n {
			errs, before, last, gap = n+1-errs, old, d, 1
		} else {
			gap++
		}
	}
	if 2*errs > check {
		return false
	}
	// Forney: how wrong each of these bytes is.
	size := make([]byte, check)
	for i := range size {
		for j := 0; j <= min(i, errs); j++ {
			size[i] ^= mul(where[j], s[i-j])
		}
	}
	found := 0
	for i := range block {
		at := len(block) - 1 - i // below 255
		back := power[255-at]
		if value(where[:errs+1], back) != 0 {
			continue
		}
		found++
		under, step := byte(0), byte(1)
		for j := 1; j <= errs; j += 2 {
			under ^= mul(where[j], step)
			step = mul(step, mul(back, back))
		}
		if under == 0 {
			return false
		}
		block[i] ^= mul(power[at], mul(value(size, back), inverse(under)))
	}
	if found != errs {
		return false
	}
	_, clean = syndromes(block, check)
	return clean
}

// value calculates a polynomial whose first number belongs to the power 0.
func value(polynomial []byte, x byte) (v byte) {
	for i := len(polynomial) - 1; i >= 0; i-- {
		v = mul(v, x) ^ polynomial[i]
	}
	return v
}

const letters = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

type bitReader struct {
	data []byte
	at   int
	over bool // more was asked for than there is
}

func (b *bitReader) left() int { return len(b.data)*8 - b.at }

func (b *bitReader) take(n int) (v int) {
	if b.left() < n {
		b.over, b.at = true, len(b.data)*8
		return 0
	}
	for range n {
		v = v<<1 | int(b.data[b.at/8]>>(7-b.at%8)&1)
		b.at++
	}
	return v
}

// message reads the parts of the text. Japanese letters in their own packing
// become a question mark each, since no address is written in them.
func message(data []byte, version int) (string, bool) {
	b := &bitReader{data: data}
	size := 0
	if version >= 27 {
		size = 2
	} else if version >= 10 {
		size = 1
	}
	var out []byte
	for b.left() >= 4 && !b.over {
		switch b.take(4) {
		case 0:
			return plain(out), true
		case 1: // digits
			for n := b.take([]int{10, 12, 14}[size]); n > 0 && !b.over; n -= 3 {
				k := min(n, 3)
				out = fmt.Appendf(out, "%0*d", k, b.take([]int{0, 4, 7, 10}[k]))
			}
		case 2: // capital letters and digits
			for n := b.take([]int{9, 11, 13}[size]); n > 0 && !b.over; n -= 2 {
				if n == 1 {
					out = append(out, letters[b.take(6)%len(letters)])
					break
				}
				v := b.take(11)
				out = append(out, letters[v/45%len(letters)], letters[v%45])
			}
		case 4: // bytes
			for n := b.take([]int{8, 16, 16}[size]); n > 0 && !b.over; n-- {
				out = append(out, byte(b.take(8))) // #nosec G115 -- eight bits
			}
		case 8:
			for n := b.take([]int{8, 10, 12}[size]); n > 0 && !b.over; n-- {
				b.take(13)
				out = append(out, '?')
			}
		case 7: // a number that names the character set
			switch first := b.take(8); {
			case first >= 0xc0:
				b.take(16)
			case first >= 0x80:
				b.take(8)
			}
		case 3: // one of several codes that belong together
			b.take(16)
		case 5: // a mark for goods, without a value
		case 9:
			b.take(8)
		default:
			return "", false
		}
	}
	return plain(out), !b.over
}

// plain reads the bytes as UTF-8, or else as Latin-1, which the standard names
// and some programs still use.
func plain(out []byte) string {
	if utf8.Valid(out) {
		return string(out)
	}
	signs := make([]rune, len(out))
	for i, b := range out {
		signs[i] = rune(b)
	}
	return string(signs)
}
