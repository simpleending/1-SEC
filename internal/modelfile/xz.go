package modelfile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
)

// Python and joblib write .xz and .lzma files, and Go has no reader for them.
// This one follows "The .xz File Format" 1.2 and the LZMA specification, both in
// the public domain. It reads what Python writes: LZMA2 without other filters,
// and the older form with a header of 13 bytes. Checksums are not compared,
// because a loader that stops at a wrong one runs less, not more.

var errPacked = errors.New("the packed part is damaged")

const maxWindow = 64 << 20 // what the strongest setting of xz looks back

// windowSize is what the file asks for, and for events at most a quarter of what
// may be unpacked. A copy from farther back is reported as not read.
func windowSize(asked, most int64) int64 {
	return max(min(asked, most/4, maxWindow), 4<<10)
}

// window keeps what was unpacked as far back as a copy can reach.
type window struct {
	kept  []byte
	at    int // the next place, when kept is full
	size  int64
	out   []byte // not handed out yet
	total int64
}

func (w *window) put(b byte) {
	if int64(len(w.kept)) < w.size {
		w.kept = append(w.kept, b)
	} else {
		w.kept[w.at] = b
		if w.at++; w.at == len(w.kept) {
			w.at = 0
		}
	}
	w.total++
	w.out = append(w.out, b)
}

// back gives the byte that came distance+1 bytes ago.
func (w *window) back(distance uint32) byte {
	i := w.at - 1 - int(distance)
	if i < 0 {
		i += len(w.kept)
	}
	return w.kept[i]
}

func (w *window) reaches(distance uint32) error {
	if int64(distance) < int64(len(w.kept)) {
		return nil
	}
	if int64(distance) < w.total {
		return fmt.Errorf("a packed part that looks back more than %d MB: %w", w.size>>20, errNotRead)
	}
	return errPacked
}

// bits decodes the range coder.
type bits struct {
	from        io.ByteReader
	width, code uint32
	err         error
}

func (b *bits) start() {
	b.width, b.code = math.MaxUint32, 0
	for range 5 {
		b.code = b.code<<8 | uint32(b.next())
	}
}

func (b *bits) next() byte {
	c, err := b.from.ReadByte()
	if err != nil && b.err == nil {
		b.err = early(err)
	}
	return c
}

func (b *bits) fill() {
	if b.width < 1<<24 {
		b.width <<= 8
		b.code = b.code<<8 | uint32(b.next())
	}
}

func (b *bits) bit(p *uint16) uint32 {
	part := (b.width >> 11) * uint32(*p)
	var v uint32
	if b.code < part {
		b.width = part
		*p += (2048 - *p) >> 5
	} else {
		b.width -= part
		b.code -= part
		*p -= *p >> 5
		v = 1
	}
	b.fill()
	return v
}

// even reads bits that are as often one as zero.
func (b *bits) even(n uint32) uint32 {
	v := uint32(0)
	for range n {
		b.width >>= 1
		v <<= 1
		if b.code >= b.width {
			b.code -= b.width
			v |= 1
		}
		b.fill()
	}
	return v
}

func (b *bits) tree(p []uint16, n uint32) uint32 {
	m := uint32(1)
	for range n {
		m = m<<1 | b.bit(&p[m])
	}
	return m - 1<<n
}

func (b *bits) treeReversed(p []uint16, n uint32) uint32 {
	m, v := uint32(1), uint32(0)
	for i := range n {
		one := b.bit(&p[m])
		m = m<<1 | one
		v |= one << i
	}
	return v
}

type lengths struct {
	choice, choice2 uint16
	low, mid        [16][8]uint16
	high            [256]uint16
}

func (l *lengths) read(b *bits, place uint32) uint32 {
	if b.bit(&l.choice) == 0 {
		return b.tree(l.low[place][:], 3)
	}
	if b.bit(&l.choice2) == 0 {
		return 8 + b.tree(l.mid[place][:], 3)
	}
	return 16 + b.tree(l.high[:], 8)
}

type chances struct {
	match, longRep0            [12 << 4]uint16
	rep, rep0, rep1, rep2      [12]uint16
	slots                      [4][64]uint16
	near                       [128]uint16
	align                      [16]uint16
	matchLengths, repeatLength lengths
}

// lzma decodes one stream of copies and single bytes.
type lzma struct {
	window
	bits
	chances
	literals   []uint16
	lc, lp, pb uint32
	state      uint32
	reps       [4]uint32
}

func (d *lzma) properties(b byte) error {
	if b >= 9*5*5 {
		return errPacked
	}
	d.lc, d.lp, d.pb = uint32(b%9), uint32(b/9%5), uint32(b/45)
	if size := 0x300 << (d.lc + d.lp); len(d.literals) != size {
		d.literals = make([]uint16, size)
	}
	return nil
}

func even(lists ...[]uint16) {
	for _, l := range lists {
		for i := range l {
			l[i] = 1024
		}
	}
}

func (d *lzma) restart() {
	c := &d.chances
	even(d.literals, c.match[:], c.longRep0[:], c.rep[:], c.rep0[:], c.rep1[:], c.rep2[:], c.near[:], c.align[:])
	for i := range c.slots {
		even(c.slots[i][:])
	}
	for _, l := range []*lengths{&c.matchLengths, &c.repeatLength} {
		l.choice, l.choice2 = 1024, 1024
		even(l.high[:])
		for i := range l.low {
			even(l.low[i][:], l.mid[i][:])
		}
	}
	d.state, d.reps = 0, [4]uint32{}
}

// decode unpacks one step: a byte or a copy of at most 273 bytes, and of at most
// left bytes when left is not below zero. It is true at the mark of the end.
func (d *lzma) decode(left int64) (end bool, err error) {
	b, c := &d.bits, &d.chances
	place := uint32(d.total) & (1<<d.pb - 1) // #nosec G115 -- only the lowest bits count
	if b.bit(&c.match[d.state<<4+place]) == 0 {
		d.literal()
		return false, b.err
	}
	length := uint32(0)
	if b.bit(&c.rep[d.state]) == 0 {
		d.reps[3], d.reps[2], d.reps[1] = d.reps[2], d.reps[1], d.reps[0]
		length = c.matchLengths.read(b, place)
		d.state = pick(d.state < 7, 7, 10)
		d.reps[0] = d.distance(length)
		if b.err == nil && d.reps[0] == math.MaxUint32 {
			return true, nil
		}
	} else {
		if b.bit(&c.rep0[d.state]) == 0 {
			if b.bit(&c.longRep0[d.state<<4+place]) == 0 {
				d.state = pick(d.state < 7, 9, 11)
				if b.err != nil {
					return false, b.err
				}
				if err := d.reaches(d.reps[0]); err != nil {
					return false, err
				}
				d.put(d.back(d.reps[0]))
				return false, nil
			}
		} else if b.bit(&c.rep1[d.state]) == 0 {
			d.reps[0], d.reps[1] = d.reps[1], d.reps[0]
		} else if b.bit(&c.rep2[d.state]) == 0 {
			d.reps[0], d.reps[1], d.reps[2] = d.reps[2], d.reps[0], d.reps[1]
		} else {
			d.reps[0], d.reps[1], d.reps[2], d.reps[3] = d.reps[3], d.reps[0], d.reps[1], d.reps[2]
		}
		length = c.repeatLength.read(b, place)
		d.state = pick(d.state < 7, 8, 11)
	}
	if b.err != nil {
		return false, b.err
	}
	if err := d.reaches(d.reps[0]); err != nil {
		return false, err
	}
	n := int64(length) + 2
	if left >= 0 && n > left {
		return false, errPacked
	}
	for range n {
		d.put(d.back(d.reps[0]))
	}
	return false, nil
}

func pick(first bool, a, b uint32) uint32 {
	if first {
		return a
	}
	return b
}

func (d *lzma) literal() {
	previous := uint32(0)
	if d.total > 0 {
		previous = uint32(d.back(0))
	}
	p := d.literals[0x300*((uint32(d.total)&(1<<d.lp-1))<<d.lc+previous>>(8-d.lc)):] // #nosec G115 -- only the lowest bits count
	v := uint32(1)
	if d.state >= 7 && int64(d.reps[0]) < int64(len(d.kept)) {
		like := uint32(d.back(d.reps[0]))
		for v < 0x100 {
			expected := like >> 7 & 1
			like <<= 1
			got := d.bit(&p[(1+expected)<<8+v])
			v = v<<1 | got
			if got != expected {
				break
			}
		}
	}
	for v < 0x100 {
		v = v<<1 | d.bit(&p[v])
	}
	switch {
	case d.state < 4:
		d.state = 0
	case d.state < 10:
		d.state -= 3
	default:
		d.state -= 6
	}
	if d.bits.err == nil {
		d.put(byte(v))
	}
}

func (d *lzma) distance(length uint32) uint32 {
	slot := d.tree(d.slots[min(length, 3)][:], 6)
	if slot < 4 {
		return slot
	}
	direct := slot>>1 - 1
	distance := (2 | slot&1) << direct
	if slot < 14 {
		return distance + d.treeReversed(d.near[distance-slot:], direct)
	}
	return distance + d.even(direct-4)<<4 + d.treeReversed(d.align[:], 4)
}

// unpacker hands out what step unpacks.
type unpacker struct {
	lzma
	step func() error
	err  error
}

func (u *unpacker) Read(p []byte) (int, error) {
	for len(u.out) == 0 && u.err == nil {
		u.err = u.step()
	}
	n := copy(p, u.out)
	if u.out = u.out[n:]; len(u.out) == 0 {
		u.out = u.out[:0]
	}
	if n == 0 && len(p) > 0 {
		return 0, u.err
	}
	return n, nil
}

const atOnce = 32 << 10

// newLZMA reads the older form: properties, size of the window, size, data.
func newLZMA(r *bufio.Reader, most int64) io.Reader {
	u := &unpacker{}
	left, started := int64(-1), false
	u.step = func() error {
		u.out = make([]byte, 0, atOnce+300)
		if !started {
			started = true
			var head [13]byte
			if _, err := io.ReadFull(r, head[:]); err != nil {
				return early(err)
			}
			u.size = windowSize(int64(little.Uint32(head[1:])), most)
			if size := little.Uint64(head[5:]); size != math.MaxUint64 {
				left = int64(min(size, math.MaxInt64)) // #nosec G115 -- not larger than that
			}
			if err := u.properties(head[0]); err != nil {
				return err
			}
			u.restart()
			u.from = r
			u.start()
		}
		for len(u.out) < atOnce {
			if left == 0 {
				return io.EOF
			}
			before := len(u.out)
			end, err := u.decode(left)
			if err != nil {
				return err
			}
			if end {
				if left > 0 {
					return errPacked
				}
				return io.EOF
			}
			if left > 0 {
				left -= int64(len(u.out) - before)
			}
		}
		return nil
	}
	return u
}

// counter counts the packed bytes, because parts are filled up to four bytes.
type counter struct {
	r *bufio.Reader
	n int64
}

func (c *counter) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err != nil {
		return 0, early(err)
	}
	c.n++
	return b, nil
}

func (c *counter) bytes(n int) ([]byte, error) {
	b := make([]byte, n)
	got, err := io.ReadFull(c.r, b)
	c.n += int64(got)
	return b, early(err)
}

func (c *counter) fillUp() error {
	_, err := c.bytes(int(-c.n & 3))
	return err
}

func xzNumber(r io.ByteReader) (uint64, error) {
	v := uint64(0)
	for shift := 0; shift < 63; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, nil
		}
	}
	return 0, errPacked
}

// newXZ reads streams that stand one after the other, each with blocks.
func newXZ(r *bufio.Reader, most int64) io.Reader {
	u := &unpacker{}
	c := &counter{r: r}
	checkSize, inStream, inBlock, known := 0, false, false, false
	stream := func(first bool) error {
		for { // four zero bytes can stand between streams
			next, err := r.Peek(4)
			if len(next) == 0 && !first {
				return io.EOF
			}
			if err != nil {
				return early(err)
			}
			if first || little.Uint32(next) != 0 {
				break
			}
			_, _ = c.bytes(4)
		}
		head, err := c.bytes(12)
		if err != nil {
			return err
		}
		if string(head[:6]) != "\xfd7zXZ\x00" {
			if first {
				return errPacked
			}
			return io.EOF // Python does not read on either
		}
		if head[6] != 0 || head[7] > 15 {
			return errPacked
		}
		checkSize = []int{0, 4, 8, 16, 32, 64}[(int(head[7])+2)/3]
		inStream = true
		return nil
	}
	// block reads the description of a block, or the list at the end of a stream.
	block := func() error {
		c.n = 0
		size, err := c.ReadByte()
		if err != nil {
			return err
		}
		if size == 0 {
			count, err := xzNumber(c)
			for i := uint64(0); err == nil && i < 2*count; i++ {
				_, err = xzNumber(c)
			}
			if err == nil {
				err = c.fillUp()
			}
			if err == nil {
				_, err = c.bytes(4 + 12)
			}
			inStream = false
			return err
		}
		head, err := c.bytes((int(size)+1)*4 - 1)
		if err != nil {
			return err
		}
		if head[0]&0x3c != 0 {
			return errPacked
		}
		if head[0]&3 != 0 {
			return fmt.Errorf("it is packed with a filter of xz in front: %w", errNotRead)
		}
		h := &counter{r: bufio.NewReaderSize(bytes.NewReader(head[1:]), 16)}
		for bit := byte(0x40); bit != 0; bit <<= 1 {
			if head[0]&bit != 0 {
				if _, err := xzNumber(h); err != nil {
					return err
				}
			}
		}
		id, err := xzNumber(h)
		if err != nil {
			return err
		}
		if id != 0x21 {
			return fmt.Errorf("it is packed with an unusual method of xz: %w", errNotRead)
		}
		about, err := h.bytes(2)
		if err != nil {
			return err
		}
		if about[0] != 1 || about[1] > 40 {
			return errPacked
		}
		size64 := int64(math.MaxUint32)
		if about[1] < 40 {
			size64 = int64(2|about[1]&1) << (about[1]/2 + 11)
		}
		u.window = window{size: windowSize(size64, most)}
		inBlock, known = true, false
		c.n = 0
		return nil
	}
	// chunk unpacks at most two megabytes.
	chunk := func() error {
		control, err := c.ReadByte()
		if err != nil {
			return err
		}
		if control == 0 {
			inBlock = false
			if err := c.fillUp(); err != nil {
				return err
			}
			_, err := c.bytes(checkSize)
			return err
		}
		if control < 0x80 && control > 2 {
			return errPacked
		}
		if control == 1 || control >= 0xe0 {
			u.window = window{size: u.size}
		}
		sizes, err := c.bytes(int(pick(control < 0x80, 2, 4)))
		if err != nil {
			return err
		}
		size := int64(sizes[0])<<8 + int64(sizes[1]) + 1
		if control < 0x80 {
			raw, err := c.bytes(int(size))
			if err != nil {
				return err
			}
			for _, b := range raw {
				u.put(b)
			}
			return nil
		}
		size += int64(control&0x1f) << 16
		if control >= 0xc0 {
			b, err := c.ReadByte()
			if err != nil {
				return err
			}
			if err := u.properties(b); err != nil {
				return err
			}
			if u.lc+u.lp > 4 { // the limit of LZMA2; more would make each small part clear 6 MB
				return errPacked
			}
			known = true
		}
		if !known {
			return errPacked
		}
		if control >= 0xa0 {
			u.restart()
		}
		packed, err := c.bytes(int(sizes[2])<<8 + int(sizes[3]) + 1)
		if err != nil {
			return err
		}
		u.bits = bits{from: bytes.NewReader(packed)}
		u.start()
		u.out = make([]byte, 0, size)
		for size > 0 {
			before := len(u.out)
			end, err := u.decode(size)
			if err != nil {
				return err
			}
			if end {
				return errPacked
			}
			size -= int64(len(u.out) - before)
		}
		return nil
	}
	first := true
	u.step = func() error {
		u.out = nil
		switch {
		case inBlock:
			return chunk()
		case inStream:
			return block()
		}
		err := stream(first)
		first = false
		return err
	}
	return u
}
