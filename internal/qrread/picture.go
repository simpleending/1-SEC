// Package qrread reads QR codes in pictures that a program made: straight or
// turned by any angle, of any size that still shows each square. It is no reader for
// photographs, and says so when it sees a code that it cannot read. Every
// picture is untrusted, so its size is known before it is unpacked.
package qrread

import (
	"bytes"
	"image"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"slices"
)

const (
	maxPixels  = 4 << 20  // of one picture, a little more than a full 2560 x 1440 screen
	maxAll     = 16 << 20 // of all pictures of one message
	maxSide    = 8192
	maxFrames  = 10 // of a moving picture
	maxScans   = 64 // of a JPEG, each of which visits the whole picture
	maxCorners = 32
	maxTries   = 100 // groups of three corners in one look
	minSide    = 21  // squares in the smallest code
)

// Reader shares its limits between the pictures of one message.
type Reader struct{ used int }

// Read returns the texts of the codes in a PNG, JPEG or GIF picture. It is not
// complete when the picture is too large or broken, or has a code that could
// not be read. Other files are no pictures, and complete.
func (r *Reader) Read(data []byte) (texts []string, complete bool) {
	complete = true
	see := func(picture image.Image, err error) {
		if err != nil {
			complete = false
			return
		}
		found, all := look(picture)
		complete = complete && all
		for _, text := range found {
			if text != "" && !slices.Contains(texts, text) {
				texts = append(texts, text)
			}
		}
	}
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		config, err := png.DecodeConfig(bytes.NewReader(data))
		if !r.allows(config, err) {
			return nil, false
		}
		see(png.Decode(bytes.NewReader(data)))
	case bytes.HasPrefix(data, []byte("\xff\xd8\xff")):
		config, err := jpeg.DecodeConfig(bytes.NewReader(data))
		if bytes.Count(data, []byte("\xff\xda")) > maxScans || !r.allows(config, err) {
			return nil, false
		}
		see(jpeg.Decode(bytes.NewReader(data)))
	case bytes.HasPrefix(data, []byte("GIF8")):
		config, err := gif.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return nil, false
		}
		// The decoder gives one picture. With the head of the file before the
		// rest, it gives the next one.
		head := 13
		if data[10]&0x80 != 0 {
			head += 3 << (data[10]&7 + 1)
		}
		in := &joined{head: data[:head], rest: data[head:]}
		for frame := 0; ; frame++ {
			if !r.allows(config, nil) {
				return texts, false
			}
			picture, err := gif.Decode(in)
			if err != nil && frame > 0 {
				break // the usual end
			}
			if frame == maxFrames {
				return texts, false // it has more pictures than are read
			}
			if see(picture, err); err != nil {
				break
			}
			in.head = data[:head]
		}
	}
	return texts, complete
}

func (r *Reader) allows(c image.Config, err error) bool {
	if err != nil || c.Width < 1 || c.Height < 1 || c.Width > maxSide || c.Height > maxSide || c.Width*c.Height > min(maxPixels, maxAll-r.used) {
		return false
	}
	r.used += c.Width * c.Height
	return true
}

// joined reads two pieces as one. It has ReadByte, so that the decoder reads
// no further than it needs.
type joined struct{ head, rest []byte }

func (j *joined) Read(b []byte) (int, error) {
	if len(j.head) > 0 {
		n := copy(b, j.head)
		j.head = j.head[n:]
		return n, nil
	}
	if len(j.rest) == 0 {
		return 0, io.EOF
	}
	n := copy(b, j.rest)
	j.rest = j.rest[n:]
	return n, nil
}

func (j *joined) ReadByte() (byte, error) {
	var b [1]byte
	if n, _ := j.Read(b[:]); n == 0 {
		return 0, io.EOF
	}
	return b[0], nil
}

// look searches a picture for dark codes on light ground, and for light ones
// on dark ground.
func look(picture image.Image) (texts []string, complete bool) {
	w, h := picture.Bounds().Dx(), picture.Bounds().Dy()
	if w < minSide || h < minSide {
		return nil, true
	}
	gray := image.NewGray(image.Rect(0, 0, w, h)) // on white, as mail programs show it
	draw.Draw(gray, gray.Bounds(), image.White, image.Point{}, draw.Src)
	draw.Draw(gray, gray.Bounds(), picture, picture.Bounds().Min, draw.Over)
	border, ok := threshold(gray.Pix)
	if !ok {
		return nil, true
	}
	borders := []uint8{border}
	if border < 112 || border > 144 {
		borders = append(borders, 128)
	}
	p := &plane{dark: make([]bool, w*h), w: w, h: h}
	unread := false
	for _, border := range borders {
		for _, light := range []bool{false, true} {
			for i, v := range gray.Pix {
				p.dark[i] = v < border != light
			}
			found, all := p.codes()
			texts = append(texts, found...)
			unread = unread || !all
		}
	}
	return texts, !unread || len(texts) > 0
}

// threshold finds the gray between the dark and the light parts (Otsu). It is
// false for a picture of one colour.
func threshold(pixels []uint8) (uint8, bool) {
	var count [256]int
	all := 0
	for _, v := range pixels {
		count[v]++
		all += int(v)
	}
	best, first, last := 0.0, 0, 0
	under, sum := 0, 0
	for v := range 255 {
		under += count[v]
		sum += v * count[v]
		over := len(pixels) - under
		if under == 0 || over == 0 {
			continue
		}
		apart := float64(sum)/float64(under) - float64(all-sum)/float64(over)
		spread := float64(under) * float64(over) * apart * apart
		if spread > best {
			best, first = spread, v+1
		}
		if spread == best { // no picture point has a gray in between
			last = v + 1
		}
	}
	return uint8((first + last) / 2), best > 0 // #nosec G115 -- at most 255
}

type plane struct {
	dark []bool
	w, h int
}

func (p *plane) at(x, y int) bool { return p.dark[y*p.w+x] }

// corner is the middle of one of the three large squares of a code.
type corner struct{ x, y, unit float64 }

// fits says whether five stretches are those across such a square: 1 dark,
// 1 light, 3 dark, 1 light, 1 dark.
func fits(runs [5]int) bool {
	all := runs[0] + runs[1] + runs[2] + runs[3] + runs[4]
	if all < 7 {
		return false
	}
	unit := float64(all) / 7
	for i, n := range runs {
		want, off := unit, unit/2
		if i == 2 {
			want, off = 3*unit, unit
		}
		if math.Abs(float64(n)-want) > off {
			return false
		}
	}
	return true
}

// across measures the five stretches around a dark place in one direction. It
// returns the middle and the size of one unit.
func (p *plane) across(x, y, dx, dy, most int) (middle, unit float64, ok bool) {
	side := func(step int) (runs [3]int, ok bool) {
		x, y := x, y
		if step > 0 { // the place itself belongs to the other side
			x, y = x+dx, y+dy
		}
		for k := range runs {
			for x >= 0 && x < p.w && y >= 0 && y < p.h && p.at(x, y) == (k != 1) {
				if runs[k]++; runs[k] > most {
					return runs, false
				}
				x, y = x+dx*step, y+dy*step
			}
		}
		return runs, true
	}
	back, ok1 := side(-1)
	on, ok2 := side(1)
	runs := [5]int{back[2], back[1], back[0] + on[0], on[1], on[2]}
	if !ok1 || !ok2 || !fits(runs) {
		return 0, 0, false
	}
	start := x
	if dy != 0 {
		start = y
	}
	return float64(start+1-back[0]) + float64(runs[2])/2, float64(runs[0]+runs[1]+runs[2]+runs[3]+runs[4]) / 7, true
}

func (p *plane) corners() []corner {
	var found []corner
	for y := range p.h {
		var runs [5]int
		now, n := false, 0
		for x := 0; x <= p.w; x++ {
			dark := x < p.w && p.at(x, y)
			if x < p.w && dark == now {
				n++
				continue
			}
			copy(runs[:], runs[1:])
			runs[4] = n
			if now && fits(runs) {
				if c, ok := p.corner(x, y, runs, found); ok {
					if found = append(found, c); len(found) == maxCorners {
						return found
					}
				}
			}
			now, n = dark, 1
		}
	}
	return found
}

// corner looks at stretches that end before x, from top to bottom too.
func (p *plane) corner(x, y int, runs [5]int, known []corner) (corner, bool) {
	middle := float64(x-runs[4]-runs[3]) - float64(runs[2])/2
	for _, c := range known {
		if math.Abs(middle-c.x) < 3*c.unit && math.Abs(float64(y)+0.5-c.y) < 3*c.unit {
			return corner{}, false
		}
	}
	most := runs[0] + runs[1] + runs[2] + runs[3] + runs[4]
	down, tall, ok := p.across(int(middle), y, 0, 1, most)
	if !ok {
		return corner{}, false
	}
	over, wide, ok := p.across(int(middle), int(down), 1, 0, most)
	if !ok || math.Abs(wide-tall) > 0.3*max(wide, tall) {
		return corner{}, false
	}
	// In a turned code the first line can miss the middle. Each look comes nearer.
	for range 4 {
		var ok1, ok2 bool
		down, tall, ok1 = p.across(int(over), int(down), 0, 1, most)
		over, wide, ok2 = p.across(int(over), int(down), 1, 0, most)
		if !ok1 || !ok2 {
			return corner{}, false
		}
	}
	c := corner{over, down, (wide + tall) / 2}
	return c, p.whole(c)
}

// whole looks at two circles around the middle, one in the dark square and one
// in the light ring, which stay there however the code is turned. Chance makes
// the stretches of a corner in every photograph, but not these. A line through
// a turned square is longer, up to 1.41 times, so the unit can be too large.
func (p *plane) whole(c corner) bool {
	return p.misses(c, c.unit) <= 4 || p.misses(c, 0.85*c.unit) <= 4 || p.misses(c, 0.72*c.unit) <= 4
}

func (p *plane) misses(c corner, unit float64) (wrong int) {
	for i := range 24 {
		radius, angle := 2.3*unit, float64(i)*math.Pi/8
		if i >= 16 {
			radius, angle = unit, float64(i)*math.Pi/4
		}
		x, y := int(c.x+radius*math.Cos(angle)), int(c.y+radius*math.Sin(angle))
		if x < 0 || x >= p.w || y < 0 || y >= p.h || p.at(x, y) != (i >= 16) {
			wrong++
		}
	}
	return wrong
}

// codes reads every code that three corners belong to. Not all are read when
// three corners fit together and no code comes of them.
func (p *plane) codes() (texts []string, all bool) {
	corners := p.corners()
	all = len(corners) < maxCorners
	used := make([]bool, len(corners))
	tries, failed := 0, false
	for i, a := range corners {
		for j, b := range corners {
			for k, c := range corners {
				if i == j || i == k || j == k || used[i] || used[j] || used[k] {
					continue
				}
				guess, ok := p.together(a, b, c)
				if !ok {
					continue
				}
				if tries++; tries > maxTries {
					return texts, false
				}
				if text, ok := p.try(a, b, c, guess); ok {
					texts = append(texts, text)
					used[i], used[j], used[k] = true, true, true
				} else {
					failed = true
				}
			}
		}
	}
	// Every code is also tried with its sides exchanged, because some phones
	// read mirrored codes. One of the two fails, so a picture with a text in it
	// does not count as unread.
	return texts, all && (!failed || len(texts) > 0)
}

// together says whether a is the corner between b and c, and guesses the
// version of the code from their distance. Now that the angle is known, the
// circles must be at the right place, or noise would look like a code.
func (p *plane) together(a, b, c corner) (version int, ok bool) {
	ux, uy, vx, vy := b.x-a.x, b.y-a.y, c.x-a.x, c.y-a.y
	u, v := math.Hypot(ux, uy), math.Hypot(vx, vy)
	turned := max(math.Abs(ux), math.Abs(uy)) / u // what a level line makes of a square that is turned like this
	unit := (a.unit + b.unit + c.unit) / 3 * turned
	if math.Abs(u-v) > 0.2*max(u, v) || math.Abs(ux*vx+uy*vy) > 0.1*u*v {
		return 0, false
	}
	for _, one := range []corner{a, b, c} {
		if math.Abs(one.unit*turned-unit) > 0.3*unit || p.misses(one, one.unit*turned) > 4 {
			return 0, false
		}
	}
	version = int(math.Round(((u+v)/2/unit + 7 - 17) / 4))
	return version, version >= 1 && version <= 42
}

// try reads the code with a as its upper left corner. The size of a unit is
// not exact, so the versions next to the guess are tried too.
func (p *plane) try(a, b, c corner, guess int) (string, bool) {
	for _, version := range []int{guess, guess - 1, guess + 1, guess - 2, guess + 2} {
		if version < 1 || version > 40 {
			continue
		}
		size := sizeOf(version)
		span := float64(size - 7)
		place := func(x, y int) int {
			right, down := float64(x-3)/span, float64(y-3)/span
			px := int(math.Floor(a.x + right*(b.x-a.x) + down*(c.x-a.x)))
			py := int(math.Floor(a.y + right*(b.y-a.y) + down*(c.y-a.y)))
			if px < 0 || px >= p.w || py < 0 || py >= p.h {
				return -1
			}
			return py*p.w + px
		}
		if place(0, 0) < 0 || place(size-1, 0) < 0 || place(0, size-1) < 0 || place(size-1, size-1) < 0 {
			continue
		}
		// Two dotted lines between the corners show that the version is right.
		good := 0
		for i := 8; i < size-8; i++ {
			if p.dark[place(i, 6)] == (i%2 == 0) {
				good++
			}
			if p.dark[place(6, i)] == (i%2 == 0) {
				good++
			}
		}
		if good*10 < (size-16)*2*9 {
			continue
		}
		s := newSquare(size)
		for y := range s {
			for x := range s[y] {
				s[y][x] = p.dark[place(x, y)]
			}
		}
		if text, ok := s.read(); ok {
			return text, true
		}
	}
	return "", false
}
