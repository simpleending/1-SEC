package qrread

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// bitWriter and encode make a code from scratch, for these tests only.
type bitWriter struct{ bits []bool }

func (b *bitWriter) put(value, n int) {
	for i := n - 1; i >= 0; i-- {
		b.bits = append(b.bits, value>>i&1 == 1)
	}
}

// part adds a piece of text in one of the three packings.
func (b *bitWriter) part(mode int, text string, version int) {
	size := 0
	if version >= 27 {
		size = 2
	} else if version >= 10 {
		size = 1
	}
	b.put(mode, 4)
	switch mode {
	case 1:
		b.put(len(text), []int{10, 12, 14}[size])
		for ; text != ""; text = text[min(3, len(text)):] {
			piece := text[:min(3, len(text))]
			var v int
			_, _ = fmt.Sscanf(piece, "%d", &v)
			b.put(v, []int{0, 4, 7, 10}[len(piece)])
		}
	case 2:
		b.put(len(text), []int{9, 11, 13}[size])
		for ; len(text) > 1; text = text[2:] {
			b.put(strings.IndexByte(letters, text[0])*45+strings.IndexByte(letters, text[1]), 11)
		}
		if text != "" {
			b.put(strings.IndexByte(letters, text[0]), 6)
		}
	case 4:
		b.put(len(text), []int{8, 16, 16}[size])
		for i := range len(text) {
			b.put(int(text[i]), 8)
		}
	}
}

func encode(t testing.TB, b *bitWriter, version, level, mask int) square {
	t.Helper()
	places := 0
	walk(version, func(int, int) { places++ })
	all, count, check := places/8, int(blockCount[level][version-1]), int(checkBytes[level][version-1])
	room := all - count*check
	if len(b.bits) > room*8 {
		t.Fatalf("%d bits do not fit into version %d", len(b.bits), version)
	}
	b.put(0, min(4, room*8-len(b.bits)))
	b.put(0, (8-len(b.bits)%8)%8)
	for pad := 0xec; len(b.bits) < room*8; pad ^= 0xec ^ 0x11 {
		b.put(pad, 8)
	}
	data := make([]byte, room)
	for i, on := range b.bits {
		if on {
			data[i/8] |= 0x80 >> (i % 8)
		}
	}
	// The polynomial that the check bytes are the rest of.
	rule := []byte{1}
	for i := range check {
		next := append(slices.Clone(rule), 0)
		for j, c := range rule {
			next[j+1] ^= mul(c, power[i])
		}
		rule = next
	}
	short, shorter := all/count-check, count-all%count
	var blocks, checks [][]byte
	for j := range count {
		n := short
		if j >= shorter {
			n++
		}
		block := data[:n]
		data = data[n:]
		rest := append(slices.Clone(block), make([]byte, check)...)
		for i := range n {
			c := rest[i]
			for k, r := range rule {
				rest[i+k] ^= mul(r, c)
			}
		}
		blocks, checks = append(blocks, block), append(checks, rest[n:])
	}
	var mixed []byte
	for _, group := range [][][]byte{blocks, checks} {
		for i := range short + 1 + check {
			for _, block := range group {
				if i < len(block) {
					mixed = append(mixed, block[i])
				}
			}
		}
	}

	size := sizeOf(version)
	s := newSquare(size)
	for i := range size {
		s[6][i], s[i][6] = i%2 == 0, i%2 == 0
	}
	marks := alignment(version)
	for i, x := range marks {
		for j, y := range marks {
			if last := len(marks) - 1; i == 0 && (j == 0 || j == last) || i == last && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					s[y+dy][x+dx] = max(dx, -dx, dy, -dy) != 1
				}
			}
		}
	}
	for _, at := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				if x, y := at[0]+dx, at[1]+dy; x >= 0 && x < size && y >= 0 && y < size {
					far := max(dx, -dx, dy, -dy)
					s[y][x] = far != 2 && far != 4
				}
			}
		}
	}
	word := formatWord(uint32([4]int{1, 0, 3, 2}[level]<<3 | mask)) // #nosec G115 -- five bits
	for i := range 15 {
		for _, at := range formatPlaces(i, size) {
			s[at[1]][at[0]] = word>>i&1 == 1
		}
	}
	s[size-8][8] = true
	if version >= 7 {
		rest := version
		for range 12 {
			rest = rest<<1 ^ (rest>>11)*0x1f25
		}
		for i, word := 0, version<<12|rest; i < 18; i++ {
			s[i/3][size-11+i%3], s[size-11+i%3][i/3] = word>>i&1 == 1, word>>i&1 == 1
		}
	}
	n := 0
	walk(version, func(x, y int) {
		on := n/8 < len(mixed) && mixed[n/8]>>(7-n%8)&1 == 1
		s[y][x] = on != masked(mask, x, y)
		n++
	})
	return s
}

func textCode(t testing.TB, text string, version, level, mask int) square {
	b := &bitWriter{}
	b.part(4, text, version)
	return encode(t, b, version, level, mask)
}

// paint draws a code with a light border of four units. Each unit has scale
// points, which need not be a whole number.
func paint(s square, scale float64, dark, light color.Color) *image.NRGBA {
	side := int(float64(len(s)+8) * scale)
	picture := image.NewNRGBA(image.Rect(0, 0, side, side))
	for y := range side {
		for x := range side {
			cx, cy := int(float64(x)/scale)-4, int(float64(y)/scale)-4
			if cx >= 0 && cy >= 0 && cx < len(s) && cy < len(s) && s[cy][cx] {
				picture.Set(x, y, dark)
			} else {
				picture.Set(x, y, light)
			}
		}
	}
	return picture
}

func turn(p *image.NRGBA) *image.NRGBA {
	n := p.Bounds().Dx()
	out := image.NewNRGBA(p.Bounds())
	for y := range n {
		for x := range n {
			out.Set(n-1-y, x, p.At(x, y))
		}
	}
	return out
}

func asPNG(t testing.TB, p image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, p); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func wantText(t *testing.T, name string, data []byte, want ...string) {
	t.Helper()
	got, complete := new(Reader).Read(data)
	if !slices.Equal(got, want) || !complete {
		t.Errorf("%s: %q complete %v, want %q", name, got, complete, want)
	}
}

// A code of another program, so that the encoder above and the reader cannot
// agree on the same mistake.
func TestCodeOfAnotherProgram(t *testing.T) {
	s := newSquare(25)
	for y, row := range strings.Fields("1fdb87f 1052d41 1754a5d 174bb5d 1752d5d 104a441 1fd557f 1c00 13fa797 142c6be 1fd0279 16235af 1050461 18a5712 19e461f 102d0ed 12cfbf6 1ed16 1fd9d51 1056f10 175abf3 1755cc3 174a99f 1043837 1fd7bc9") {
		var bits int
		if _, err := fmt.Sscanf(row, "%x", &bits); err != nil {
			t.Fatal(err)
		}
		for x := range 25 {
			s[y][x] = bits>>(24-x)&1 == 1
		}
	}
	wantText(t, "v2", asPNG(t, paint(s, 4, color.Black, color.White)), "https://evil.example/x")
}

func TestEveryVersionLevelAndMask(t *testing.T) {
	for version := 1; version <= 40; version++ {
		if testing.Short() && version > 12 {
			break
		}
		for level := range 4 {
			mask := (version + level) % 8
			b, want := &bitWriter{}, "A1:7"
			b.part(2, want, version)
			if version > 3 {
				b.part(4, "https://évil.example/", version)
				b.part(1, "0070123", version)
				want += "https://évil.example/0070123"
			}
			s := encode(t, b, version, level, mask)
			if text, ok := s.read(); !ok || text != want {
				t.Errorf("version %d level %d: %q %v", version, level, text, ok)
				continue
			}
			wantText(t, fmt.Sprint(version, level), asPNG(t, paint(s, 2, color.Black, color.White)), want)
		}
	}
	for mask := range 8 {
		wantText(t, fmt.Sprint("mask ", mask), asPNG(t, paint(textCode(t, "https://evil.example/", 5, 1, mask), 3, color.Black, color.White)), "https://evil.example/")
	}
}

func TestFormsOfAPicture(t *testing.T) {
	const want = "https://evil.example/sign-in"
	s := textCode(t, want, 4, 2, 3)
	for _, scale := range []float64{1, 2, 2.5, 3.3, 4, 5.7, 11} {
		p := paint(s, scale, color.Black, color.White)
		for quarter := range 4 {
			wantText(t, fmt.Sprint(scale, quarter), asPNG(t, p), want)
			p = turn(p)
		}
	}
	blue, cream, clear := color.NRGBA{20, 40, 120, 255}, color.NRGBA{250, 244, 220, 255}, color.NRGBA{}
	for name, p := range map[string]image.Image{
		"colours":         paint(s, 4, blue, cream),
		"white on black":  paint(s, 4, color.White, color.Black),
		"clear ground":    paint(s, 4, color.Black, clear),
		"light on white?": paint(s, 4, color.NRGBA{190, 190, 190, 255}, color.White),
	} {
		wantText(t, name, asPNG(t, p), want)
	}
	mirrored := newSquare(len(s))
	for y := range s {
		for x := range s {
			mirrored[y][x] = s[x][y]
		}
	}
	wantText(t, "mirrored", asPNG(t, paint(mirrored, 4, color.Black, color.White)), want)

	p := paint(s, 4, color.Black, color.White)
	for _, quality := range []int{50, 75, 95} {
		var b bytes.Buffer
		if err := jpeg.Encode(&b, p, &jpeg.Options{Quality: quality}); err != nil {
			t.Fatal(err)
		}
		wantText(t, fmt.Sprint("JPEG ", quality), b.Bytes(), want)
	}
	// A page with text, a frame and two codes.
	page := image.NewNRGBA(image.Rect(0, 0, 700, 400))
	for i := range page.Pix {
		page.Pix[i] = 255
	}
	for x := 20; x < 680; x++ {
		for y := 10; y < 40; y++ {
			if x/3%2 == 0 && y/5%3 == 0 {
				page.Set(x, y, color.Black)
			}
		}
	}
	other := textCode(t, "HTTPS://OTHER.EXAMPLE", 3, 0, 1)
	for name, at := range map[string]image.Point{"a": {30, 80}, "b": {400, 120}} {
		one := paint(s, 4, color.Black, color.White)
		if name == "b" {
			one = paint(other, 5, color.Black, color.White)
		}
		for y := range one.Bounds().Dy() {
			for x := range one.Bounds().Dx() {
				page.Set(at.X+x, at.Y+y, one.At(x, y))
			}
		}
	}
	got, complete := new(Reader).Read(asPNG(t, page))
	if slices.Sort(got); !complete || !slices.Equal(got, []string{"HTTPS://OTHER.EXAMPLE", want}) {
		t.Errorf("page: %q %v", got, complete)
	}
}

// spin turns a picture by any angle and makes it wider.
func spin(p image.Image, degrees, wider float64) image.Image {
	w, h := float64(p.Bounds().Dx()), float64(p.Bounds().Dy())
	side := int(math.Hypot(w, h)*wider) + 2
	out := image.NewNRGBA(image.Rect(0, 0, side, side))
	sin, cos := math.Sincos(degrees * math.Pi / 180)
	for y := range side {
		for x := range side {
			dx, dy := (float64(x)-float64(side)/2)/wider, float64(y)-float64(side)/2
			from := image.Pt(int(math.Floor(cos*dx+sin*dy+w/2)), int(math.Floor(cos*dy-sin*dx+h/2)))
			out.Set(x, y, color.White)
			if from.In(p.Bounds()) {
				out.Set(x, y, p.At(from.X, from.Y))
			}
		}
	}
	return out
}

func TestTurnedPicture(t *testing.T) {
	const want = "https://evil.example/sign-in"
	for _, version := range []int{3, 6, 12} {
		p := paint(textCode(t, want, version, 1, 3), 6, color.Black, color.White)
		for degrees := 5; degrees < 360; degrees += 10 {
			wantText(t, fmt.Sprint("version ", version, " turned by ", degrees), asPNG(t, spin(p, float64(degrees), 1)), want)
		}
		wantText(t, "turned by 45", asPNG(t, spin(p, 45, 1)), want)
		wantText(t, "wider", asPNG(t, spin(p, 0, 1.2)), want)
	}
}

func TestNoiseIsNoCode(t *testing.T) {
	for seed := range uint64(12) {
		dice := rand.New(rand.NewPCG(seed, 1))
		p := image.NewGray(image.Rect(0, 0, 600, 600))
		for i := range p.Pix {
			p.Pix[i] = uint8(min(max(128+90*dice.NormFloat64(), 0), 255))
		}
		wantText(t, fmt.Sprint("noise ", seed), asPNG(t, p))
	}
}

func TestLatinLetters(t *testing.T) {
	wantText(t, "Latin-1", asPNG(t, paint(textCode(t, "https://\xe9vil.example/stra\xdfe", 4, 1, 2), 4, color.Black, color.White)), "https://évil.example/straße")
}

func TestMovingPicture(t *testing.T) {
	palette := color.Palette{color.White, color.Black}
	frame := func(text string) *image.Paletted {
		p := image.NewPaletted(image.Rect(0, 0, 148, 148), palette)
		if text != "" {
			code := paint(textCode(t, text, 3, 0, 2), 4, color.Black, color.White)
			for y := range 148 {
				for x := range 148 {
					p.Set(x, y, code.At(x, y))
				}
			}
		}
		return p
	}
	var b bytes.Buffer
	if err := gif.EncodeAll(&b, &gif.GIF{Image: []*image.Paletted{frame(""), frame("https://evil.example/2"), frame("https://evil.example/3")}, Delay: []int{1, 1, 1}}); err != nil {
		t.Fatal(err)
	}
	wantText(t, "moving", b.Bytes(), "https://evil.example/2", "https://evil.example/3")
	for _, c := range []struct {
		pictures int
		complete bool
	}{{maxFrames, true}, {maxFrames + 1, false}} {
		many := &gif.GIF{}
		for range c.pictures {
			many.Image, many.Delay = append(many.Image, frame("")), append(many.Delay, 0)
		}
		many.Image[c.pictures-1] = frame("https://evil.example/last")
		b.Reset()
		if err := gif.EncodeAll(&b, many); err != nil {
			t.Fatal(err)
		}
		if got, complete := new(Reader).Read(b.Bytes()); complete != c.complete || len(got) == 1 != c.complete {
			t.Errorf("%d pictures: %q, complete %v", c.pictures, got, complete)
		}
	}
}

func TestDamagedCode(t *testing.T) {
	const want = "https://evil.example/with-a-logo"
	for level, spots := range []int{2, 4, 7, 9} {
		s := textCode(t, want, 5, level, 0)
		for i := range spots {
			s[20+i%3][12+i] = !s[20+i%3][12+i]
		}
		wantText(t, fmt.Sprint("level ", level), asPNG(t, paint(s, 4, color.Black, color.White)), want)
	}
	s := textCode(t, want, 5, 3, 0)
	for y := 9; y < 28; y++ {
		for x := 9; x < 37; x++ {
			s[y][x] = (x*7+y*13)%3 == 0
		}
	}
	if got, complete := new(Reader).Read(asPNG(t, paint(s, 4, color.Black, color.White))); len(got) != 0 || complete {
		t.Errorf("a code beyond repair: %q %v", got, complete)
	}
}

func TestPicturesWithoutACode(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	noise, stripes, rings := image.NewGray(image.Rect(0, 0, 300, 300)), image.NewGray(image.Rect(0, 0, 300, 300)), image.NewGray(image.Rect(0, 0, 300, 300))
	for y := range 300 {
		for x := range 300 {
			noise.Pix[y*300+x] = uint8(random.UintN(256)) // #nosec G115 -- below 256
			stripes.Pix[y*300+x] = uint8(x / 5 % 2 * 255) // #nosec G115 -- 0 or 255
			rings.Pix[y*300+x] = uint8(((x-150)*(x-150) + (y-150)*(y-150)) / 900 % 2 * 255)
		}
	}
	for name, data := range map[string][]byte{
		"noise": asPNG(t, noise), "stripes": asPNG(t, stripes), "rings": asPNG(t, rings), "one colour": asPNG(t, image.NewGray(image.Rect(0, 0, 200, 200))),
		"a dot": asPNG(t, image.NewGray(image.Rect(0, 0, 1, 1))), "text": []byte("hello"), "nothing": nil, "PDF": []byte("%PDF-1.7"), "drawing": []byte("<svg/>"),
	} {
		wantText(t, name, data)
	}
}

// sized is a PNG that says how large it is and holds almost nothing.
func sized(w, h uint32) []byte {
	head := binary.BigEndian.AppendUint32(nil, 13)
	body := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte("IHDR"), w), h)
	body = append(body, 8, 6, 0, 0, 0)
	out := append([]byte("\x89PNG\r\n\x1a\n"), append(head, body...)...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(body))
}

func TestLimitsOfPictures(t *testing.T) {
	good := asPNG(t, paint(textCode(t, "https://evil.example/", 3, 0, 0), 4, color.Black, color.White))
	var photo bytes.Buffer
	if err := jpeg.Encode(&photo, image.NewGray(image.Rect(0, 0, 64, 64)), nil); err != nil {
		t.Fatal(err)
	}
	scans := append(photo.Bytes(), bytes.Repeat([]byte("\xff\xda"), maxScans)...)
	for name, data := range map[string][]byte{
		"too many points": sized(4000, 3000), "too wide": sized(maxSide+1, 21), "a huge claim": sized(1<<31-1, 1<<31-1), "broken": sized(100, 100),
		"cut": good[:len(good)/2], "only a start": good[:12], "many scans": scans, "GIF head": []byte("GIF89a"), "JPEG head": []byte("\xff\xd8\xff"),
	} {
		if got, complete := new(Reader).Read(data); len(got) != 0 || complete {
			t.Errorf("%s: %q %v", name, got, complete)
		}
	}
	r := &Reader{used: maxAll - 100}
	if got, complete := r.Read(good); len(got) != 0 || complete {
		t.Errorf("the limit of the message: %q %v", got, complete)
	}
}

// A picture full of corners must cost little and say that not all was read.
func TestManyCorners(t *testing.T) {
	p := image.NewGray(image.Rect(0, 0, 2000, 2000))
	for y := range 2000 {
		for x := range 2000 {
			far := max(x%10-3, 3-x%10, y%10-3, 3-y%10)
			if far == 2 || far > 3 {
				p.Pix[y*2000+x] = 255
			}
		}
	}
	start := time.Now()
	if got, complete := new(Reader).Read(asPNG(t, p)); len(got) != 0 || complete {
		t.Errorf("%q %v", got, complete)
	}
	if spent := time.Since(start); spent > 20*time.Second {
		t.Errorf("it took %v", spent)
	}
}

func FuzzMessage(f *testing.F) {
	f.Add([]byte{0x40, 0x14, 0x10}, 1)
	f.Add([]byte{0x10, 0xff, 0xff, 0x20, 0xff}, 12)
	f.Add([]byte{0x7f, 0xff, 0x80, 0xff, 0xff, 0x30, 0x90}, 40)
	f.Fuzz(func(t *testing.T, data []byte, version int) {
		if text, _ := message(data, version); len(text) > 4*len(data)+8 {
			t.Errorf("%d bytes became %d", len(data), len(text))
		}
	})
}

func FuzzRead(f *testing.F) {
	f.Add(asPNG(f, paint(textCode(f, "x", 1, 0, 0), 1, color.Black, color.White)))
	f.Add([]byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"))
	f.Add(sized(50, 50))
	f.Fuzz(func(_ *testing.T, data []byte) { new(Reader).Read(data) })
}
