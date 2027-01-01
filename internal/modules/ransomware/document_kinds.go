package ransomware

// What a file holds, judged from a few small pieces of it. Encryption leaves
// random bytes without the mark that each common file format begins with.

import (
	"bytes"
	"compress/zlib"
	"io"
	"math"
	"unicode/utf8"
)

// content is what a sample says about a file.
type content uint8

const (
	contentUnknown   content = iota // not read, empty, or too small to judge
	contentText                     // letters, also source code and tables
	contentKnown                    // begins like a common file format
	contentOther                    // no known format, but not random either
	contentEncrypted                // the format of a known encryption program
	contentRandom                   // random bytes and no known format
	contentLost                     // random now, and could be read before
)

// readable reports content that a person or a program could use before.
func (c content) readable() bool {
	return c == contentText || c == contentKnown || c == contentOther
}

const (
	sampleBlock = 4 << 10
	randomPart  = 1 << 10
	minRandom   = 128 // fewer bytes say nothing about chance
)

// sampleFile reads at most three small blocks: the start, the middle and the
// end. Nothing of them is kept.
func sampleFile(f io.ReaderAt, size int64) (content, error) {
	if size <= 0 {
		return contentUnknown, nil
	}
	buf := make([]byte, sampleBlock)
	read := func(at int64) ([]byte, error) {
		n, err := f.ReadAt(buf, at)
		if err == io.EOF {
			err = nil
		}
		return buf[:n], err
	}
	head, err := read(0)
	if err != nil || len(head) == 0 {
		return contentUnknown, err
	}
	kind := formatOf(head)
	if kind == contentKnown || kind == contentEncrypted {
		return kind, nil
	}
	// Some ransomware encrypts only parts of a file.
	for _, at := range []int64{size/2 - sampleBlock/2, size - sampleBlock} {
		if kind == contentRandom || at <= 0 {
			break
		}
		part, err := read(at)
		if err != nil {
			return contentUnknown, err
		}
		if randomBytes(part) {
			kind = contentRandom
		}
	}
	return kind, nil
}

func formatOf(head []byte) content {
	for _, m := range encryptedMarks {
		if bytes.HasPrefix(head, []byte(m)) {
			return contentEncrypted
		}
	}
	if pgpData(head) || sealedMail(head) {
		return contentEncrypted
	}
	if knownFormat(head) {
		return contentKnown
	}
	switch {
	case plainText(head):
		return contentText
	case randomBytes(head):
		return contentRandom
	case len(bytes.Trim(head, "\x00")) == 0:
		return contentUnknown // reserved space that is not written yet
	}
	return contentOther
}

// encryptedMarks begin the files of programs that people use on purpose.
// openssl is not among them, because attackers on Linux use it in scripts.
var encryptedMarks = []string{
	"age-encryption.org/", "-----BEGIN PGP MESSAGE", "-----BEGIN AGE ENCRYPTED FILE",
	"AES\x02\x00", "AES\x03\x00", // AES Crypt
	"\xc0\xb9\x07\x2e\x4f\x93\xf1\x46\xa0\x15\x79\x2c\xa1\xd9\xe8\x21", // AxCrypt
	"RCLONE\x00\x00", "\x00GITCRYPT\x00", "$ANSIBLE_VAULT;",
}

// pgpData recognizes the first packet of a file that gpg encrypted: a session
// key for a person (1) or for a password (3).
func pgpData(head []byte) bool {
	if len(head) < 24 {
		return false
	}
	tag, at := 0, 2
	switch first := head[0]; {
	case first&0xc0 == 0xc0:
		tag = int(first & 0x3f)
		if head[1] >= 192 {
			at = 3
		}
	case first&0x80 != 0:
		tag = int(first>>2) & 0xf
		at += int(first & 3)
	}
	switch tag {
	case 1:
		return head[at] == 3 && (head[at+9] <= 3 || head[at+9] == 16 || head[at+9] == 18) || head[at] == 6
	case 3: // version, cipher, way to make the key, hash
		return (head[at] >= 4 && head[at] <= 6) && head[at+1] <= 13 && head[at+2] <= 4 && head[at+3] <= 12
	}
	return false
}

// sealedMail recognizes S/MIME data that was encrypted for somebody.
func sealedMail(head []byte) bool {
	return len(head) > 32 && head[0] == 0x30 && bytes.Contains(head[:32], []byte("\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03"))
}

// formatMarks begin common files. Those shorter than four bytes are checked
// further below, because chance alone finds them too often.
var formatMarks = []string{
	"PK\x03\x04", "PK\x05\x06", "%PDF-", "\x89PNG\r\n\x1a\n", "GIF87a", "GIF89a", "II*\x00", "MM\x00*", "II+\x00", "MM\x00+", "IIU\x00", "IIRO", "MMOR", "FUJIFILM",
	"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "{\\rtf", "7z\xbc\xaf\x27\x1c", "Rar!\x1a\x07", "\xfd7zXZ\x00", "\x28\xb5\x2f\xfd", "\x04\x22\x4d\x18", "MSCF", "LZIP", "\x1f\x9d\x90", "\x5d\x00\x00", "\xff\x06\x00\x00sNaPpY", "\x89LZO", "BZ3v1", "7kSt", "zPQ",
	"OggS", "fLaC", "RIFF", "RF64", "FORM", "\x1aE\xdf\xa3", "FLV\x01", "\x00\x00\x01\xba", "\x00\x00\x01\xb3", "\x30\x26\xb2\x75\x8e\x66\xcf\x11", "\x06\x0e\x2b\x34", "MThd", "#!AMR", "caff",
	"SQLite format 3\x00", "!BDN", "\x7fELF", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\x00asm", "!<arch>", "\xed\xab\xee\xdb",
	"8BPS", "8BPB", "AC10", "AC1.", "gimp xcf", "glTF", "BLENDER", "\x00\x00\x00\x0cjP  ", "\xff\x4f\xff\x51", "\x00\x00\x00\x0cJXL ", "DDS ", "SIMPLE", "\xd7\xcd\xc6\x9a", "qoif",
	"wOFF", "wOF2", "OTTO", "ttcf", "true\x00", "\x00\x01\x00\x00\x00", "PAR1", "PAR2\x00", "ORC\x00", "Obj\x01", "ARROW1", "\x89HDF\r\n\x1a\n", "CDF\x01", "CDF\x02", "\x93NUMPY", "GGUF",
	"QFI\xfb", "KDMV", "VHDX", "vhdxfile", "conectix", "<<< ", "\x03\xd9\xa2\x9a", "PACK\x00\x00\x00", "\xfftOc", "DIRC\x00", "BEAM", "ITSF", "BOOKMOBI", "TPZ", "\x00\x01\x00\x00Standard", "\x00\x06\x15\x61", "LUKS\xba\xbe",
	"-FVE-FS-", "regf", "ElfFile\x00", "\xfc\xe8\xf0\xf2", "bplist0", "\x4c\x00\x00\x00\x01\x14\x02\x00", "ID3\x02", "ID3\x03", "ID3\x04", "borg", "BORG_SEG",
}

func knownFormat(head []byte) bool {
	for _, m := range formatMarks {
		if bytes.HasPrefix(head, []byte(m)) {
			return true
		}
	}
	at := func(off int, mark string) bool {
		return len(head) >= off+len(mark) && string(head[off:off+len(mark)]) == mark
	}
	n := len(head)
	switch {
	case at(4, "ftyp"), at(4, "moov"), at(4, "mdat"), at(4, "wide"), at(4, "free"), at(257, "ustar"), at(60, "BOOKMOBI"), at(8, "AFF4"):
		return true
	case at(0, "\xff\xd8\xff"): // JPEG
		return n > 3 && head[3] >= 0xc0 && head[3] != 0xff
	case at(0, "\x1f\x8b\x08"): // gzip, with the unused flags empty
		return n > 3 && head[3]&0xe0 == 0
	case at(0, "BZh"):
		return n > 9 && head[3] >= '1' && head[3] <= '9' && (string(head[4:10]) == "1AY&SY" || string(head[4:10]) == "\x17rE8P\x90")
	case at(0, "MZ"):
		return n >= 64 && bytes.Contains(head[64:min(n, 1024)], []byte("PE\x00\x00"))
	case at(0, "BM"):
		return n >= 18 && head[6]|head[7]|head[8]|head[9] == 0 && head[14] <= 124 && head[15]|head[16]|head[17] == 0
	case at(0, "\x00\x00\x01\x00"), at(0, "\x00\x00\x02\x00"): // icon and cursor
		return n >= 10 && head[4] > 0 && head[5] == 0 && head[9] == 0
	case n >= 2 && head[0] == 0x78 && (head[1] == 0x01 || head[1] == 0x5e || head[1] == 0x9c || head[1] == 0xda):
		return inflates(head) // zlib has a mark of two bytes only
	case n >= 4 && head[0] == 0xff && head[1]&0xe0 == 0xe0: // MPEG sound has one in each block
		return mpegSound(head)
	case n > 376 && head[0] == 0x47 && head[188] == 0x47 && head[376] == 0x47: // MPEG transport stream
		return true
	case n > 384 && head[4] == 0x47 && head[196] == 0x47 && head[388] == 0x47: // with time codes
		return true
	}
	return false
}

// plainText accepts UTF-8, UTF-16 and old 8-bit text.
func plainText(b []byte) bool {
	if bytes.HasPrefix(b, []byte("\xff\xfe")) || bytes.HasPrefix(b, []byte("\xfe\xff")) {
		zero := bytes.Count(b, []byte{0})
		return zero*4 > len(b) || byteEntropy(b) < 6.5
	}
	control := 0
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != '\f' && c != 0x1b {
			control++
		}
	}
	if control*50 > len(b) {
		return false
	}
	// The block can end in the middle of a letter.
	for cut := 0; cut < utf8.UTFMax && cut < len(b); cut++ {
		if utf8.Valid(b[:len(b)-cut]) {
			return true
		}
	}
	return byteEntropy(b) < 6.5 && len(b) >= minRandom
}

// randomFloor is a little below the lowest entropy that 3,000 samples of
// random bytes of each size had. Small samples look less random.
var randomFloor = []struct {
	size  int
	floor float64
}{{1024, 7.70}, {512, 7.42}, {384, 7.25}, {256, 6.93}, {192, 6.70}, {minRandom, 6.25}}

// randomBytes reports random data. It looks at parts of 1 KB, because
// ransomware can put a short plain header in front.
func randomBytes(b []byte) bool {
	parts, random := 0, 0
	for len(b) >= randomPart || parts == 0 && len(b) >= minRandom {
		part := b[:min(len(b), randomPart)]
		b = b[len(part):]
		parts++
		entropy := byteEntropy(part)
		for _, r := range randomFloor {
			if len(part) >= r.size {
				if entropy >= r.floor {
					random++
				}
				break
			}
		}
	}
	return random > 0 && 2*random >= parts
}

// byteEntropy is ShannonEntropy without a map, for many small blocks.
func byteEntropy(b []byte) float64 {
	var count [256]int
	for _, c := range b {
		count[c]++
	}
	sum, n := 0.0, float64(len(b))
	for _, c := range count {
		if c > 0 {
			sum -= float64(c) / n * math.Log2(float64(c)/n)
		}
	}
	return sum
}

// inflates reports compressed data that can really be unpacked.
func inflates(b []byte) bool {
	r, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return false
	}
	defer r.Close()
	n, err := io.Copy(io.Discard, io.LimitReader(r, 1<<20))
	return n > 0 && (err == nil || err == io.ErrUnexpectedEOF)
}

// mpegSound checks that the next block of MP3 or AAC sound starts where the
// first one says. Chance alone finds the start mark too often.
func mpegSound(b []byte) bool {
	next := 0
	if b[1]&0xf6 == 0xf0 { // AAC
		if len(b) < 6 {
			return false
		}
		next = int(b[3]&3)<<11 | int(b[4])<<3 | int(b[5]>>5)
	} else {
		rates := [16]int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}
		hertz, size := [4]int{44100, 48000, 32000}[b[2]>>2&3], 144000
		switch version := b[1] >> 3 & 3; version {
		case 1:
			return false
		case 0, 2: // half or a quarter of the usual speed
			rates = [16]int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160}
			hertz, size = hertz/(4-int(version)), 72000
		}
		rate := rates[b[2]>>4]
		if b[1]>>1&3 != 1 || rate == 0 || hertz == 0 { // only layer 3 is in use
			return false
		}
		next = size*rate/hertz + int(b[2]>>1&1)
	}
	return next > 6 && (next+1 >= len(b) || b[next] == 0xff && b[next+1]&0xe0 == 0xe0)
}
