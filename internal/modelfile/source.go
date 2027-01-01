package modelfile

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	errLimit   = errors.New("it is too large to read completely")
	errNotRead = errors.New("not read")
)

// source reads forward through a file or through what comes out of a packed
// part. In a file it jumps over weights instead of reading them.
type source struct {
	r    *bufio.Reader
	at   io.ReaderAt // nil for a packed part
	pos  int64
	size int64 // -1 when it is not known
}

func atSource(at io.ReaderAt, size int64) *source {
	return sectionOf(at, 0, size, 64<<10)
}

func sectionOf(at io.ReaderAt, from, size int64, buffer int) *source {
	part := io.NewSectionReader(at, from, size)
	return &source{r: bufio.NewReaderSize(part, buffer), at: part, size: size}
}

// packedSource reads what comes out of a packed part and takes it from the
// limit that all parts of the file share.
// The size is what the archive says, or -1.
func (s *scan) packedSource(r io.Reader, size int64) *source {
	buffer := 64 << 10
	if size >= 0 {
		buffer = int(min(max(size+1, 1<<10), 64<<10))
	}
	return &source{r: bufio.NewReaderSize(&limited{r, &s.limits.Unpacked}, buffer), size: -1}
}

type limited struct {
	r    io.Reader
	left *int64
}

func (l *limited) Read(p []byte) (int, error) {
	if *l.left <= 0 {
		return 0, errLimit
	}
	n, err := l.r.Read(p[:min(int64(len(p)), *l.left)])
	*l.left -= int64(n)
	return n, err
}

func (s *source) peek(n int) []byte {
	b, _ := s.r.Peek(n)
	return b
}

// broken gives the error of a packed part that is damaged or too large.
func (s *source) broken() error {
	_, err := s.r.Peek(512)
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, bufio.ErrBufferFull) {
		return nil
	}
	return early(err)
}

// done is true at the end. An error of the packed stream shows at the next read.
func (s *source) done() bool {
	_, err := s.r.Peek(1)
	return errors.Is(err, io.EOF)
}

func (s *source) byte() (byte, error) {
	b, err := s.r.ReadByte()
	if err != nil {
		return 0, early(err)
	}
	s.pos++
	return b, nil
}

func (s *source) bytes(n int64) ([]byte, error) {
	if n < 0 || s.size >= 0 && n > s.size-s.pos {
		return nil, io.ErrUnexpectedEOF
	}
	// A length in the file is a claim. Memory grows only with what really comes.
	var b bytes.Buffer
	got, err := io.CopyN(&b, s.r, n)
	s.pos += got
	return b.Bytes(), early(err)
}

// text keeps at most keep bytes of a text of n bytes.
func (s *source) text(n, keep int64) (string, error) {
	b, err := s.bytes(min(n, keep))
	if err == nil && n > keep {
		err = s.skip(n - keep)
	}
	return string(b), err
}

// line reads up to a newline. Python's loader has no limit there, but names
// and numbers are short.
func (s *source) line() (string, error) {
	var line strings.Builder
	for line.Len() < 1<<20 {
		b, err := s.byte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return line.String(), nil
		}
		line.WriteByte(b)
	}
	return "", errors.New("a line without an end")
}

func (s *source) skip(n int64) error {
	if n < 0 {
		return errors.New("a length below zero")
	}
	if s.at != nil {
		if n > s.size-s.pos {
			s.pos = s.size
			s.r.Reset(strings.NewReader(""))
			return io.ErrUnexpectedEOF
		}
		if n > int64(s.r.Buffered()) {
			s.pos += n
			s.r.Reset(io.NewSectionReader(s.at, s.pos, s.size-s.pos))
			return nil
		}
	}
	got, err := io.CopyN(io.Discard, s.r, n)
	s.pos += got
	return early(err)
}

// part gives the next n bytes as a source of their own and steps over them.
func (s *source) part(n int64) (*source, error) {
	if s.at != nil {
		from := s.pos
		if err := s.skip(n); err != nil {
			return nil, err
		}
		return atSource(io.NewSectionReader(s.at, from, n), n), nil
	}
	if n > maxInMemory {
		if err := s.skip(n); err != nil {
			return nil, err
		}
		return nil, errLimit
	}
	b, err := s.bytes(n)
	if err != nil {
		return nil, err
	}
	return atSource(bytes.NewReader(b), n), nil
}

// inMemory makes a packed part readable from both ends.
func (s *source) inMemory() (*source, error) {
	if s.at != nil {
		return s, nil
	}
	b, err := io.ReadAll(io.LimitReader(s.r, maxInMemory+1))
	if err != nil {
		return nil, early(err)
	}
	if len(b) > maxInMemory {
		return nil, errLimit
	}
	return atSource(bytes.NewReader(b), int64(len(b))), nil
}

func (s *source) uint(order binary.ByteOrder, n int) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(s.r, b[:n]); err != nil {
		return 0, early(err)
	}
	s.pos += int64(n)
	switch n {
	case 1:
		return uint64(b[0]), nil
	case 2:
		return uint64(order.Uint16(b[:])), nil
	case 4:
		return uint64(order.Uint32(b[:])), nil
	}
	return order.Uint64(b[:]), nil
}

// early turns the end of the data in the middle of something into one error.
func early(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func atByte(pos int64, format string, args ...any) error {
	return fmt.Errorf("byte %d: %w", pos, fmt.Errorf(format, args...))
}
