package directorycheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The part of BER that LDAP uses (RFC 4511, 5.1): definite lengths and tags of
// one byte.

const maxMessage = 32 << 20

var errBER = errors.New("the server sent data that is no LDAP")

const (
	tagBool    = 0x01
	tagInt     = 0x02
	tagOctets  = 0x04
	tagEnum    = 0x0a
	tagSeq     = 0x30
	tagSet     = 0x31
	longLength = 0x80
)

func ber(tag byte, parts ...[]byte) []byte {
	size := 0
	for _, p := range parts {
		size += len(p)
	}
	out := []byte{tag}
	if size < longLength {
		out = append(out, byte(size))
	} else {
		out = append(out, longLength|4)
		out = binary.BigEndian.AppendUint32(out, uint32(size)) // #nosec G115 -- what is sent is small
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func berText(tag byte, text string) []byte { return ber(tag, []byte(text)) }

func berInt(tag byte, n int64) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(n)) // #nosec G115 -- the bits are kept
	for len(b) > 1 && (b[0] == 0 && b[1] < 0x80 || b[0] == 0xff && b[1] >= 0x80) {
		b = b[1:]
	}
	return ber(tag, b)
}

func berBool(v bool) []byte {
	if v {
		return []byte{tagBool, 1, 0xff}
	}
	return []byte{tagBool, 1, 0}
}

// header reads a tag and a length from the front.
func header(data []byte) (tag byte, size int, rest []byte, err error) {
	if len(data) < 2 || data[0]&0x1f == 0x1f {
		return 0, 0, nil, errBER
	}
	tag, size, rest = data[0], int(data[1]), data[2:]
	if size >= longLength {
		n := size - longLength
		if n < 1 || n > 4 || len(rest) < n {
			return 0, 0, nil, errBER
		}
		size = 0
		for _, b := range rest[:n] {
			size = size<<8 | int(b)
		}
		rest = rest[n:]
	}
	if size < 0 || size > maxMessage {
		return 0, 0, nil, fmt.Errorf("the server sent a message of more than %d MiB", maxMessage>>20)
	}
	return tag, size, rest, nil
}

// berReader takes one value after the other. After an error it gives nothing.
type berReader struct {
	data []byte
	err  error
}

func (r *berReader) more() bool { return r.err == nil && len(r.data) > 0 }

func (r *berReader) peek() byte {
	if !r.more() {
		return 0
	}
	return r.data[0]
}

func (r *berReader) any() (tag byte, value []byte) {
	if r.err != nil {
		return 0, nil
	}
	tag, size, rest, err := header(r.data)
	if err == nil && size > len(rest) {
		err = errBER
	}
	if err != nil {
		r.err, r.data = err, nil
		return 0, nil
	}
	value, r.data = rest[:size], rest[size:]
	return tag, value
}

func (r *berReader) take(want byte) []byte {
	tag, value := r.any()
	if r.err == nil && tag != want {
		r.err, r.data = errBER, nil
		return nil
	}
	return value
}

func (r *berReader) in(want byte) *berReader {
	value := r.take(want)
	return &berReader{data: value, err: r.err}
}

func (r *berReader) int(want byte) int64 {
	value := r.take(want)
	if r.err != nil {
		return 0
	}
	if len(value) < 1 || len(value) > 8 {
		r.err, r.data = errBER, nil
		return 0
	}
	n := int64(int8(value[0])) // #nosec G115 -- the sign is wanted
	for _, b := range value[1:] {
		n = n<<8 | int64(b)
	}
	return n
}

// readMessage reads one whole value from a connection, and not one byte more:
// what follows the answer to StartTLS must not be taken for data.
func readMessage(r io.Reader) ([]byte, error) {
	head := make([]byte, 2, 6)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if n := int(head[1]) - longLength; n > 0 && n <= 4 {
		head = head[:2+n]
		if _, err := io.ReadFull(r, head[2:]); err != nil {
			return nil, err
		}
	}
	tag, size, _, err := header(head)
	if err != nil {
		return nil, err
	}
	if tag != tagSeq {
		return nil, errBER
	}
	// The length is only a claim, so the memory grows with what really comes.
	value, err := io.ReadAll(io.LimitReader(r, int64(size)))
	if err == nil && len(value) < size {
		err = io.ErrUnexpectedEOF
	}
	return value, err
}
