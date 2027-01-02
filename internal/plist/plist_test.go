package plist

import (
	"encoding/binary"
	"strings"
	"testing"
)

// repeated is a binary property list with one text and a list that names it n times.
func repeated(text string, n int) []byte {
	data := binary.BigEndian.AppendUint32([]byte("bplist00\x5f\x12"), uint32(len(text))) // #nosec G115 -- small
	data = append(data, text...)
	list := len(data)
	data = binary.BigEndian.AppendUint32(append(data, 0xaf, 0x12), uint32(n)) // #nosec G115 -- small
	data = append(data, make([]byte, n)...)                                   // n times object 0
	table := len(data)
	data = binary.BigEndian.AppendUint32(data, 8)
	data = binary.BigEndian.AppendUint32(data, uint32(list)) // #nosec G115 -- small
	data = append(data, 0, 0, 0, 0, 0, 0, 4, 1)
	for _, n := range []int{2, 1, table} { // objects, the top one, and where the table is
		data = binary.BigEndian.AppendUint64(data, uint64(n)) // #nosec G115 -- small
	}
	return data
}

func TestOneTextNamedManyTimes(t *testing.T) {
	text := strings.Repeat("x", 100<<10)
	value, err := Parse(repeated(text, 20))
	if list, ok := value.([]any); err != nil || !ok || len(list) != 20 || list[19] != text {
		t.Fatalf("a small list was not read: %v", err)
	}
	if _, err := Parse(repeated(text, 1000)); err != ErrFormat {
		t.Errorf("a small file took 100 MB: %v", err)
	}
}
