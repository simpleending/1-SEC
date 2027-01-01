package ransomware

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"
)

func TestLooksEncrypted(t *testing.T) {
	random := make([]byte, 20_000)
	source := rand.NewChaCha8([32]byte{1})
	_, _ = source.Read(random)
	random[0] = 'k' // no known format and no gpg packet begins with it
	text := []byte(strings.Repeat("An ordinary line of a report.\n", 400))
	for _, c := range []struct {
		name string
		data []byte
		want bool
	}{
		{"report.docx", random, true}, {"photo.jpg", random, true}, {"README", random, true}, {"report.docx.lockbit", text, true}, {"report.docx.q8zk", random, true},
		{"report.txt", text, false}, {"report.pdf", append([]byte("%PDF-1.7\n"), random...), false}, {"empty.txt", nil, false}, {"disk.bin", random, false},
		{"mail.gpg", append([]byte("age-encryption.org/v1\n"), random...), false},
	} {
		if got := LooksEncrypted("some/folder/"+c.name, bytes.NewReader(c.data), int64(len(c.data))); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
