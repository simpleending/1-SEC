package ransomware

import (
	"io"
	"strings"
)

// LooksEncrypted says that a file probably holds nothing a person can use: it
// has the name that ransomware gives, or random bytes under a name that does not
// fit them. It reads three small blocks, as the document watch does, and it can be wrong.
func LooksEncrypted(name string, f io.ReaderAt, size int64) bool {
	if isRansomwareExtension(name) {
		return true
	}
	ending := strings.ToLower(pathExtension(name))
	kind, err := sampleFile(f, size)
	return err == nil && kind == contentRandom && (ending == "" || readableEndings[ending] || strangeEnding(ending))
}
