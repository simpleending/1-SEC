package mcpgate

import (
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/redact"
)

const (
	maxRecordFile = 10 << 20 // two files are kept
	maxRecordLine = 32 << 10
	maxRecordText = 500
)

// RecordFile names the call record of a server.
func RecordFile(folder, server string) string { return filepath.Join(folder, server+".calls.jsonl") }

// entry is one line: a call, or the end of one with the same number.
type entry struct {
	Time      time.Time `json:"time"`
	Session   string    `json:"session"`
	Number    int       `json:"call"`
	Tool      string    `json:"tool,omitempty"`
	Decision  string    `json:"decision,omitempty"` // allowed, refused or observed
	Reason    string    `json:"reason,omitempty"`
	Arguments any       `json:"arguments,omitempty"`
	Result    string    `json:"result,omitempty"` // ok, error or held back
	Found     []string  `json:"found,omitempty"`  // what the call or answer holds, without the values
	Bytes     int       `json:"bytes,omitempty"`
	Millis    int64     `json:"ms,omitempty"`
}

type record struct {
	mu   sync.Mutex
	path string
	lost int // lines that could not be written
}

func (r *record) write(e entry) {
	if r.path == "" {
		return
	}
	e.Time = time.Now().UTC()
	if e.Arguments != nil {
		e.Arguments = redact.Value(e.Arguments, maxRecordText)
	}
	line := encode(e)
	if len(line) > maxRecordLine {
		e.Arguments = "[left out: too long]"
		line = encode(e)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.append(append(line, '\n')) != nil {
		r.lost++
	}
}

func (r *record) append(line []byte) error {
	if info, err := os.Stat(r.path); err == nil && info.Size() > maxRecordFile {
		if err := os.Rename(r.path, r.path+".1"); err != nil && info.Size() > 2*maxRecordFile {
			return err // another gateway keeps it open, and it may not grow for ever
		}
	}
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if info, err := f.Stat(); err == nil && info.Size() == 0 {
		_ = core.RestrictPrivatePath(r.path, false)
	}
	_, err = f.Write(line)
	if closed := f.Close(); err == nil {
		err = closed
	}
	return err
}
