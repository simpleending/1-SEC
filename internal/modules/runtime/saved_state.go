package runtime

// Keeps what a watch has learned between two starts of the engine.

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/1sec-project/1sec/internal/core"
)

var maxSavedState int64 = 512 << 20 // before packing; changed by a test

// savedState is one file with a seal. The seal shows that something other than
// the engine wrote or removed the file. The key lies beside it, so a person with
// administrator rights who studies 1-SEC can still forge one.
type savedState struct {
	file string // empty: kept in memory only
	key  []byte
	last [sha256.Size]byte // the file as it was last read or written here
}

// How a saved file was found.
const (
	savedFirst   = "first"   // nothing was ever saved
	savedKept    = "kept"    // as the engine left it
	savedChanged = "changed" // written by somebody else
	savedGone    = "gone"    // removed by somebody else
)

func openSavedState(cfg *core.Config, name string) *savedState {
	s := &savedState{}
	// Without a data folder, as in a test, nothing is saved.
	if info, err := os.Stat(cfg.Bus.DataDir); cfg.Bus.DataDir != "" && err == nil && info.IsDir() {
		s.file = filepath.Join(cfg.Bus.DataDir, "runtime", name+".baseline")
	}
	return s
}

func (s *savedState) seal(data []byte) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// mark turns a line into a short value that only this engine can compute, so
// that the saved file cannot be used to guess what the line says.
func (s *savedState) mark(line string) string { return s.seal([]byte(line))[:16] }

// load reads the file into out and says how it was found. On an error the watch
// keeps what it learns in memory.
func (s *savedState) load(out any) (found string, err error) {
	if s.file == "" {
		return savedFirst, s.newKey()
	}
	if err := os.MkdirAll(filepath.Dir(s.file), 0o700); err != nil {
		return savedFirst, errors.Join(err, s.newKey())
	}
	if err := core.RestrictPrivatePath(filepath.Dir(s.file), true); err != nil {
		return savedFirst, errors.Join(err, s.newKey())
	}
	text, keyErr := os.ReadFile(s.file + ".key")
	key, badKey := hex.DecodeString(string(text))
	if len(key) != sha256.Size {
		badKey = errors.New("the key has the wrong length")
	}
	data, err := os.ReadFile(s.file)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return savedFirst, errors.Join(err, s.newKey())
	}
	hasKey := keyErr == nil && badKey == nil
	if !hasKey {
		if err := s.newKey(); err != nil {
			return savedFirst, err
		}
		if missing && errors.Is(keyErr, fs.ErrNotExist) {
			// An empty record, so that a start that ends before the first pass
			// is done does not look as if somebody had removed it.
			_, err := s.save(out)
			return savedFirst, err
		}
		if missing {
			return savedGone, nil
		}
		_ = unpack(data, out)
		return savedChanged, nil
	}
	s.key = key
	if missing {
		return savedGone, nil
	}
	s.last = sha256.Sum256(data)
	seal, body, _ := bytes.Cut(data, []byte("\n"))
	if !hmac.Equal(seal, []byte(s.seal(body))) {
		_ = unpack(data, out)
		return savedChanged, nil
	}
	if err := unpack(data, out); err != nil {
		return savedFirst, nil // the seal is right, so this engine wrote it: learn again
	}
	return savedKept, nil
}

func unpack(data []byte, out any) error {
	_, body, _ := bytes.Cut(data, []byte("\n"))
	packed, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return err
	}
	return json.NewDecoder(io.LimitReader(packed, maxSavedState)).Decode(out)
}

func (s *savedState) newKey() error {
	s.key = make([]byte, sha256.Size)
	if _, err := rand.Read(s.key); err != nil {
		return err
	}
	if s.file == "" {
		return nil
	}
	return core.WritePrivateFile(s.file+".key", []byte(hex.EncodeToString(s.key)))
}

// save replaces the file. touched is true when somebody else changed or removed
// it since this engine last looked.
func (s *savedState) save(value any) (touched bool, err error) {
	if s.file == "" {
		return false, nil
	}
	if s.last != [sha256.Size]byte{} {
		now, readErr := os.ReadFile(s.file)
		touched = errors.Is(readErr, fs.ErrNotExist) || readErr == nil && sha256.Sum256(now) != s.last
	}
	var body bytes.Buffer
	packed := gzip.NewWriter(&body)
	if err := json.NewEncoder(&boundedWriter{packed, maxSavedState}).Encode(value); err != nil {
		return touched, err
	}
	if err := packed.Close(); err != nil {
		return touched, err
	}
	data := append([]byte(s.seal(body.Bytes())+"\n"), body.Bytes()...)
	if err := core.WritePrivateFile(s.file, data); err != nil {
		return touched, err
	}
	s.last = sha256.Sum256(data)
	return touched, nil
}

// boundedWriter refuses a record that would be too large to read again.
type boundedWriter struct {
	to   io.Writer
	left int64
}

func (b *boundedWriter) Write(p []byte) (int, error) {
	if b.left -= int64(len(p)); b.left < 0 {
		return 0, errors.New("the record is too large")
	}
	return b.to.Write(p)
}

// reportTouched says that the record of a watch is not as the engine left it.
func (w *Watcher) reportTouched(what, file, found string) {
	text := "was changed by something other than 1-SEC"
	if found == savedGone {
		text = "was removed"
	}
	text = "The saved record of " + what + " " + text + ": " + file + ". Somebody may want to hide a change. Compare this computer with a backup or another computer. Restoring an old copy of the data folder does this too. MITRE ATT&CK T1562.001."
	event := core.NewSecurityEvent(ModuleName, "watch_record_changed", core.SeverityHigh, text)
	event.Source, event.ObservationOnly = "runtime_saved_record", true
	event.Details["path"], event.Details["found"] = file, found
	w.raiseAlert(event, core.SeverityHigh, "Saved Record Of 1-SEC Was Changed", text, "watch_record_changed")
}
