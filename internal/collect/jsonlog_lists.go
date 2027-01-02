package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// Cloud services deliver many records at once: CloudTrail as {"Records":[...]},
// Azure as {"records":[...]}, the command line tools as [...]. Each record in
// such a list becomes an event of its own.

const (
	maxListRecords     = 50000       // read from one line or one file
	maxListRecordBytes = 1024 * 1024 // one record, the same as one line of a log
)

var listNames = []string{"Records", "records", "Findings", "findings", "items", "value"}

// unwrap takes a record out of the envelope in which it was sent.
func unwrap(raw record) (inner record, unwrapped bool) {
	// Amazon EventBridge keeps the "aws." sources for its own services.
	if detail := raw.at("detail"); detail != nil && raw.text("detail-type") != "" && strings.HasPrefix(raw.text("source"), "aws.") {
		return detail, true
	}
	// Azure sends the audit log of a cluster as text inside its own record.
	if text, ok := raw.at("properties")["log"].(string); ok && strings.HasPrefix(raw.text("category"), "kube-audit") {
		if json.Unmarshal([]byte(text), &inner) == nil && inner != nil {
			return inner, true
		}
	}
	if inner = officeExport(raw); inner != nil {
		return inner, true
	}
	return raw, false
}

// recordList returns the records of a list, and false when the value is one
// record. A program may have a field named "items" too, so the first entry has
// to be a record that this reader knows.
func recordList(value any) ([]any, bool) {
	if list, ok := value.([]any); ok {
		return list, true
	}
	raw, _ := value.(map[string]any)
	if known(raw) {
		return nil, false
	}
	for _, name := range listNames {
		list, ok := raw[name].([]any)
		if !ok {
			continue
		}
		if len(list) == 0 {
			return nil, strings.EqualFold(name, "records")
		}
		first, _ := list[0].(map[string]any)
		if first, _ := unwrap(first); known(first) {
			return list, true
		}
	}
	return nil, false
}

func known(raw record) bool {
	return raw["eventName"] != nil || isGoogle(raw) || isAzure(raw) || isEntra(raw) || isClusterAudit(raw) || isGuardDuty(raw) || isOffice(raw) || isSecurityHub(raw)
}

// leftOut counts what this reader had to leave out, for the status.
func leftOut(ctx context.Context, records, files uint64) {
	if counters, _ := ctx.Value(fileCountersKey{}).(*fileCounters); counters != nil {
		counters.mu.Lock()
		counters.summary.RecordsLeft += records
		counters.summary.FilesLeft += files
		counters.mu.Unlock()
	}
	if w, _ := ctx.Value(sourceWitnessKey{}).(*sourceWitness); w != nil {
		w.mu.Lock()
		w.recordsLeft += records
		w.filesLeft += files
		w.mu.Unlock()
	}
}

var errTooLong = errors.New("record is too long")

// recordReader finds the records in a delivered file without holding the whole
// file in memory. It accepts a list, an object around a list, and one record
// after the other.
type recordReader struct {
	in      *bufio.Reader
	inList  bool // the next object is an entry of a list
	wrapped bool // that list is inside an object
}

// next returns one record. errTooLong means that a record was skipped; the
// reader can go on. Every other error is the end.
func (r *recordReader) next() ([]byte, error) {
	for {
		b, err := r.in.ReadByte()
		if err != nil {
			return nil, err
		}
		switch b {
		case '{':
			object, list, err := r.object()
			if list {
				r.inList, r.wrapped = true, true
				continue
			}
			return object, err
		case '[':
			if r.inList {
				return nil, errors.New("a list inside a list")
			}
			r.inList, r.wrapped = true, false
		case ']':
			if !r.inList {
				return nil, errors.New("unexpected end of a list")
			}
			if r.wrapped {
				if err := r.rest(); err != nil {
					return nil, err
				}
			}
			r.inList, r.wrapped = false, false
		case ' ', '\t', '\r', '\n', ',', 0xEF, 0xBB, 0xBF: // also the mark that Windows puts first
		default:
			return nil, errors.New("expected a JSON record")
		}
	}
}

// object reads to the end of an object whose first brace was read. It stops
// early, with list, when the object only holds a list of records.
func (r *recordReader) object() (text []byte, list bool, err error) {
	text = append(text, '{')
	depth, quoted, escaped, long := 1, false, false, false
	word, last := 0, "" // where a text began, and the last one
	for {
		b, err := r.in.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, false, err
		}
		if long = long || len(text) >= maxListRecordBytes; !long {
			text = append(text, b)
		}
		switch {
		case escaped:
			escaped = false
		case quoted && b == '\\':
			escaped = true
		case b == '"':
			if quoted = !quoted; quoted {
				word = len(text)
			} else if !long && depth == 1 && len(text)-word < 20 {
				last = string(text[word : len(text)-1])
			} else {
				last = ""
			}
		case quoted:
		case b == '{' || b == '[':
			if b == '[' && depth == 1 && !r.inList && !long && slices.Contains(listNames, last) {
				return nil, true, nil
			}
			depth++
		case b == '}' || b == ']':
			if depth--; depth == 0 {
				if long {
					return nil, false, errTooLong
				}
				return text, false, nil
			}
		}
	}
}

// rest skips what follows the list inside its object.
func (r *recordReader) rest() error {
	depth, quoted, escaped := 1, false, false
	for depth > 0 {
		b, err := r.in.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		switch {
		case escaped:
			escaped = false
		case quoted && b == '\\':
			escaped = true
		case b == '"':
			quoted = !quoted
		case quoted:
		case b == '{' || b == '[':
			depth++
		case b == '}' || b == ']':
			depth--
		}
	}
	return nil
}
