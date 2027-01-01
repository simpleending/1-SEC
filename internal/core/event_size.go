package core

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

// RecordCut marks an event that was shortened, so that nobody takes it for the
// whole record.
const RecordCut = "record_cut"

// IsCut tells whether an event was shortened.
func IsCut(event *SecurityEvent) bool { return event.Details[RecordCut] == true }

// PublishShortened publishes an event. An event that is too large for the bus,
// or that cannot be written as JSON, fails the same way each time. A source that
// waits for it would stop for good, so such an event is shortened and marked.
// Every other failure is returned and can be tried again.
func PublishShortened(publish func(*SecurityEvent) error, event *SecurityEvent) error {
	err := publish(event)
	for _, limit := range []int{700 << 10, 200 << 10, 40 << 10, 0} {
		if !neverFits(err) {
			break
		}
		shorten(event, limit)
		err = publish(event)
	}
	return err
}

func neverFits(err error) bool {
	var stream *nats.APIError
	var value *json.UnsupportedValueError
	var kind *json.UnsupportedTypeError
	var written *json.MarshalerError
	return errors.Is(err, nats.ErrMaxPayload) || errors.As(err, &stream) && stream.ErrorCode == 10054 || // the stream has its own limit
		errors.As(err, &value) || errors.As(err, &kind) || errors.As(err, &written)
}

func shorten(event *SecurityEvent, limit int) {
	short := 2 << 10
	if limit == 0 {
		short = 200
	}
	for _, text := range []*string{&event.Summary, &event.Source, &event.SourceIP, &event.DestIP, &event.UserAgent, &event.RequestID} {
		if len(*text) > short {
			*text = strings.ToValidUTF8((*text)[:short], "")
		}
	}
	if year := event.Timestamp.UTC().Year(); year < 1 || year > 9999 {
		event.Timestamp = time.Now().UTC()
	}
	event.RawData = nil // the details hold what was read from it
	if limit == 0 || event.Details == nil {
		event.Details = map[string]any{}
	}
	CutLongDetails(event, limit)
	event.Details[RecordCut] = true
}

// CutLongDetails shortens the longest fields until the record fits.
func CutLongDetails(event *SecurityEvent, limit int) {
	for keep := 64 << 10; keep >= 1<<10; keep /= 4 {
		if all, err := json.Marshal(event.Details); err != nil || len(all) <= limit {
			return
		}
		for key, value := range event.Details {
			text, ok := value.(string)
			if !ok {
				encoded, err := json.Marshal(value)
				if err != nil || len(encoded) <= keep {
					continue
				}
				text = string(encoded)
			}
			if len(text) > keep {
				event.Details[key] = strings.ToValidUTF8(text[:keep], "")
				event.Details[RecordCut] = true
			}
		}
	}
	// Very many short fields: keep the shortest that fit together.
	size := map[string]int{}
	for key, value := range event.Details {
		encoded, _ := json.Marshal(map[string]any{key: value})
		size[key] = len(encoded)
	}
	for _, key := range slices.SortedFunc(maps.Keys(size), func(a, b string) int { return cmp.Compare(size[a], size[b]) }) {
		if limit -= size[key]; limit < 0 && key != RecordCut {
			delete(event.Details, key)
			event.Details[RecordCut] = true
		}
	}
}
