package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// The alert list is kept in memory, and the embedded store keeps every alert
// for 30 days. A start reads the newest ones back into the list. They are only
// shown: no webhook, response or publication runs a second time. What a person
// changed since is in a small file next to the store.

const (
	alertChangesFile    = "alert-changes.jsonl"
	alertRestoreTimeout = 10 * time.Second
)

type alertChange struct {
	ID       string     `json:"id,omitempty"`
	Status   string     `json:"status,omitempty"`
	Severity string     `json:"severity,omitempty"`
	Deleted  bool       `json:"deleted,omitempty"`
	Cleared  *time.Time `json:"cleared,omitempty"` // the whole list, at this time
}

// alertChanges saves changes. Its lock is taken before the list's own lock, so
// the file has the same order as the list. Without a path nothing is saved.
type alertChanges struct {
	mu     sync.Mutex
	path   string
	logger zerolog.Logger
}

func (c *alertChanges) save(change alertChange) {
	if c.path == "" {
		return
	}
	line, err := json.Marshal(change)
	if err == nil {
		var f *os.File
		if f, err = os.OpenFile(c.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, err = f.Write(append(line, '\n'))
			err = errors.Join(err, f.Close())
		}
	}
	if err != nil {
		c.logger.Warn().Err(err).Msg("this change to the alert list is lost at the next restart")
	}
}

func readAlertChanges(path string) (byID map[string]alertChange, cleared time.Time, err error) {
	byID = map[string]alertChange{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return byID, cleared, nil
	}
	if err != nil {
		return byID, cleared, err
	}
	for s := bufio.NewScanner(bytes.NewReader(data)); s.Scan(); {
		var next alertChange
		if json.Unmarshal(s.Bytes(), &next) != nil {
			continue // a line cut off by a power loss
		}
		if next.Cleared != nil {
			cleared = *next.Cleared
			continue
		}
		merged := byID[next.ID]
		merged.ID = next.ID
		if next.Status != "" {
			merged.Status = next.Status
		}
		if next.Severity != "" {
			merged.Severity = next.Severity
		}
		merged.Deleted = merged.Deleted || next.Deleted
		byID[next.ID] = merged
	}
	return byID, cleared, nil
}

// decodeStoredAlert reads an alert from the store. Its status is a label there.
func decodeStoredAlert(data []byte) (*Alert, string, error) {
	wire := struct {
		*Alert
		StatusLabel string              `json:"status"`
		NamesInText map[string][]string `json:"names_in_text"`
	}{Alert: new(Alert)}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber() // large numbers in the metadata stay exact
	if err := d.Decode(&wire); err != nil {
		return nil, "", err
	}
	if wire.ID == "" {
		return nil, "", errors.New("stored alert has no ID")
	}
	wire.Alert.namesInText = wire.NamesInText
	return wire.Alert, wire.StatusLabel, nil
}

// restore fills the empty list from the store of this engine and starts saving
// changes. It runs before anything can raise an alert.
func (p *AlertPipeline) restore(bus *EventBus) (int, error) {
	path := filepath.Join(bus.dataDir, alertChangesFile)
	changes, cleared, err := readAlertChanges(path)
	if err != nil {
		return 0, fmt.Errorf("reading saved changes: %w", err) // showing deleted alerts again would be wrong
	}
	p.changes.mu.Lock()
	defer p.changes.mu.Unlock()
	p.changes.path, p.changes.logger = path, p.logger

	var keep []byte
	if !cleared.IsZero() {
		line, _ := json.Marshal(alertChange{Cleared: &cleared})
		keep = append(line, '\n')
	}
	kept := map[string]bool{}
	stored, err := bus.storedAlerts(max(1000, 4*p.maxStore), func(data []byte) { // some of them were deleted
		id := storedField(data, "id")
		if change, ok := changes[id]; ok && !kept[id] {
			kept[id] = true
			line, _ := json.Marshal(change)
			keep = append(append(keep, line...), '\n')
		}
	})
	if err != nil {
		return 0, err
	}
	p.mu.Lock()
	seen := map[string]bool{}
	for _, msg := range stored {
		alert, label, err := decodeStoredAlert(msg.Data)
		if err != nil || seen[alert.ID] {
			continue
		}
		seen[alert.ID] = true
		alert.Status, _ = ParseAlertStatus(label)
		change, changed := changes[alert.ID]
		if changed {
			if status, ok := ParseAlertStatus(change.Status); ok {
				alert.Status = status
			}
			if change.Severity != "" {
				alert.Severity = ParseSeverity(change.Severity)
			}
		}
		if at, err := msg.Metadata(); change.Deleted || err != nil || !at.Timestamp.After(cleared) {
			continue
		}
		alert.alertStreamStored = true
		p.storeLocked(alert)
	}
	count := len(p.alerts)
	p.mu.Unlock()
	// Forget changes of alerts that the store no longer has.
	if len(changes) > 0 {
		if err := WritePrivateFile(path, keep); err != nil {
			p.logger.Warn().Err(err).Msg("the file with alert changes was not tidied up")
		}
	}
	return count, nil
}

// storedField reads a text at the top of a stored alert without decoding it all.
// A quote inside another text is escaped, so the name matches only as a name.
func storedField(data []byte, name string) string {
	_, rest, _ := bytes.Cut(data, []byte(`"`+name+`":"`))
	value, _, _ := bytes.Cut(rest, []byte{'"'})
	return string(value)
}

// storedAlerts returns stored alerts, oldest first. When there are more than
// limit, a flood of one kind gives way first, as in the running engine. It
// shows each one to look, also those that give way.
func (b *EventBus) storedAlerts(limit int, look func(data []byte)) ([]*nats.Msg, error) {
	info, err := b.js.StreamInfo(alertStreamName)
	if err != nil {
		return nil, fmt.Errorf("opening stored alerts: %w", err)
	}
	last := info.State.LastSeq
	if info.State.Msgs == 0 {
		return nil, nil
	}
	sub, err := b.js.SubscribeSync("sec.alerts.>", nats.BindStream(alertStreamName), nats.OrderedConsumer(), nats.StartSequence(info.State.FirstSeq))
	if err != nil {
		return nil, fmt.Errorf("reading stored alerts: %w", err)
	}
	defer sub.Unsubscribe()
	var out []*nats.Msg
	for {
		msg, err := sub.NextMsg(alertRestoreTimeout)
		if err != nil {
			return nil, fmt.Errorf("reading stored alerts: %w", err)
		}
		at, err := msg.Metadata()
		if err != nil {
			return nil, fmt.Errorf("reading stored alerts: %w", err)
		}
		look(msg.Data)
		if len(out) >= limit {
			out = dropFairly(out, max(1, limit/4), func(m *nats.Msg) (string, string) {
				return m.Subject + "\x00" + storedField(m.Data, "type"), storedField(m.Data, "source_ip")
			})
		}
		out = append(out, msg)
		if at.Sequence.Stream >= last {
			return out, nil
		}
	}
}
