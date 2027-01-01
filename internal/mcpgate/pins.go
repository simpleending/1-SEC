package mcpgate

// The pinned tools of one server. A tool that is new or reads differently than
// before is held back until a person approves it, also after a restart.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/redact"
)

const (
	maxTools      = 2000
	maxDefinition = 256 << 10
	maxShownText  = 4 << 10
	maxPinFile    = 32 << 20
)

// Definition is how one tool describes itself.
type Definition struct {
	Hash        string            `json:"hash"`
	Fields      map[string]string `json:"fields"` // a hash of each part, to say what changed
	Description string            `json:"description,omitempty"`
	Seen        time.Time         `json:"seen"`
}

const isNew = "is new"

// Waiting is a definition that a person has to approve.
type Waiting struct {
	Definition
	Why string `json:"why"`
}

// Pins is the file of one server.
type Pins struct {
	Complete bool                  `json:"complete"` // the first list was read to its end
	Tools    map[string]Definition `json:"tools"`
	Waiting  map[string]Waiting    `json:"waiting,omitempty"`
}

// PinFile names the file of a server.
func PinFile(folder, server string) string { return filepath.Join(folder, server+".tools.json") }

// ReadPins returns empty pins when there is no file yet.
func ReadPins(path string) (*Pins, error) {
	pins := &Pins{Tools: map[string]Definition{}, Waiting: map[string]Waiting{}}
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return pins, nil
	}
	if err == nil && info.Size() > maxPinFile {
		err = errors.New("the file is too large")
	}
	var data []byte
	if err == nil {
		data, err = os.ReadFile(path)
	}
	if err == nil {
		err = json.Unmarshal(data, pins)
	}
	if err != nil {
		return nil, fmt.Errorf("the pinned tools in %s cannot be read: %w", path, err)
	}
	if pins.Tools == nil {
		pins.Tools = map[string]Definition{}
	}
	if pins.Waiting == nil {
		pins.Waiting = map[string]Waiting{}
	}
	return pins, nil
}

// ChangePins reads, changes and writes the file. Two gateways of one server and
// a person who approves must not undo each other's change.
func ChangePins(path string, change func(*Pins) bool) (*Pins, error) {
	lock := path + ".lock"
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			defer os.Remove(lock)
			break
		}
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > 10*time.Second {
			_ = os.Remove(lock) // its owner ended without cleaning up
			continue
		}
		if time.Since(start) > 15*time.Second {
			return nil, fmt.Errorf("the pinned tools are in use: %w", err)
		}
	}
	pins, err := ReadPins(path)
	if err != nil || !change(pins) {
		return pins, err
	}
	data, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return nil, err
	}
	return pins, core.WritePrivateFile(path, data)
}

// define reads one tool of a list.
func define(raw json.RawMessage) (name string, d Definition, all string, err error) {
	if len(raw) > maxDefinition {
		return "", d, "", fmt.Errorf("its definition is larger than %d KB", maxDefinition>>10)
	}
	tool, err := parseObject(raw, "name", "title", "description", "inputSchema", "outputSchema", "annotations")
	if err != nil || !noDoubles(raw) {
		return "", d, "", errUnclear
	}
	name = str(tool["name"])
	if name == "" || len(name) > 200 || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f || r == 0xfffd }) {
		return "", d, "", errors.New("its name is empty, too long or has spaces")
	}
	d.Fields, d.Seen = map[string]string{}, time.Now().UTC().Truncate(time.Second)
	fields := make([]string, 0, len(tool))
	for field := range tool {
		if field != "_meta" && field != "icons" { // not shown to the model, and they may differ each time
			fields = append(fields, field)
		}
	}
	slices.Sort(fields)
	whole := sha256.New()
	for _, field := range fields {
		sum := sha256.Sum256(canonical(tool[field]))
		d.Fields[field] = hex.EncodeToString(sum[:8])
		fmt.Fprintf(whole, "%q%x", field, sum)
	}
	d.Hash = hex.EncodeToString(whole.Sum(nil))
	d.Description = redact.Cut(redact.Text(str(tool["description"])), maxShownText)
	return name, d, strings.Join(words(raw), "\n"), nil
}

// canonical gives the same bytes for the same value in another order.
func canonical(raw json.RawMessage) []byte {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return raw
	}
	return encode(v)
}

// words returns every text in a definition: orders can hide in a parameter.
func words(raw json.RawMessage) (out []string) {
	var v any
	_ = json.Unmarshal(raw, &v)
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			for _, name := range slices.Sorted(maps.Keys(x)) {
				out = append(out, name)
				walk(x[name])
			}
		}
	}
	walk(v)
	return out
}

// Changed names the parts that differ.
func Changed(before, now Definition) (parts []string) {
	for field, sum := range now.Fields {
		if before.Fields[field] != sum {
			parts = append(parts, field)
		}
	}
	for field := range before.Fields {
		if _, ok := now.Fields[field]; !ok {
			parts = append(parts, field+" (removed)")
		}
	}
	slices.Sort(parts)
	return parts
}

// Approve moves waiting tools to the pinned ones. No names means all.
func Approve(path string, names []string) (approved []string, err error) {
	_, err = ChangePins(path, func(p *Pins) bool {
		for name, w := range p.Waiting {
			if len(names) == 0 || slices.Contains(names, name) {
				p.Tools[name] = w.Definition
				delete(p.Waiting, name)
				approved = append(approved, name)
			}
		}
		return len(approved) > 0
	})
	slices.Sort(approved)
	return approved, err
}
