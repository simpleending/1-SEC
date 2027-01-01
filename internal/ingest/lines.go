package ingest

// Log lines that arrive over HTTP, as Vector, Fluent Bit, Fluentd and curl send
// them. Plain lines go through the same reader as syslog. Records of a cloud
// service go through the reader of the json collector, but only when the caller
// says so: a program can log any text, and a line must not become a record of a
// cloud account because of what it looks like.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/collect"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// MaxLines is how many lines one request may hold.
const MaxLines = 5000

var (
	ErrTooManyLines = errors.New("a request may hold at most 5000 lines")
	ErrLineFormat   = errors.New("format must be lines or json")
)

// LineReader turns the body of a request into events.
type LineReader struct {
	syslog *SyslogServer
	mu     sync.Mutex // the json reader remembers the calls before
	cloud  *collect.JSONLogCollector
	logger zerolog.Logger
}

func NewLineReader(logger zerolog.Logger) *LineReader {
	return &LineReader{
		syslog: &SyslogServer{logger: logger}, cloud: collect.NewJSONLogCollector("http", "http"), logger: logger,
	}
}

// Read publishes every line. skipped counts the ones that hold nothing readable.
// After an error, the lines before it were taken.
func (l *LineReader) Read(ctx context.Context, body []byte, format, sender string, publish func(*core.SecurityEvent) error) (taken, skipped int, err error) {
	if format != "lines" && format != "json" {
		return 0, 0, ErrLineFormat
	}
	lines := splitBody(body)
	if len(lines) > MaxLines {
		return 0, 0, ErrTooManyLines
	}
	if format == "json" {
		l.mu.Lock()
		defer l.mu.Unlock()
	}
	for _, line := range lines {
		ok := false
		if format == "json" {
			ok = l.cloud.ReadRecord(ctx, line, func(event *core.SecurityEvent) bool {
				if err == nil {
					err = core.PublishShortened(publish, event)
				}
				return err == nil
			})
		} else if event := l.event(line, sender); event != nil {
			err, ok = core.PublishShortened(publish, event), true
		}
		if err != nil {
			return taken, skipped, err
		}
		if ok {
			taken++
		} else {
			skipped++
		}
	}
	return taken, skipped, nil
}

// splitBody gives the lines of a text, or the entries of a JSON list, which is
// what Fluent Bit sends by default.
func splitBody(body []byte) (lines [][]byte) {
	var list []json.RawMessage
	if body = bytes.TrimSpace(body); bytes.HasPrefix(body, []byte("[")) && json.Unmarshal(body, &list) == nil {
		for _, entry := range list {
			lines = append(lines, entry)
		}
		return lines
	}
	for line := range bytes.SplitSeq(body, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}

// The fields in which log shippers put the line and where it came from.
var (
	lineText = []string{"log", "message", "MESSAGE", "msg", "line"}
	lineHost = []string{"hostname", "host", "_HOSTNAME"}
	lineApp  = []string{"ident", "appname", "SYSLOG_IDENTIFIER", "container_name"}
	linePID  = []string{"pid", "procid", "_PID"}

	// A line can begin with any number. Only a time behind it makes it a header.
	numbered = regexp.MustCompile(`^\d{1,2} (?:-|\d{4}-\d\d-\d\dT\S+) `)

	isoLine = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S{0,16})\s+(\S{1,255})\s+([^\s:\[]{1,64})(?:\[(\d{1,10})\])?:\s`)
)

func (l *LineReader) event(line []byte, sender string) *core.SecurityEvent {
	raw := strings.ToValidUTF8(string(line[:min(len(line), maxSyslogRecord)]), "?")
	if line[0] == '"' { // an entry of a JSON list
		var text string
		if json.Unmarshal(line, &text) == nil {
			if raw = strings.TrimSpace(text[:min(len(text), maxSyslogRecord)]); raw == "" {
				return nil
			}
		}
	}
	var fields map[string]any
	if line[0] == '{' && json.Unmarshal(line, &fields) == nil {
		first := func(names []string) string {
			for _, name := range names {
				if text, ok := fields[name].(string); ok && strings.TrimSpace(text) != "" {
					return strings.TrimSpace(text)
				}
			}
			return ""
		}
		text := first(lineText)
		if text == "" {
			return nil // it says nothing that the reader of plain lines knows
		}
		text = text[:min(len(text), maxSyslogRecord)]
		msg := parseLine(text)
		if app := first(lineApp); app != "" {
			// The shipper knows which program wrote this. The text must not say otherwise.
			msg.AppName, msg.ProcID, msg.Hostname = app, first(linePID), cmp.Or(first(lineHost), msg.Hostname)
		}
		msg.Hostname = cmp.Or(msg.Hostname, first(lineHost))
		msg.ProcID = cmp.Or(msg.ProcID, first(linePID))
		return l.syslog.parsedEvent(msg, text, sender)
	}
	return l.syslog.parsedEvent(parseLine(raw), raw, sender)
}

// parseLine also reads the lines of a log file, which lack the number that
// syslog puts in front.
func parseLine(raw string) *syslogMessage {
	msg := parseSyslog(raw)
	if msg == nil && (raw == "" || raw[0] < '0' || raw[0] > '9' || numbered.MatchString(raw)) {
		if msg = parseSyslog("<14>" + raw); msg != nil && msg.Hostname == "" {
			msg = nil // it took any text
		}
	}
	if m := isoLine.FindStringSubmatch(raw[:min(len(raw), maxSyslogHeader)]); msg == nil && m != nil {
		msg = &syslogMessage{Facility: 1, Severity: 6, Hostname: m[2], AppName: m[3], ProcID: m[4], Message: raw[len(m[0]):]}
		if at, err := time.Parse(time.RFC3339, m[1]); err == nil {
			msg.Timestamp = &at
		}
	}
	if msg == nil {
		msg = &syslogMessage{Facility: 1, Severity: 6, Message: raw}
	}
	return msg
}
