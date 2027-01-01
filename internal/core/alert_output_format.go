package core

// One alert as one syslog record (RFC 5424) with a CEF, LEEF or JSON message.
// Titles and descriptions hold text an attacker chose, so no value may end a
// record or a field.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	syslogFacility   = 16 // local0
	maxOutputTitle   = 512
	maxOutputText    = 4096
	maxSyslogRecord  = 256 << 10
	maxDatagramBytes = 65000
)

type outputAlert struct {
	id, module, kind, severity, title, description, status string
	at                                                     time.Time
	source, user, resource, techniques                     string
}

func readOutputAlert(payload map[string]interface{}) outputAlert {
	text := func(m map[string]interface{}, key string) string {
		s, _ := m[key].(string)
		return s
	}
	a := outputAlert{id: text(payload, "id"), module: text(payload, "module"), kind: text(payload, "type"),
		severity: text(payload, "severity"), title: text(payload, "title"), description: text(payload, "description"),
		status: text(payload, "status")}
	a.at, _ = time.Parse(time.RFC3339Nano, text(payload, "timestamp"))
	if a.at.IsZero() {
		a.at = time.Now()
	}
	metadata, _ := payload["metadata"].(map[string]interface{})
	if ip := net.ParseIP(text(metadata, "source_ip")); ip != nil {
		a.source = ip.String()
	}
	a.user, a.techniques = cut(text(metadata, "username"), 256), cut(text(metadata, "techniques"), 256)
	subject, _ := payload["subject"].(map[string]interface{})
	a.resource = cut(text(subject, "resource"), 1024)
	a.title, a.description = cut(a.title, maxOutputTitle), cut(a.description, maxOutputText)
	return a
}

// levels maps a severity word to syslog (0 to 7) and to CEF and LEEF (0 to 10).
func levels(severity string) (syslog, score int) {
	switch severity {
	case "CRITICAL":
		return 2, 10
	case "HIGH":
		return 3, 8
	case "MEDIUM":
		return 4, 5
	case "LOW":
		return 5, 3
	}
	return 6, 1
}

func cut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// oneLine replaces every character that could end or forge a line.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
}

var (
	cefHeader = strings.NewReplacer(`\`, `\\`, `|`, `\|`)
	cefValue  = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r\n", `\n`, "\n", `\n`, "\r", `\n`)
)

func formatCEF(a outputAlert, host string) string {
	_, score := levels(a.severity)
	var b strings.Builder
	header := func(s string) string { return cefHeader.Replace(oneLine(s)) }
	fmt.Fprintf(&b, "CEF:0|1-SEC|1-SEC|%s|%s|%s|%d|", header(Version), header(a.kind), header(a.title), score)
	sep := ""
	field := func(key, value string) {
		if value != "" {
			b.WriteString(sep + key + "=" + oneLine(cefValue.Replace(value)))
			sep = " "
		}
	}
	field("rt", strconv.FormatInt(a.at.UnixMilli(), 10))
	field("externalId", a.id)
	field("cat", a.module)
	field("dvchost", host)
	field("src", a.source)
	field("suser", a.user)
	if a.techniques != "" { // CEF has no fields of its own for these two
		field("cs1Label", "techniques")
		field("cs1", a.techniques)
	}
	if a.resource != "" {
		field("cs2Label", "resource")
		field("cs2", a.resource)
	}
	field("msg", a.description)
	return b.String()
}

// LEEF has no escape, so a value holds no tab, which separates the fields.
func formatLEEF(a outputAlert, host string) string {
	_, score := levels(a.severity)
	var b strings.Builder
	header := func(s string) string { return strings.ReplaceAll(oneLine(s), "|", "/") }
	fmt.Fprintf(&b, "LEEF:2.0|1-SEC|1-SEC|%s|%s|x09|", header(Version), header(a.kind))
	sep := ""
	field := func(key, value string) {
		if value != "" {
			b.WriteString(sep + key + "=" + oneLine(value))
			sep = "\t"
		}
	}
	field("devTime", a.at.UTC().Format("2006-01-02T15:04:05.000-0700"))
	field("devTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSSZ")
	field("sev", strconv.Itoa(score))
	field("cat", a.module)
	field("externalId", a.id)
	field("identHostName", host)
	field("src", a.source)
	field("usrName", a.user)
	field("techniques", a.techniques)
	field("resource", a.resource)
	field("title", a.title)
	field("msg", a.description)
	return b.String()
}

// header5424 allows printable ASCII without spaces only.
func header5424(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 33 || r > 126 {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	return cut(s, max)
}

// syslogRecord builds the record for one alert. It holds no line break.
func syslogRecord(payload map[string]interface{}, format string, limit int) (string, error) {
	a := readOutputAlert(payload)
	host, _ := os.Hostname()
	level, _ := levels(a.severity)
	head := fmt.Sprintf("<%d>1 %s %s 1sec %d %s - ", syslogFacility*8+level,
		a.at.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), header5424(host, 255), os.Getpid(), header5424(a.kind, 32))
	var message string
	switch format {
	case "cef":
		message = formatCEF(a, host)
	case "leef":
		message = formatLEEF(a, host)
	default:
		data, err := json.Marshal(payload) // escapes every control character
		if err == nil && len(head)+len(data) > limit {
			short := map[string]interface{}{"truncated": true, "title": a.title, "description": a.description}
			for _, key := range []string{"id", "timestamp", "module", "type", "severity", "status"} {
				short[key] = payload[key]
			}
			data, err = json.Marshal(short)
		}
		if err != nil {
			return "", err
		}
		message = string(data)
	}
	if len(head)+len(message) > limit {
		return "", fmt.Errorf("the record is larger than %d bytes", limit)
	}
	return head + message, nil
}
