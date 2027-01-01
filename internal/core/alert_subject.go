package core

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AlertSubject says whom or what an alert is about besides its address. The
// source reported these values; nobody verified them. Responses never use them.
type AlertSubject struct {
	User string `json:"user,omitempty"`
	Path string `json:"path,omitempty"` // of a file, never of a web address
	Host string `json:"host,omitempty"`
}

var (
	subjectUserKeys = []string{"username", "user", "user_id", "account_id"}
	subjectPathKeys = []string{"file_path", "affected_path", "path"}
	subjectHostKeys = []string{"host_id", "hostname", "syslog_hostname"}
)

func subjectText(values map[string]any, limit int, keys []string) string {
	for _, key := range keys {
		value, _ := values[key].(string)
		value = strings.TrimSpace(value)
		if value != "" && len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl) {
			return value
		}
	}
	return ""
}

func eventSubject(event *SecurityEvent) *AlertSubject {
	if event.subject != nil {
		return event.subject
	}
	s := AlertSubject{
		User: subjectText(event.Details, 256, subjectUserKeys),
		Host: subjectText(event.Details, 256, subjectHostKeys),
	}
	switch event.Type {
	case "http_request", "http_response", "api_request", "api_response": // the path is part of a web address
	default:
		s.Path = subjectText(event.Details, 1024, subjectPathKeys)
	}
	if s == (AlertSubject{}) {
		return nil
	}
	return &s
}

// Address is where the alert came from, in one spelling, or "". An address that
// cannot be read is returned as it is.
func (a *Alert) Address() string {
	text, _ := a.Metadata["source_ip"].(string)
	if ip, err := netip.ParseAddr(strings.TrimSpace(text)); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return text
}

// About joins the subject with what a module added to the alert itself.
func (a *Alert) About() (s AlertSubject) {
	if a.Subject != nil {
		s = *a.Subject
	}
	if s.User == "" {
		s.User = subjectText(a.Metadata, 256, subjectUserKeys)
	}
	if s.Path == "" {
		s.Path = subjectText(a.Metadata, 1024, subjectPathKeys)
	}
	if s.Host == "" {
		s.Host = subjectText(a.Metadata, 256, subjectHostKeys)
	}
	return s
}
