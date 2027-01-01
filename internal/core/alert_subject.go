package core

import (
	"crypto/sha256"
	"fmt"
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
	// Resource is the thing in question, such as a namespace or a package, with
	// the name of each field. Exceptions compare it.
	Resource string `json:"resource,omitempty"`
}

var (
	subjectUserKeys = []string{"username", "user", "user_id", "account_id"}
	subjectPathKeys = []string{"file_path", "affected_path", "path"}
	subjectHostKeys = []string{"host_id", "hostname", "syslog_hostname"}
	resourceKeys    = []string{"resource", "resource_id", "namespace", "bucket", "package_name", "package", "image", "artifact_name",
		"pipeline_name", "repository", "service_name", "vm_name", "server_name", "model_name", "driver_name"}
)

// subjectResource joins all fields that name a thing. A long name is replaced by
// its checksum, so that two long names never become the same.
func subjectResource(values map[string]any) string {
	var parts []string
	for _, key := range resourceKeys {
		text, _ := values[key].(string)
		if text = strings.TrimSpace(text); text == "" {
			continue
		}
		if len(text) > 256 || PlainText(text, 256) != text {
			text = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(text)))
		}
		parts = append(parts, key+"="+text)
	}
	return strings.Join(parts, " ")
}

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

		Resource: subjectResource(event.Details),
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
	if s.Resource == "" {
		s.Resource = subjectResource(a.Metadata)
	}
	return s
}
