package network

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Sensors, domain controllers and log shippers write the same Kerberos facts
// under different names. These readers accept the common ones.

func firstDetail(event *core.SecurityEvent, keys ...string) string {
	for _, key := range keys {
		if value := getStringDetail(event, key); value != "" {
			if len(value) > 512 {
				value = value[:512]
			}
			return value
		}
	}
	return ""
}

// kerberosTicket is TGS for a request for a service and TGT for the ticket that
// gives all others. A first sign-in (AS-REQ) stays as written: the end time that
// it asks for is often far in the future and means nothing.
func kerberosTicket(event *core.SecurityEvent) string {
	said := strings.ToUpper(firstDetail(event, "ticket_type", "kerberos_message", "krb_message_type", "message_type", "msg_type", "request_type"))
	said = strings.TrimSuffix(strings.TrimSuffix(said, "-REQ"), "-REP")
	said = strings.NewReplacer("_", " ", "-", " ").Replace(said)
	switch {
	case said == "TGS", said == "SERVICE", strings.Contains(said, "SERVICE TICKET"):
		return "TGS"
	case said == "TGT", strings.Contains(said, "TICKET GRANTING TICKET"):
		return "TGT"
	}
	switch firstDetail(event, "event_id", "windows_event_id") {
	case "4769":
		return "TGS"
	case "4768":
		return "TGT"
	}
	return said
}

func kerberosRecord(event *core.SecurityEvent) bool {
	said := strings.ToLower(firstDetail(event, "auth_protocol") + " " + firstDetail(event, "protocol"))
	if strings.Contains(said, "kerberos") || strings.Contains(said, "krb5") || getStringDetail(event, "ticket_type") != "" {
		return true
	}
	ticket := kerberosTicket(event)
	return (ticket == "TGS" || ticket == "TGT") && kerberosEncryption(event) != ""
}

func kerberosEncryption(event *core.SecurityEvent) string {
	value := strings.ToLower(firstDetail(event, "encryption_type", "ticket_encryption_type", "ticket_encryption", "TicketEncryptionType", "etype", "cipher", "encryption"))
	switch value {
	case "0x17", "0x18", "23", "24":
		return "rc4"
	}
	if strings.Contains(value, "rc4") || strings.Contains(value, "arcfour") {
		return "rc4"
	}
	return value
}

func kerberosService(event *core.SecurityEvent) string {
	return firstDetail(event, "service_name", "spn", "service_principal_name", "sname", "ServiceName", "target_spn", "target_service", "service")
}

func kerberosUser(event *core.SecurityEvent) string {
	return firstDetail(event, "username", "user", "client_principal", "TargetUserName", "account_name", "account")
}

// computerService is a ticket for a computer or for the domain itself. Their
// passwords are long and random, so nobody can guess them from a ticket.
func computerService(name string) bool {
	name, _, _ = strings.Cut(strings.ToLower(name), "@")
	return strings.HasSuffix(name, "$") || name == "krbtgt" || strings.HasPrefix(name, "krbtgt/")
}

const (
	longestTicket  = 10*time.Hour + 5*time.Minute // the Windows default is 10 hours
	longestRenewal = 31 * 24 * time.Hour          // the Windows default is 7 days
)

var spokenSpan = regexp.MustCompile(`(?i)^\s*(\d{1,12})\s*(seconds?|secs?|s|minutes?|mins?|hours?|hrs?|h|days?|d|weeks?|w|months?|years?|yrs?|y)\s*$`)

// span reads "10h", "9h59m", "10 years" or a number of the given unit. Unknown
// text is 0. Very large values are kept at two hundred years.
func span(text string, unit time.Duration) time.Duration {
	const longest = 200 * 365 * 24 * time.Hour
	if len(text) > 64 {
		return 0
	}
	text = strings.TrimSpace(text)
	if n, err := strconv.ParseFloat(text, 64); err == nil {
		if n <= 0 || n != n {
			return 0
		}
		return time.Duration(min(n*float64(unit), float64(longest)))
	}
	if d, err := time.ParseDuration(text); err == nil {
		return d
	}
	m := spokenSpan.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseFloat(m[1], 64)
	var one time.Duration
	switch word := strings.ToLower(m[2]); {
	case strings.HasPrefix(word, "s"):
		one = time.Second
	case strings.HasPrefix(word, "mo"):
		one = 30 * 24 * time.Hour
	case strings.HasPrefix(word, "m"):
		one = time.Minute
	case strings.HasPrefix(word, "h"):
		one = time.Hour
	case strings.HasPrefix(word, "d"):
		one = 24 * time.Hour
	case strings.HasPrefix(word, "w"):
		one = 7 * 24 * time.Hour
	default:
		one = 365 * 24 * time.Hour
	}
	return time.Duration(min(n*float64(one), float64(longest)))
}

func ticketTime(event *core.SecurityEvent, keys ...string) time.Time {
	text := firstDetail(event, keys...)
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "01/02/2006 15:04:05", "1/2/2006 3:04:05 PM"} {
		if at, err := time.Parse(layout, text); err == nil {
			return at
		}
	}
	return time.Time{}
}

// impossibleTicket returns how a ticket granting ticket breaks the limits of a
// Windows domain, or "". Forged tickets often last ten years.
func impossibleTicket(event *core.SecurityEvent) string {
	lives := time.Duration(0)
	for _, field := range []struct {
		key  string
		unit time.Duration
	}{
		{"ticket_lifetime", time.Second}, {"ticket_lifetime_seconds", time.Second}, {"ticket_lifetime_minutes", time.Minute},
		{"ticket_lifetime_hours", time.Hour}, {"ticket_lifetime_days", 24 * time.Hour}, {"ticket_duration", time.Second}, {"ticket_validity", time.Second},
	} {
		lives = max(lives, span(getStringDetail(event, field.key), field.unit))
	}
	start := ticketTime(event, "ticket_start", "ticket_start_time", "start_time", "valid_from")
	if end := ticketTime(event, "ticket_end", "ticket_end_time", "end_time", "valid_until", "valid_to"); !start.IsZero() && !end.IsZero() {
		lives = max(lives, end.Sub(start))
	}
	if lives > longestTicket {
		return spanText(lives)
	}
	renews := span(firstDetail(event, "renew_lifetime", "ticket_renew_lifetime", "renewable_lifetime"), time.Second)
	if until := ticketTime(event, "renew_till", "renew_until", "ticket_renew_till"); !start.IsZero() && !until.IsZero() {
		renews = max(renews, until.Sub(start))
	}
	if renews > longestRenewal {
		return spanText(renews) + " with renewal"
	}
	return ""
}

func spanText(d time.Duration) string {
	switch {
	case d >= 2*365*24*time.Hour:
		return strconv.Itoa(int(d/(365*24*time.Hour))) + " years"
	case d >= 48*time.Hour:
		return strconv.Itoa(int(d/(24*time.Hour))) + " days"
	}
	return strconv.Itoa(int(d/time.Hour)) + " hours"
}

var (
	// replicationAPI is the Windows interface for copying the directory, by
	// name or by its identifier. Some of its calls only look up names.
	replicationAPI = regexp.MustCompile(`(?i)\b(drsuapi|ms-drsr|e3514235-4b06-11d1-ab04-00c04fc2dcd2)\b`)
	lookupCall     = regexp.MustCompile(`(?i)\b(IDL_)?(DRS|Ds)_?(CrackNames|Bind|Unbind|GetDomainControllerInfo|DomainControllerInfo|WriteAccountSpn|WriteSPN|GetMemberships\d?|ListSites|ListServers\w*|GetNT4ChangeLog|QuerySitesByCost)\b`)
)

var replicationKeys = []string{"technique", "method", "operation", "rpc_operation", "rpc_method", "rpc_call", "function", "protocol", "interface", "rpc_interface", "interface_uuid", "rpc_uuid", "uuid", "service_name", "endpoint", "named_pipe"}

// replicationFacts collects what a record says about the call that it made.
func replicationFacts(event *core.SecurityEvent) string {
	var said strings.Builder
	for _, key := range replicationKeys {
		if value := getStringDetail(event, key); value != "" && said.Len() < 1000 {
			said.WriteString(value[:min(len(value), 200)])
			said.WriteByte(' ')
		}
	}
	return said.String()
}

// replication reports a record of the directory being copied. The second answer
// is false when only the interface is named and not the call.
func replication(event *core.SecurityEvent) (found, named bool) {
	said := replicationFacts(event)
	if event.Type == "credential_access" {
		said += " " + firstDetail(event, "properties") + " " + firstDetail(event, "object_properties") + " " + firstDetail(event, "access_rights")
	}
	if replicationCall.MatchString(said) {
		return true, true
	}
	return replicationAPI.MatchString(said) && !lookupCall.MatchString(said), false
}
