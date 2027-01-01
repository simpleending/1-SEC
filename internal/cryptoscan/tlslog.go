package cryptoscan

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// LogEvent is the type and the details of one event for the module.
type LogEvent struct {
	Type    string // tls_connection or certificate_event
	Details map[string]any
}

// TLSLog turns one TLS or certificate record of another tool into events that
// the Quantum-Ready Crypto module reads. It knows:
//
//   - Suricata eve.json: pass the whole record with "event_type":"tls". One
//     with a certificate gives two events.
//   - Zeek in JSON form: pass a record of ssl.log or x509.log
//
// Any other record gives none. The caller sets the source and destination
// addresses. It should send on only records of the user's own servers, and count
// the others: nobody can repair the settings of a stranger's server.
func TLSLog(record map[string]any, now time.Time) (events []LogEvent) {
	text := func(from map[string]any, key string) string {
		s, _ := from[key].(string)
		return s
	}
	add := func(kind string, details map[string]any) {
		for key, value := range details {
			if s, ok := value.(string); ok {
				if details[key] = clean(s); s == "" || s == "-" {
					delete(details, key)
				}
			} else if value == nil {
				delete(details, key)
			}
		}
		if kind == "tls_connection" && details["tls_version"] == nil || kind == "certificate_event" && details["domain"] == nil {
			return // says nothing that can be judged
		}
		events = append(events, LogEvent{kind, details})
	}
	tls, isMap := record["tls"].(map[string]any)
	switch {
	case isMap && text(record, "event_type") == "tls":
		name := text(tls, "sni")
		add("tls_connection", map[string]any{"tls_version": logVersion(text(tls, "version")), "server_name": name})
		start, _ := time.Parse("2006-01-02T15:04:05", text(tls, "notbefore"))
		if end, err := time.Parse("2006-01-02T15:04:05", text(tls, "notafter")); err == nil {
			add("certificate_event", map[string]any{"domain": firstOf(name, commonName(text(tls, "subject"))), "server_name": name,
				"issuer": text(tls, "issuerdn"), "fingerprint": text(tls, "fingerprint"), "days_until_expiry": daysUntil(end, now), "lifetime_days": lifetime(start, end)})
		}
	case record["certificate.not_valid_after"] != nil:
		end, known := number(record["certificate.not_valid_after"])
		if !known || end <= 0 || end > 253402300799 { // the year 9999
			return nil
		}
		names, _ := record["san.dns"].([]any)
		first := ""
		if len(names) > 0 {
			first, _ = names[0].(string)
		}
		details := map[string]any{"domain": firstOf(first, commonName(text(record, "certificate.subject"))), "days_until_expiry": daysUntil(time.Unix(int64(end), 0), now),
			"issuer": text(record, "certificate.issuer"), "signature_algorithm": text(record, "certificate.sig_alg"), "fingerprint": text(record, "fingerprint"),
			"key_algorithm": firstOf(text(record, "certificate.key_type"), text(record, "certificate.key_alg"))}
		if start, known := number(record["certificate.not_valid_before"]); known && start > 0 && start < end {
			details["lifetime_days"] = int((end - start) / 86400)
		}
		if bits, known := number(record["certificate.key_length"]); known && bits > 0 && bits < 1<<20 {
			details["key_size"] = int(bits)
		}
		add("certificate_event", details)
	case text(record, "cipher") != "":
		add("tls_connection", map[string]any{"tls_version": logVersion(text(record, "version")), "cipher_suite": text(record, "cipher"),
			"key_exchange": text(record, "curve"), "server_name": text(record, "server_name")})
	}
	return events
}

// logVersion brings TLSv12 (Zeek) and TLSv1 (Suricata) into one form.
func logVersion(s string) string {
	switch strings.ToLower(strings.ReplaceAll(s, " ", "")) {
	case "sslv2":
		return "SSLv2"
	case "sslv3":
		return "SSLv3"
	case "tlsv1", "tlsv10", "tls1.0":
		return "TLS 1.0"
	case "tlsv11", "tlsv1.1", "tls1.1":
		return "TLS 1.1"
	case "tlsv12", "tlsv1.2", "tls1.2":
		return "TLS 1.2"
	case "tlsv13", "tlsv1.3", "tls1.3":
		return "TLS 1.3"
	}
	return "" // drafts and unknown numbers say nothing certain
}

// daysUntil rounds down, so that a certificate that ran out is below 0.
func daysUntil(end, now time.Time) int {
	return int(math.Floor(end.Sub(now).Hours() / 24))
}

// lifetime is nil when the start is not known.
func lifetime(start, end time.Time) any {
	if start.IsZero() || !start.Before(end) {
		return nil
	}
	return int(end.Sub(start).Hours() / 24)
}

func firstOf(a, b string) string {
	if a != "" && a != "-" {
		return a
	}
	return b
}

// commonName reads the CN of a subject as Suricata and Zeek print it.
func commonName(subject string) string {
	for _, part := range strings.Split(subject, ",") {
		if key, value, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.EqualFold(strings.TrimSpace(key), "CN") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func number(v any) (float64, bool) {
	switch v := v.(type) {
	case float64:
		return v, !math.IsNaN(v) && !math.IsInf(v, 0)
	case int:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}
