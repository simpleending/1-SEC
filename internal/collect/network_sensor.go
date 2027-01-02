package collect

// Suricata and Zeek watch the network and write JSON records. These readers
// follow those files. The tools stay optional and run on their own.
//
// A record becomes the event that the matching check already knows: a
// connection, a name lookup, a TLS handshake, a sign-in. What the tool itself
// calls an attack becomes an external_finding, which is shown once, under the
// name of that tool.
//
// To read one more kind of record, add a function to suricataRecords (by
// event_type) or zeekLogs (by the name of the log). Nothing else is needed.

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// sensorRecord turns one record into events. It returns false when the record
// is damaged, and no events with true when there is nothing in it to check.
type sensorRecord func(s *sensorState, r record) ([]*core.SecurityEvent, bool)

// sensorState is what one source remembers between records.
type sensorState struct {
	kind string // suricata or zeek
	told *lru.Cache[string, time.Time]
	// holder is the hardware address that was reported last for an IP address.
	holder *lru.Cache[string, string]
	// repeats counts orders that were left out because the same one came a moment ago.
	repeats atomic.Int64

	mu      sync.Mutex
	certs   *lru.Cache[string, record]     // Zeek: certificates by fingerprint
	waiting *lru.Cache[string, sensorPair] // Zeek: handshakes whose certificate is not read yet
}

// sensorPair is the two ends of a connection.
type sensorPair struct {
	source, dest         string
	sourcePort, destPort int
	protocol, flow, name string
}

func newSensorState(kind string) *sensorState {
	s := &sensorState{kind: kind}
	s.told, _ = lru.New[string, time.Time](16384)
	s.holder, _ = lru.New[string, string](16384)
	s.certs, _ = lru.New[string, record](4096)
	s.waiting, _ = lru.New[string, sensorPair](4096)
	return s
}

// once is true for the first time within the pause.
func (s *sensorState) once(key string, pause time.Duration) bool {
	if at, ok := s.told.Get(key); ok && time.Since(at) < pause {
		return false
	}
	s.told.Add(key, time.Now())
	return true
}

// SensorCollector follows the output of Suricata or Zeek.
type SensorCollector struct {
	kind, path, tag string
	state           *sensorState
	named           func(r record) string // the kind of this record
	readers         map[string]sensorRecord
	stop            func()
	counters        *fileCounters
	seen            *sourceWitness // set when several files are one source
	notJSON         sync.Once
}

func (c *SensorCollector) Name() string { return c.kind + ":" + c.path }

func (c *SensorCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

func (c *SensorCollector) follow(ctx context.Context, path string, bus *core.EventBus, logger zerolog.Logger) (func(), error) {
	c.counters, _ = ctx.Value(fileCountersKey{}).(*fileCounters)
	return tailFileWithReceipts(ctx, path, c.tag, func(line string) bool {
		events, ok := c.read(line, logger)
		for _, event := range events {
			ok = publishCollectedEvent(bus, event, logger) && ok
		}
		c.seen.check(false, true, ok)
		return ok
	}, nil, logger)
}

func (c *SensorCollector) read(line string, logger zerolog.Logger) ([]*core.SecurityEvent, bool) {
	var r record
	if json.Unmarshal([]byte(line), &r) != nil || r == nil {
		if c.kind == "zeek" && !strings.HasPrefix(line, "{") {
			c.notJSON.Do(func() {
				logger.Error().Str("path", c.path).Msg("this Zeek log is not JSON and cannot be read. Put \"redef LogAscii::use_json=T;\" in local.zeek and deploy it")
			})
		}
		return nil, false
	}
	name := c.named(r)
	if name == "" {
		return nil, false
	}
	parse := c.readers[name]
	if parse == nil {
		c.counters.skip(c.kind + " " + name)
		return nil, true
	}
	events, ok := parse(c.state, r)
	for range c.state.repeats.Swap(0) {
		c.counters.skip(c.kind + " same_order_within_a_minute")
	}
	at := sensorTime(r)
	for _, event := range events {
		event.Source, event.ObservationOnly = "collector:"+c.tag, true
		event.Details["reported_by"], event.Details["sensor_log"] = c.kind, name
		if saneTime(at) {
			event.Timestamp = at.UTC()
		}
	}
	return events, ok
}

// sensorTime reads "timestamp" of Suricata and "ts" of Zeek.
func sensorTime(r record) time.Time {
	if at, ok := r["ts"].(float64); ok && at > 0 && at < 1<<40 {
		return time.UnixMicro(int64(at * 1e6))
	}
	return parseSensorTime(cmp.Or(r.text("timestamp"), r.text("ts")))
}

func parseSensorTime(text string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.999999999Z0700", time.RFC3339Nano, "2006-01-02T15:04:05"} {
		if at, err := time.Parse(layout, text); err == nil {
			return at
		}
	}
	return time.Time{}
}

// saneTime refuses the times of a wrong clock and of old recordings.
func saneTime(at time.Time) bool {
	return !at.IsZero() && time.Since(at) < 7*24*time.Hour && time.Until(at) < 5*time.Minute
}

// number reads a whole number from 0 up.
func (r record) number(key string) (int, bool) {
	v, ok := r[key].(float64)
	if !ok || v < 0 || v >= 1<<53 || math.Trunc(v) != v {
		return 0, false
	}
	return int(v), true
}

func (r record) yes(key string) (value, known bool) {
	value, known = r[key].(bool)
	return value, known
}

func (p sensorPair) valid() bool {
	return p.source != "" && p.dest != "" && p.sourcePort <= 65535 && p.destPort <= 65535
}

func (p sensorPair) String() string {
	end := func(ip string, port int) string {
		if port == 0 {
			return ip
		}
		return net.JoinHostPort(ip, strconv.Itoa(port))
	}
	return fmt.Sprintf("%s to %s (%s)", end(p.source, p.sourcePort), end(p.dest, p.destPort), cmp.Or(strings.ToUpper(p.protocol), "unknown protocol"))
}

// event writes the two ends and the other fields that have a value.
func (p sensorPair) event(kind string, severity core.Severity, summary string, fields ...string) *core.SecurityEvent {
	return p.fill(endpointEvent(kind, severity, summary, fields...))
}

func (p sensorPair) fill(event *core.SecurityEvent) *core.SecurityEvent {
	event.SourceIP, event.DestIP = p.source, p.dest
	for key, port := range map[string]int{"src_port": p.sourcePort, "dest_port": p.destPort} {
		if port > 0 {
			event.Details[key] = port
		}
	}
	for key, text := range map[string]string{"protocol": p.protocol, "flow_id": p.flow} {
		if _, set := event.Details[key]; !set && text != "" {
			event.Details[key] = text
		}
	}
	return event
}

// finding is the verdict of the tool about this connection.
func (p sensorPair) finding(severity core.Severity, rule, level string, fields ...string) *core.SecurityEvent {
	return p.fill(finding(severity, rule, level, append(fields, "connection", p.String())...))
}

// contact is a program inside that talks to a named service outside. Once an
// hour is enough for the checks that look at the name.
func (s *sensorState) contact(p sensorPair, host, how string) []*core.SecurityEvent {
	host = sensorName(host)
	if host == "" || net.ParseIP(host) != nil || !s.once("contact "+p.source+" "+host, time.Hour) {
		return nil
	}
	return []*core.SecurityEvent{p.event("network_request", core.SeverityInfo, how+" to "+host, "dest_host", host, "application", how)}
}

// sensorName cleans the name of a computer. Anyone can send any bytes as one.
func sensorName(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if host, _, err := net.SplitHostPort(name); err == nil {
		name = host
	}
	if name == "" || len(name) > 253 || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f || strings.ContainsRune(`"'<>\/`, r) }) {
		return ""
	}
	return name
}

var nameByte = regexp.MustCompile(`\\x([0-9a-f]{2})`)

// lookupName is the name of a lookup. A tunnel packs raw bytes into the name, and
// both programs write such a byte as \xbc. They stay as letters and digits, so
// that the name is still seen as long and random. The end says whose name it is.
func lookupName(name string) string {
	if plain := nameByte.ReplaceAllString(strings.ToLower(name), "$1"); len(plain) < len(name) {
		name = strings.Map(func(r rune) rune {
			if r <= ' ' || r >= 0x7f || strings.ContainsRune(`"'<>\/`, r) {
				return -1
			}
			return r
		}, plain)
		name = name[max(0, len(name)-253):]
	}
	return sensorName(name)
}

// certificate reports one server certificate once a day. The age and the kind of
// its key are only the business of whoever runs the server, so they are given
// for servers inside.
func (s *sensorState) certificate(p sensorPair, fingerprint, subject, issuer string, from, until time.Time, more ...string) []*core.SecurityEvent {
	name := cmp.Or(commonName(subject), p.name, p.dest)
	if subject == "" && issuer == "" || !s.once("certificate "+fingerprint+subject+" "+p.dest, 24*time.Hour) {
		return nil
	}
	own := insideNetwork(p.dest)
	if !own {
		more = nil
	}
	event := p.event("certificate_event", core.SeverityInfo, "certificate of "+name,
		append(more, "domain", name, "issuer", issuer, "subject", subject, "fingerprint", fingerprint, "server_name", p.name)...)
	event.Details["self_signed"] = issuer == subject
	if own && !until.IsZero() {
		event.Details["days_until_expiry"] = math.Floor(time.Until(until).Hours() / 24)
		if !from.IsZero() && from.Before(until) { // one of six days always ends soon
			event.Details["lifetime_days"] = int(until.Sub(from).Hours() / 24)
		}
	}
	if early := time.Until(from); own && from.Before(until) && early > time.Hour { // clocks differ a little
		event.Details["days_until_valid"] = math.Ceil(early.Hours() / 24)
	}
	return []*core.SecurityEvent{event}
}

// commonName takes the name out of "CN=www.example.com, O=Example".
func commonName(subject string) string {
	for _, part := range strings.Split(subject, ",") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(part), "CN="); ok {
			return name
		}
	}
	return ""
}

func insideNetwork(ip string) bool {
	a := net.ParseIP(ip)
	return a != nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast())
}

// failedSignIn is a wrong password that the sensor saw on the wire.
func (p sensorPair) failedSignIn(user, method, reason string) []*core.SecurityEvent {
	if user == "" {
		return nil
	}
	return []*core.SecurityEvent{p.event("auth_failure", core.SeverityLow, "failed "+method+" sign-in", "username", user, "method", method, "reason", reason)}
}

// tlsVersion writes "TLSv12", "TLSv1" and "TLS 1.2" in one way.
func tlsVersion(text string) string {
	name := strings.ToUpper(strings.ReplaceAll(text, " ", ""))
	switch name {
	case "TLSV10", "TLSV1", "TLS1.0", "TLSV1.0", "TLS1":
		return "TLS 1.0"
	case "TLSV11", "TLS1.1", "TLSV1.1":
		return "TLS 1.1"
	case "TLSV12", "TLS1.2", "TLSV1.2":
		return "TLS 1.2"
	case "TLSV13", "TLS1.3", "TLSV1.3":
		return "TLS 1.3"
	}
	return text
}

// connection is a finished connection. The checks for scans, timed calls and
// large uploads read these fields.
func (p sensorPair) connection(state string, start time.Time, duration time.Duration, sent, received int, known bool, application string) *core.SecurityEvent {
	summary := fmt.Sprintf("connection %s", p)
	event := p.event("network_connection", core.SeverityInfo, summary, "state", state, "application", application)
	if known {
		event.Details["bytes_out"], event.Details["bytes_in"] = sent, received
	}
	if duration > 0 {
		event.Details["duration_ms"] = int(duration.Milliseconds())
	}
	if !start.IsZero() {
		event.Details["started_at"] = start.UTC().Format(time.RFC3339Nano)
	}
	return event
}

// lookup is one question for a name. size is the length of the answer, or -1.
func (p sensorPair) lookup(kind, name, queryType, answer string, size int) *core.SecurityEvent {
	event := p.event(kind, core.SeverityInfo, "lookup of "+name, "domain", name, "query_type", strings.ToUpper(queryType), "response_code", strings.ToUpper(answer))
	if size >= 0 {
		event.Details["response_size"] = size
	}
	return event
}
