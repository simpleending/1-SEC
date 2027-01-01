package collect

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// webRequest is one line of a web server's log, whatever program wrote it.
type webRequest struct {
	address, host string // host: another name of the visitor when nobody knows the address
	method, path  string
	status, size  string
	user          string
	referer       string
	agent         string
	headers       map[string]any // only from programs that write them all
	website       string
	time          time.Time // zero when the line has none or no time zone
	cut           bool      // the program cut the line
	twice         bool      // a field stands there twice, so somebody wrote into the line
}

// publish sends the request and, for an error, the answer.
func (r webRequest) publish(tag string, publish func(*core.SecurityEvent) error, logger zerolog.Logger) bool {
	acked := true
	send := func(ev *core.SecurityEvent) {
		ev.Source = "collector:" + tag
		ev.Details[core.LogKind] = "nginx" // for every web server: the modules know this word
		ev.SourceIP = r.address
		ev.Details["path"] = r.path
		ev.Details["status_code"] = r.status
		ev.Details["response_size"] = r.size
		ev.Details["source_time_status"] = "unknown"
		if _, offset := r.time.Zone(); offset >= -14*3600 && offset <= 14*3600 && r.time.Year() > 1 && r.time.UTC().Year() <= 9999 {
			ev.Details["source_time_status"] = "reported"
			ev.Details["source_timestamp"] = r.time.UTC().Format(time.RFC3339)
		}
		if r.cut {
			ev.Details["record_cut"] = true
		}
		if err := publish(ev); err != nil {
			acked = false
			logger.Error().Err(err).Str("type", ev.Type).Msg("failed to publish collector event")
		}
	}
	if r.size == "-" || r.size == "" { // Apache's %b for a response without a body
		r.size = "0"
	}
	status, _ := strconv.Atoi(r.status)
	severity := core.SeverityInfo
	if status >= 400 && status < 500 {
		severity = core.SeverityLow
	} else if status >= 500 {
		severity = core.SeverityMedium
	}
	if status >= 400 {
		send(core.NewSecurityEvent(tag, "http_response", severity, "HTTP "+r.status+" on "+r.path))
	}

	event := core.NewSecurityEvent(tag, "http_request", severity, r.method+" "+r.path+" → "+r.status)
	event.UserAgent = r.agent
	event.Details["method"] = r.method
	for key, value := range map[string]string{"client_host": r.host, "user_id": r.user, "referer": r.referer, "website": r.website} {
		if value != "" && value != "-" {
			event.Details[key] = value
		}
	}
	if r.headers != nil {
		event.Details["headers"] = r.headers
	}
	lowerPath := strings.ToLower(r.path)
	for _, pattern := range []string{"/wp-admin", "/phpmyadmin", "/.env", "/etc/passwd", "/shell", "/cmd", "/../"} {
		if strings.Contains(lowerPath, pattern) {
			event.Severity = core.SeverityMedium
			event.Summary = "suspicious path probe: " + r.path
			break
		}
	}
	if r.twice {
		event.Severity = core.SeverityMedium
		event.Summary = "a line of the web log names a field twice, so a visitor can write into it: " + r.path
		event.Details["forged_line"] = true
	}
	send(event)
	return acked
}

// nginx writes strange characters as \x22 unless the format says escape=json.
// That is no JSON, and a visitor must not make the line unreadable with it.
var hexSign = regexp.MustCompile(`(\\*)\\x([0-9A-Fa-f]{2})`)

func parseJSONLine(line string) (map[string]any, bool) {
	var raw map[string]any
	if json.Unmarshal([]byte(line), &raw) == nil {
		return raw, raw != nil
	}
	if !strings.Contains(line, `\x`) {
		return nil, false
	}
	return raw, json.Unmarshal([]byte(withoutHexSigns(line)), &raw) == nil && raw != nil
}

func withoutHexSigns(line string) string {
	return hexSign.ReplaceAllStringFunc(line, func(sign string) string {
		if strings.Count(sign, `\`)%2 == 0 { // a backslash and then the letter x
			return sign
		}
		at := len(sign) - 3
		return sign[:at] + "u00" + sign[at+1:]
	})
}

// jsonWebRequest recognises the JSON logs of Caddy, Traefik and Envoy, and of
// nginx with the usual names of its variables. Several fields must fit: every
// other program may write a path too. raw may be nil.
func jsonWebRequest(line string, raw map[string]any, proxies core.TrustedProxies) (r webRequest, ok bool) {
	if raw == nil {
		if raw, ok = parseJSONLine(line); !ok {
			return r, false
		}
	}
	has := func(names ...string) bool {
		for _, name := range names {
			if _, there := raw[name]; !there {
				return false
			}
		}
		return true
	}
	text := func(names ...string) string {
		for _, name := range names {
			if value := webText(raw[name]); value != "" && value != "-" {
				return value
			}
		}
		return ""
	}
	request, _ := raw["request"].(map[string]any)
	var fields []string
	switch {
	case request["method"] != nil && request["uri"] != nil && raw["status"] != nil: // Caddy
		fields = []string{"request", "status"}
		r = webRequest{method: webText(request["method"]), path: webText(request["uri"]), status: webText(raw["status"]),
			size: webText(raw["size"]), user: text("user_id"), website: webText(request["host"]), time: webTime(raw["ts"])}
		r.headers = safeHeaders(request["headers"])
		forwarded := headerLines(r.headers, "x-forwarded-for")
		if given := webText(request["client_ip"]); len(forwarded) == 0 && given != "" {
			forwarded = []string{given}
		}
		r.address = proxies.Visitor(cmp.Or(webText(request["remote_ip"]), webText(request["remote_addr"])), forwarded)
		r.agent = strings.Join(headerLines(r.headers, "user-agent"), ", ")
		r.referer = strings.Join(headerLines(r.headers, "referer"), ", ")
	case has("RequestMethod", "RequestPath") && (has("DownstreamStatus") || has("OriginStatus")): // Traefik
		fields = []string{"RequestMethod", "RequestPath", "ClientAddr", "ClientHost", "DownstreamStatus"}
		r = webRequest{method: text("RequestMethod"), path: text("RequestPath"), status: text("DownstreamStatus", "OriginStatus"),
			size: text("DownstreamContentSize"), user: text("ClientUsername"), website: text("RequestHost"), agent: text("request_User-Agent"),
			referer: text("request_Referer"), time: webTime(cmp.Or[any](raw["StartUTC"], raw["time"]))}
		headers := map[string]any{}
		for name, value := range raw {
			if header, ok := strings.CutPrefix(name, "request_"); ok && len(headers) < 100 {
				headers[header] = value
			}
		}
		if len(headers) > 0 {
			r.headers = safeHeaders(headers)
		}
		// ClientHost is the whole X-Forwarded-For line when the request has one.
		r.address = proxies.Visitor(text("ClientAddr", "ClientHost"), []string{text("ClientHost")})
	case has("method", "path", "response_code") && (has("downstream_remote_address") || has("upstream_host") || has("response_flags")): // Envoy, Istio
		fields = []string{"method", "path", "response_code", "downstream_remote_address", "downstream_direct_remote_address", "x_forwarded_for"}
		r = webRequest{method: text("method"), path: text("path"), status: text("response_code"), size: text("bytes_sent"),
			website: text("authority"), agent: text("user_agent"), referer: text("referer"), time: webTime(raw["start_time"])}
		// Envoy adds the address of the connection to the end of the list by itself.
		r.address = proxies.Visitor(text("downstream_direct_remote_address", "downstream_remote_address"), []string{text("x_forwarded_for")})
	case has("remote_addr", "status") && (raw["request"] != nil && request == nil || has("request_uri") || has("request_method", "uri")): // nginx
		fields = []string{"remote_addr", "status", "request", "request_uri", "request_method", "uri", "args", "query_string", "http_x_forwarded_for", "x_forwarded_for"}
		r = webRequest{method: text("request_method"), path: text("request_uri", "uri"), status: text("status"),
			size: text("body_bytes_sent", "bytes_sent"), user: text("remote_user"), website: text("host", "http_host", "server_name"),
			agent: text("http_user_agent", "user_agent"), referer: text("http_referer", "referer"),
			time: webTime(cmp.Or[any](raw["time_iso8601"], raw["time_local"], raw["msec"], raw["time"], raw["@timestamp"]))}
		if r.path == "" {
			r.method, r.path = requestLine(text("request"))
		} else if query := text("args", "query_string"); query != "" && !strings.Contains(r.path, "?") {
			r.path += "?" + query
		}
		r.address = proxies.Visitor(text("remote_addr"), []string{text("http_x_forwarded_for", "x_forwarded_for")})
	default:
		return r, false
	}
	if status, err := strconv.Atoi(r.status); err != nil || status < 0 || status > 999 {
		return webRequest{}, false
	}
	// Without escaping, a visitor can close the text and write fields of his own.
	// Which of two values is the true one cannot be told, so nobody is blamed.
	if namesTwice(line, fields) {
		r.twice, r.address, r.host = true, "", ""
	}
	return r, true
}

// namesTwice tells whether one of the names stands twice among the outer fields.
// It reads the names as JSON does: remote\u005faddr is remote_addr.
func namesTwice(line string, names []string) bool {
	if strings.Contains(line, `\x`) && !json.Valid([]byte(line)) {
		line = withoutHexSigns(line)
	}
	seen := map[string]bool{}
	dec := json.NewDecoder(strings.NewReader(line))
	if _, err := dec.Token(); err != nil {
		return false
	}
	for dec.More() {
		token, err := dec.Token()
		var value json.RawMessage
		if err != nil || dec.Decode(&value) != nil {
			break
		}
		key, _ := token.(string)
		if seen[key] && slices.Contains(names, key) {
			return true
		}
		seen[key] = true
	}
	return false
}

func webText(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func webTime(value any) time.Time {
	number, isNumber := value.(float64)
	text, _ := value.(string)
	if parsed, err := strconv.ParseFloat(text, 64); err == nil {
		number, isNumber = parsed, true
	}
	if isNumber {
		if number > 1e9 && number < 1e11 {
			whole, part := math.Modf(number)
			return time.Unix(int64(whole), int64(part*1e9)).UTC()
		}
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700"} {
		if at, err := time.Parse(layout, text); err == nil {
			return at
		}
	}
	return time.Time{}
}

// safeHeaders keeps the head lines without the values that open an account.
func safeHeaders(value any) map[string]any {
	raw, _ := value.(map[string]any)
	if raw == nil {
		return nil
	}
	out := make(map[string]any, len(raw))
	for name, value := range raw {
		if core.SecretHeader(name) {
			value = "REDACTED"
		}
		out[name] = value
	}
	return out
}

func headerLines(headers map[string]any, name string) (lines []string) {
	core.VisitHTTPHeaders(headers, func(key, value string) {
		if key == name {
			lines = append(lines, value)
		}
	})
	return lines
}

// haproxyLine is the format of option httplog and httpslog, with or without the
// head that a syslog program writes before it. HAProxy writes a quote in the
// address as #22, and cuts long lines, so the last quote can be missing.
var haproxyLine = regexp.MustCompile(`^(?:<\d{1,3}>)?(?:(?:[A-Z][a-z]{2} [ \d]\d [\d:]{8}|\d{4}-\d\d-\d\dT\S+) \S+ )?(?:[\w.-]{1,40}(?:\[\d+\])?: )?` +
	`(\S+) \[\d\d/[A-Z][a-z]{2}/\d{4}:[\d:.]+\] \S+ \S+/\S+ [-+\d/]+ (-?\d+) \+?(\d+) \S+ \S+ \S{4} [-+\d/]+ [-+\d/]+(?: \{[^}]*\}){0,2} "([^"]*)("?)`)

var haproxySign = regexp.MustCompile(`#[0-9A-Fa-f]{2}`)

func haproxyRequest(line string) (r webRequest, ok bool) {
	m := haproxyLine.FindStringSubmatch(line)
	if m == nil {
		return r, false
	}
	r = webRequest{status: m[2], size: m[3], cut: m[5] == ""}
	if status, _ := strconv.Atoi(m[2]); status < 0 { // ended before an answer
		r.status = "0"
	}
	if at := strings.LastIndexByte(m[1], ':'); at > 0 {
		r.address = core.TrustedProxies(nil).Visitor(m[1][:at], nil)
	}
	r.method, r.path = requestLine(haproxySign.ReplaceAllStringFunc(m[4], func(sign string) string {
		n, _ := strconv.ParseUint(sign[1:], 16, 8)
		return string([]byte{byte(n)})
	}))
	if r.cut {
		r.path, _, _ = strings.Cut(r.path, " HTTP/")
	}
	r.path = strings.ToValidUTF8(r.path, "\uFFFD")
	return r, true
}

// iisRequest reads a line with the help of the #Fields line before it.
func iisRequest(line string, fields []string) (r webRequest, ok bool) {
	values := strings.Fields(line)
	if len(fields) == 0 || len(values) != len(fields) {
		return r, false
	}
	// IIS writes a space as + in the free texts.
	get := map[string]string{}
	for i, name := range fields {
		if values[i] != "-" {
			get[strings.ToLower(name)] = values[i]
		}
	}
	r = webRequest{address: core.TrustedProxies(nil).Visitor(get["c-ip"], nil), method: get["cs-method"], path: get["cs-uri-stem"], status: get["sc-status"],
		size: get["sc-bytes"], user: get["cs-username"], website: get["cs-host"],
		agent: strings.ReplaceAll(get["cs(user-agent)"], "+", " "), referer: get["cs(referer)"]}
	if r.path == "" || r.status == "" {
		return r, false
	}
	if query := get["cs-uri-query"]; query != "" {
		r.path += "?" + query
	}
	r.time, _ = time.Parse("2006-01-02 15:04:05", get["date"]+" "+get["time"]) // always UTC
	return r, true
}

// WebLogCollector reads the text logs of IIS and HAProxy.
type WebLogCollector struct {
	kind, path, tag string
	fields          []string // of an IIS log
	stop            func()
}

func NewWebLogCollector(kind, path, tag string) *WebLogCollector {
	return &WebLogCollector{kind: kind, path: path, tag: cmp.Or(tag, kind)}
}

func (c *WebLogCollector) Name() string { return c.kind + ":" + c.path }

func (c *WebLogCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if c.kind == "iis" {
		c.fields = iisFields(c.path)
	}
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		return c.publish(line, shortened(bus.PublishEvent, logger), logger)
	}, nil, logger)
	c.stop = stop
	return err
}

func (c *WebLogCollector) publish(line string, publish func(*core.SecurityEvent) error, logger zerolog.Logger) bool {
	var r webRequest
	ok := false
	if c.kind == "haproxy" {
		r, ok = haproxyRequest(line)
	} else if strings.HasPrefix(line, "#") { // IIS writes it again after a restart
		if fields, found := strings.CutPrefix(line, "#Fields:"); found {
			c.fields = strings.Fields(fields)
		}
		return true
	} else {
		r, ok = iisRequest(line, c.fields)
	}
	return ok && r.publish(c.tag, publish, logger)
}

func (c *WebLogCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

// iisFields finds the last #Fields line of a log that is already there: reading
// starts at the end of it.
func iisFields(path string) (fields []string) {
	f, err := (&logFiles{}).openFirst(path, false)
	if err != nil {
		return nil
	}
	defer f.Close()
	lines := bufio.NewReader(io.LimitReader(f, 4<<30))
	start := true
	for {
		part, err := lines.ReadSlice('\n')
		if start {
			if rest, found := strings.CutPrefix(string(part[:min(len(part), 2000)]), "#Fields:"); found {
				fields = strings.Fields(rest)
			}
		}
		start = err == nil
		if err != nil && err != bufio.ErrBufferFull {
			return fields
		}
	}
}
