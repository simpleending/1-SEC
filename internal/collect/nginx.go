package collect

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// NginxCollector tails nginx/apache combined access logs and emits
// http_request canonical events.
type NginxCollector struct {
	checkpointDir string
	path          string
	tag           string
	proxies       core.TrustedProxies
	stop          func()
}

// The user name comes from the client and may hold spaces: one request must not
// hide itself by sending a strange name. Quotes in it are written as \x22 or \".
// nginx combined log format:
// 1.2.3.4 - user [10/Oct/2000:13:55:36 -0700] "GET /path HTTP/1.1" 200 2326 "referer" "user-agent"
var nginxLogRe = regexp.MustCompile(
	`^(\S+)\s+\S+\s+(.*?)\s+\[([^\]]+)\]\s+"((?:[^"\\]|\\.)*)"\s+(\d{3})\s+(\d+|-)(?:\s+"((?:[^"\\]|\\.)*)")?\s*(?:"((?:[^"\\]|\\.)*)")?`,
)

var lastQuoted = regexp.MustCompile(`^\s*"([^"\\]*)"\s*$`)

// clientFirst finds the address of the visitor and puts it first. Apache can
// write the name or address of the website before it, or the name of the
// visitor's computer in its place. Behind a proxy it can be a list, whose first
// part the visitor may have invented, so that nobody is named then.
func clientFirst(line string) (rest, address, host string) {
	first, after, _ := strings.Cut(line, " ")
	if strings.Contains(first, ",") {
		return withoutList(line), "", ""
	}
	second, behind, _ := strings.Cut(after, " ")
	isList := strings.HasSuffix(second, ",")
	if isList {
		_, err := netip.ParseAddr(strings.TrimSuffix(second, ","))
		isList = err == nil
	}
	if isList {
		return withoutList(after), "", ""
	}
	_, err := netip.ParseAddr(second)
	visitorSecond := err == nil
	own := ""
	if at, err := netip.ParseAddrPort(first); err == nil { // some write the port too
		own = at.Addr().String()
	} else if _, err := netip.ParseAddr(first); err == nil {
		own = first
	}
	if own != "" && visitorSecond {
		// With only one word left before the time, the second address is what the
		// visitor's computer says about its user, which anybody can invent.
		names, _, _ := strings.Cut(behind, " [")
		visitorSecond = len(strings.Fields(names)) >= 2
	}
	switch {
	case visitorSecond:
		return after, second, ""
	case own != "":
		return line, own, ""
	}
	return line, "", strings.TrimPrefix(first, "-")
}

// withoutList puts a dash in the place of a list of addresses.
func withoutList(line string) string {
	first, after, _ := strings.Cut(line, " ")
	for range 50 {
		if !strings.HasSuffix(first, ",") {
			break
		}
		first, after, _ = strings.Cut(strings.TrimLeft(after, " "), " ")
	}
	return "- " + after
}

// requestLine splits "GET /path HTTP/1.1". Scanners also send requests with
// spaces in the path, without a version, or bytes that are no request at all.
func requestLine(request string) (method, path string) {
	method, path, ok := strings.Cut(request, " ")
	if !ok || !requestMethod.MatchString(method) {
		return "", request
	}
	if at := strings.LastIndex(path, " HTTP/"); at >= 0 {
		path = path[:at]
	}
	return method, strings.TrimSpace(path)
}

var requestMethod = regexp.MustCompile(`^[A-Za-z_-]{1,32}$`)

func NewNginxCollector(path, tag string) *NginxCollector {
	if tag == "" {
		tag = "nginx"
	}
	return &NginxCollector{path: path, tag: tag}
}

func (c *NginxCollector) Name() string { return "nginx:" + c.path }

func (c *NginxCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	var session *fileSession
	if c.checkpointDir != "" {
		session = &fileSession{dir: c.checkpointDir, logger: logger}
	}
	stop, err := tailFileWithReceipts(ctx, c.path, c.tag, func(line string) bool {
		return c.publish(line, shortened(bus.PublishEvent, logger), logger)
	}, session, logger)
	c.stop = stop
	return err
}

func (c *NginxCollector) publish(line string, publish func(*core.SecurityEvent) error, logger zerolog.Logger) bool {
	if strings.HasPrefix(line, "{") { // nginx, Caddy and others can write JSON too
		r, ok := jsonWebRequest(line, nil, c.proxies)
		return ok && r.publish(c.tag, publish, logger)
	}
	line, srcIP, host := clientFirst(line)
	m := nginxLogRe.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	r := webRequest{address: srcIP, host: host, user: m[2], status: m[5], size: m[6], referer: m[7], agent: m[8]}
	if c.proxies.Trusts(srcIP) {
		// The format "main" of nginx writes X-Forwarded-For last. Without it only the
		// proxy is known, and to blame the proxy would be wrong.
		var forwarded []string
		if last := lastQuoted.FindStringSubmatch(line[len(m[0]):]); last != nil {
			forwarded = last[1:]
		}
		r.address = c.proxies.Visitor(srcIP, forwarded)
	}
	r.method, r.path = requestLine(m[4])
	const layout = "02/Jan/2006:15:04:05 -0700"
	if source, err := time.Parse(layout, m[3]); err == nil && source.Format(layout) == m[3] {
		r.time = source
	}
	return r.publish(c.tag, publish, logger)
}

func (c *NginxCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}
