package core

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	testTool   = regexp.MustCompile(`(?i)\b(k6/|apache-?jmeter|jmeter/|gatling|locust|artillery|apachebench|vegeta|wrk/|hey/|zap/|owasp[ _-]?zap|nikto|nuclei|acunetix|netsparker|invicti|dast\b|loadtest|load-test)`)
	testHeader = regexp.MustCompile(`(?i)^x-(load-?test|scan|dast|test-run|zap|scanner|synthetic)`)
	testLabel  = regexp.MustCompile(`(?i)(^|-)(staging|stage|dev|test|qa|uat|sandbox|preprod|perf|perftest|loadtest|load-test|stresstest)\d*($|-)`)
)

// OwnTestRun reports a load test or scanner that a team runs against its own
// test system: a sender inside, a host named as a test system, and a tool that
// says what it is. An intruder can copy this, so callers lower an alert to LOW
// and keep it.
func OwnTestRun(event *SecurityEvent) bool {
	inside, tool := fromInside(event)
	return inside && tool
}

// InsideTestSystem reports a sender on a private address that works on a host
// named as a test system.
func InsideTestSystem(event *SecurityEvent) bool {
	inside, _ := fromInside(event)
	return inside
}

func fromInside(event *SecurityEvent) (insideTest, tool bool) {
	from, err := netip.ParseAddr(event.SourceIP)
	if err != nil {
		return false, false
	}
	host := ""
	tool = testTool.MatchString(truncateForTest(event.UserAgent)) || testTool.MatchString(truncateForTest(DetailText(event, "user_agent")))
	outside := func(a netip.Addr) bool { return !a.Unmap().IsPrivate() && !a.IsLoopback() }
	forwarded := outside(from)
	header := func(name, value string) {
		switch name = strings.ToLower(strings.TrimSpace(name)); {
		case name == "host":
			host = strings.TrimSpace(value)
		case name == "user-agent":
			tool = tool || testTool.MatchString(truncateForTest(value))
		case name == "x-forwarded-for" || name == "x-real-ip":
			// Behind a proxy the sender is whoever the proxy says.
			for part := range strings.SplitSeq(truncateForTest(value), ",") {
				if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil && outside(a) {
					forwarded = true
				}
			}
		case testHeader.MatchString(name):
			tool = true
		}
	}
	switch headers := event.Details["headers"].(type) {
	case map[string]any:
		for name, value := range headers {
			header(name, fmt.Sprint(value))
		}
	case string:
		for line := range strings.Lines(truncateForTest(headers)) {
			name, value, _ := strings.Cut(line, ":")
			header(name, value)
		}
	}
	for _, key := range []string{"host", "server_name", "url", "endpoint"} {
		if host == "" {
			host = DetailText(event, key)
		}
	}
	return !forwarded && testSystem(host), tool
}

// testSystem is true for names such as staging.shop.example. The ending of a
// public name does not count: a .dev site is as real as any other.
func testSystem(host string) bool {
	host = strings.ToLower(truncateForTest(host))
	if _, rest, ok := strings.Cut(host, "://"); ok {
		host = rest
	}
	host, _, _ = strings.Cut(host, "/")
	host, _, _ = strings.Cut(host, ":")
	labels := strings.Split(host, ".")
	if last := labels[len(labels)-1]; len(labels) > 1 {
		if last == "test" || last == "localhost" {
			return true
		}
		labels = labels[:len(labels)-1]
	}
	for _, label := range labels {
		if testLabel.MatchString(label) {
			return true
		}
	}
	return false
}

func truncateForTest(s string) string { return s[:min(len(s), 2048)] }
