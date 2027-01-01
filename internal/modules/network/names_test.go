package network

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

var someWords = strings.Fields("river stone happy garden silver window market yellow forest summer winter paper bridge orange coffee morning travel island castle dragon")

// wordName is a name as some malware builds it: two words and a common ending.
func wordName(i int) string {
	return someWords[i%20] + someWords[i/20%20] + []string{".com", ".net", ".info", ".co.uk"}[i%4]
}

// asked is a lookup without an address, as a program on the computer sees it.
func asked(host, name, answer string) *core.SecurityEvent {
	e := core.NewSecurityEvent("sysmon", "dns_query", core.SeverityInfo, "")
	e.Details["host_id"], e.Details["domain"], e.Details["query_type"] = host, name, "A"
	if answer != "" {
		e.Details["response_code"] = answer
	}
	return e
}

func TestGeneratedNames(t *testing.T) {
	random := func(i int) string { return fmt.Sprintf("xk%dqzvbtwrjnmplhgfd%dk.com", i, i*7) }
	for name, c := range map[string]struct {
		make     func(i int) []*core.SecurityEvent
		severity core.Severity
		says     string
	}{
		"words, Zeek": {func(i int) []*core.SecurityEvent {
			return []*core.SecurityEvent{sensorEvent("dns_query", office, dc, "domain", wordName(i), "query_type", "A", "response_code", "NXDOMAIN")}
		}, core.SeverityMedium, office},
		"words, Suricata": {func(i int) []*core.SecurityEvent {
			return []*core.SecurityEvent{sensorEvent("dns_query", office, dc, "domain", wordName(i), "query_type", "A"),
				sensorEvent("dns_response", office, dc, "domain", wordName(i), "response_code", "NXDOMAIN")}
		}, core.SeverityMedium, office},
		"words among ordinary lookups": {func(i int) []*core.SecurityEvent {
			events := []*core.SecurityEvent{asked("PC7", wordName(i), "9003")}
			if i%3 == 0 {
				events = append(events, asked("PC7", "www.example.com", "0"))
			}
			return events
		}, core.SeverityMedium, "computer PC7"},
		"random, without an address": {func(i int) []*core.SecurityEvent {
			return []*core.SecurityEvent{asked("PC7", random(i), "")}
		}, core.SeverityHigh, "computer PC7"},
		"random, all fail": {func(i int) []*core.SecurityEvent {
			return []*core.SecurityEvent{asked("PC7", random(i), "NXDOMAIN")}
		}, core.SeverityHigh, "computer PC7"},
	} {
		top := 0
		alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
			for i := range 300 {
				for _, e := range c.make(i) {
					send(e)
				}
			}
		})
		for _, a := range alerts {
			if a.Type == "dga_domain" && a.Severity == c.severity && strings.Contains(a.Description, c.says) {
				top++
			}
		}
		// The first two random names are told as MEDIUM before the third makes it HIGH.
		if top != 1 || c.severity == core.SeverityMedium && len(alerts) != 1 || len(alerts) > 3 {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
}

func TestMissingNamesThatAreOrdinary(t *testing.T) {
	for name, make := range map[string]func(i int) *core.SecurityEvent{
		"mail server asks block lists": func(i int) *core.SecurityEvent {
			return asked("MX", fmt.Sprintf("%d.%d.0.10.zen.spamhaus.example", i%250, i/250), "NXDOMAIN")
		},
		"reverse lookups": func(i int) *core.SecurityEvent {
			return asked("MX", fmt.Sprintf("%d.%d.0.10.in-addr.arpa", i%250, i/250), "NXDOMAIN")
		},
		"browser tries random words": func(i int) *core.SecurityEvent {
			return asked("PC", wordName(i)[:8], "NXDOMAIN")
		},
		"browser with the own ending": func(i int) *core.SecurityEvent {
			return asked("PC", wordName(i)[:8]+".corp.example.com", "NXDOMAIN")
		},
		"wrong ending added to every name": func(i int) *core.SecurityEvent {
			return asked("PC", wordName(i)+".office.local", "NXDOMAIN")
		},
		"names that exist": func(i int) *core.SecurityEvent { return asked("PC", wordName(i), "NOERROR") },
		"a few typing mistakes": func(i int) *core.SecurityEvent {
			return asked("PC", wordName(i%40), "NXDOMAIN")
		},
		"crawler meets many dead names": func(i int) *core.SecurityEvent {
			if i%5 < 2 {
				return asked("BOT", wordName(i), "NXDOMAIN")
			}
			return asked("BOT", wordName(i), "NOERROR")
		},
		"name server of the office": func(i int) *core.SecurityEvent {
			if i%10 == 0 {
				return asked("NS", wordName(i), "NXDOMAIN")
			}
			return asked("NS", "www.example.com", "NOERROR")
		},
		"each from another computer": func(i int) *core.SecurityEvent {
			return asked(fmt.Sprintf("PC%d", i), wordName(i), "NXDOMAIN")
		},
		"server does not answer": func(i int) *core.SecurityEvent { return asked("PC", wordName(i), "SERVFAIL") },
		"nobody is named":        func(i int) *core.SecurityEvent { return asked("", wordName(i), "NXDOMAIN") },
	} {
		alerts := alertsFor(t, func(send func(*core.SecurityEvent)) {
			for i := range 399 {
				send(make(i))
			}
		})
		for _, a := range alerts {
			if a.Type == "dga_domain" {
				t.Errorf("%s:%s", name, list(alerts[:1]))
				break
			}
		}
	}
}
