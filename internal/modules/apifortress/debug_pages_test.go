package apifortress

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestDebugPages(t *testing.T) {
	get := func(path string, status, size int, from string) *core.SecurityEvent {
		e := apiCall("GET", path, status, nil)
		e.Details["response_size"], e.SourceIP = size, from
		return e
	}
	const visitor = "93.184.20.9"
	honest := []*core.SecurityEvent{get("/", 200, 900, visitor), get("/nothing", 404, 100, visitor)}
	signedIn := get("/actuator/env", 200, 5000, visitor)
	signedIn.Details["user_id"] = "ana"
	for name, c := range map[string]struct {
		before []*core.SecurityEvent
		event  *core.SecurityEvent
		want   string
	}{
		"open":                          {honest, get("/actuator/env", 200, 5000, visitor), "HIGH"},
		"below another folder":          {honest, get("/shop/debug/pprof/heap?x=1", 200, 5000, visitor), "HIGH"},
		"written in another way":        {honest, get("/a/../%70hpinfo.php", 200, 5000, visitor), "HIGH"},
		"refused":                       {honest, get("/actuator/env", 403, 50, visitor), ""},
		"not there":                     {honest, get("/actuator/env", 404, 50, visitor), ""},
		"sent to the sign-in page":      {honest, get("/actuator/env", 302, 0, visitor), ""},
		"broken":                        {honest, get("/phpinfo.php", 500, 50, visitor), ""},
		"the front page for everything": {honest[:1], get("/actuator/env", 200, 900, visitor), ""},
		"nothing known about the site":  {nil, get("/actuator/env", 200, 5000, visitor), "MEDIUM"},
		"own network":                   {honest, get("/actuator/env", 200, 5000, "10.0.0.3"), "LOW"},
		"with a sign-in":                {honest, signedIn, ""},
		"metrics":                       {honest, get("/metrics", 200, 5000, visitor), "MEDIUM"},
		"metrics for the own server":    {honest, get("/metrics", 200, 5000, "10.0.0.3"), ""},
		"manual":                        {honest, get("/swagger-ui/index.html", 200, 5000, visitor), "LOW"},
		"health":                        {honest, get("/actuator/health", 200, 50, visitor), ""},
		"environment":                   {honest, get("/environment", 200, 5000, visitor), ""},
		"envelopes":                     {honest, get("/shop/envelopes", 200, 5000, visitor), ""},
		"tracking":                      {honest, get("/trace-my-order", 200, 5000, visitor), ""},
		"metrics of customers":          {honest, get("/app/metrics/sales", 200, 5000, visitor), ""},
	} {
		got := ofType(sendAll(t, nil, append(append([]*core.SecurityEvent{}, c.before...), c.event)...), "security_misconfiguration")
		if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0].Severity.String() != c.want) {
			t.Errorf("%s: %d alerts, wanted %q %+v", name, len(got), c.want, got)
		}
	}
}

func TestScannerAndBusyPageGiveOneAlert(t *testing.T) {
	var events []*core.SecurityEvent
	for i := range 200 {
		miss := core.NewSecurityEvent("nginx", "http_response", core.SeverityLow, "HTTP 404")
		miss.SourceIP = "93.184.20.9"
		miss.Details["path"], miss.Details["status_code"] = fmt.Sprintf("/a%d/actuator/env", i), "404"
		events = append(events, miss, apiCall("GET", "/debug/vars", 200, nil))
	}
	if got := ofType(sendAll(t, nil, events...), "security_misconfiguration"); len(got) != 1 {
		t.Errorf("%d alerts", len(got))
	}
}
