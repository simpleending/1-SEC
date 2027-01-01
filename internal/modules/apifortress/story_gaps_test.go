package apifortress

import (
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func worstAlert(t *testing.T, kind string, n int, build func(i int, e *core.SecurityEvent)) (worst core.Severity, found bool) {
	t.Helper()
	cp := newCapPipeline()
	f := startedFortress(t, cp.AlertPipeline)
	defer f.Stop()
	for i := range n {
		e := core.NewSecurityEvent("web", "api_request", core.SeverityInfo, "request")
		build(i, e)
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range cp.GetAlerts(core.SeverityInfo, 10000) {
		if a.Type == kind {
			worst, found = max(worst, a.Severity), true
		}
	}
	return worst, found
}

func record(e *core.SecurityEvent, ip, path, query, user, role string) {
	e.SourceIP = ip
	e.Details["method"], e.Details["path"], e.Details["status_code"] = "GET", path, 200
	if query != "" {
		e.Details["query"] = query
	}
	if user != "" {
		e.Details["user_id"] = user
	}
	if role != "" {
		e.Details["user_role"] = role
	}
}

func TestWalkThroughNumberedRecords(t *testing.T) {
	for name, build := range map[string]func(i int, e *core.SecurityEvent){
		"in the path": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/v3/patients/%d", 52000+i), "", "u-77", "")
		},
		"with a prefix and file type": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/download/statements/ST-%d.pdf", 9000+i), "", "u-77", "")
		},
		"in the query, no sign-in": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", "/portal/view", fmt.Sprintf("invoice_id=%d", 100+i*2), "", "")
		},
		"one name, typed in four ways": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/v3/patients/%d", 52000+i), "", "", "")
			e.Details["username"] = []string{"ana", "Ana", "aNa", "anA"}[i%4]
		},
		"staff role from outside": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/api/customers/%d", i), "", "u-3", "support")
		},
	} {
		if s, _ := worstAlert(t, "bola", 130, build); s < core.SeverityMedium {
			t.Errorf("%s: %s", name, s)
		}
	}
	for name, build := range map[string]func(i int, e *core.SecurityEvent){
		"own records far apart": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/api/orders/%d", 1000+i*37), "", "u-77", "")
		},
		"own order history by page": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", "/api/me/orders", fmt.Sprintf("page=%d&per_page=50", i), "u-77", "")
		},
		"public products": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/api/products/%d", i), "", "u-77", "")
		},
		"staff from inside": func(i int, e *core.SecurityEvent) {
			record(e, "10.6.6.6", fmt.Sprintf("/api/customers/%d", i), "", "u-3", "support")
		},
		"refused": func(i int, e *core.SecurityEvent) {
			record(e, "93.184.20.9", fmt.Sprintf("/v3/patients/%d", i), "", "u-77", "")
			e.Details["status_code"] = 403
		},
	} {
		if s, _ := worstAlert(t, "bola", 130, build); s >= core.SeverityMedium {
			t.Errorf("%s: %s", name, s)
		}
	}
}

func TestLoadTestAgainstPerformanceSystem(t *testing.T) {
	visits := func(ip, host, agent, forwarded string) func(int, *core.SecurityEvent) {
		return func(i int, e *core.SecurityEvent) {
			record(e, ip, "/api/search", "", "", "")
			headers := map[string]any{"Host": host}
			if forwarded != "" {
				headers["X-Forwarded-For"] = forwarded
			}
			e.UserAgent, e.Details["headers"] = agent, headers
		}
	}
	if s, found := worstAlert(t, "api_rate_limit", 600, visits("10.2.2.2", "api.loadtest.shop.example", "Gatling/3.9", "")); !found || s > core.SeverityLow {
		t.Errorf("own load test: %v %s", found, s)
	}
	for name, build := range map[string]func(int, *core.SecurityEvent){
		"outside":               visits("93.184.20.9", "perf.shop.example", "Gatling/3.9", ""),
		"behind a proxy":        visits("10.2.2.2", "perf.shop.example", "Gatling/3.9", "93.184.20.9"),
		"live system":           visits("10.2.2.2", "api.shop.example", "Gatling/3.9", ""),
		"no test tool":          visits("10.2.2.2", "perf.shop.example", "Mozilla/5.0", ""),
		"name ends like a test": visits("10.2.2.2", "shop.perf", "Gatling/3.9", ""),
	} {
		if s, _ := worstAlert(t, "api_rate_limit", 600, build); s < core.SeverityMedium {
			t.Errorf("%s: %s", name, s)
		}
	}
}
