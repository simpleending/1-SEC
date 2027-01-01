package apifortress

import (
	"context"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func quietFor(path string, rules ...any) map[string]any {
	return map[string]any{"path": path, "rules": rules, "until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "checked with the API team"}
}

func TestExceptionsForAPIRules(t *testing.T) {
	settings := lockedSettings(t)
	settings["exceptions"] = []any{quietFor("/invoices/5", "open_route")}
	browser := map[string]any{"User-Agent": "curl/8"}
	signedIn := apiCall("GET", "/invoices/1", 200, map[string]any{"Authorization": "REDACTED"})
	got := ofType(sendAll(t, settings, signedIn, apiCall("GET", "/invoices/5", 200, browser)), "open_route")
	if len(got) != 0 {
		t.Errorf("excepted page: %s", got[0].Description)
	}
	// The excepted page must not use up the one alert of the whole route.
	got = ofType(sendAll(t, settings, signedIn, apiCall("GET", "/invoices/5", 200, browser), apiCall("GET", "/invoices/6", 200, browser)), "open_route")
	if len(got) != 1 {
		t.Errorf("another page of the route: %d alerts", len(got))
	}

	login := core.NewSecurityEvent("auth", "login_success", core.SeverityInfo, "login")
	login.SourceIP = "10.0.0.9"
	admin := func(path string) *core.SecurityEvent { return apiCall("DELETE", path, 200, nil) }
	settings = map[string]any{"exceptions": []any{quietFor("/admin/cache/*", "auth_bypass_stateful")}}
	got = ofType(sendAll(t, settings, login, admin("/admin/cache/3"), admin("/admin/users/3")), "auth_bypass_stateful")
	if len(got) != 1 || got[0].Severity != core.SeverityCritical {
		t.Errorf("admin pages: %d alerts", len(got))
	}
}

func TestExceptionForACountingRuleIsRefused(t *testing.T) {
	for what, entry := range map[string]map[string]any{
		"adds up many requests": quietFor("/a", "code_guessing"),
		"no such rule":          quietFor("/a", "xss"),
		"has a parameter":       {"path": "/a", "rules": []any{"bfla"}, "until": "2027-06-01", "reason": "why not", "parameter": "q"},
	} {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"exceptions": []any{entry}}}
		f := New()
		if f.Start(context.Background(), nil, nil, cfg) == nil {
			_ = f.Stop()
			t.Errorf("%s: accepted", what)
		}
	}
}
