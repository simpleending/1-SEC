package auth

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func loudest(t *testing.T, events []*core.SecurityEvent, every time.Duration) map[string]core.Severity {
	t.Helper()
	got := map[string]core.Severity{}
	synctest.Test(t, func(t *testing.T) {
		cp := makeCapturingPipeline()
		f := New()
		if err := f.Start(t.Context(), nil, cp.pipeline, core.DefaultConfig()); err != nil {
			t.Fatal(err)
		}
		defer f.Stop()
		for _, e := range events {
			if err := f.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			time.Sleep(every)
		}
		synctest.Wait()
		cp.mu.Lock()
		defer cp.mu.Unlock()
		for _, a := range cp.alerts {
			if old, ok := got[a.Type]; !ok || a.Severity > old {
				got[a.Type] = a.Severity
			}
		}
	})
	return got
}

func authEvent(kind, ip, agent string, details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("idp", kind, core.SeverityInfo, "record")
	e.SourceIP, e.UserAgent = ip, agent
	for key, value := range details {
		e.Details[key] = value
	}
	return e
}

const desktopBrowser = "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0"

func TestServiceAccountSignedInByHand(t *testing.T) {
	signIn := func(ip, agent string, details map[string]any) []*core.SecurityEvent {
		return []*core.SecurityEvent{authEvent("login_success", ip, agent, details)}
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"windows remote desktop": signIn("93.184.20.9", "", map[string]any{"username": `LAB\svcbuild`, "logon_type": "10"}),
		"typed in a browser":     signIn("93.184.20.9", desktopBrowser, map[string]any{"username": "erp.svc@lab.example", "auth_method": "password"}),
		"named by its kind":      signIn("93.184.20.9", "", map[string]any{"username": "nightly", "account_type": "ServiceAccount", "interactive": true}),
	} {
		if got := loudest(t, events, 0); got["service_account_signin"] < core.SeverityHigh {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"its program with a secret": signIn("93.184.20.9", "python-requests/2.32", map[string]any{"username": "svc-build", "auth_method": "client_secret"}),
		"non interactive":           signIn("93.184.20.9", desktopBrowser, map[string]any{"username": "svc-build", "signin_type": "non_interactive", "auth_method": "password"}),
		"a browser test":            signIn("93.184.20.9", "Mozilla/5.0 HeadlessChrome/130.0", map[string]any{"username": "svc-uitest", "auth_method": "password"}),
		"a person":                  signIn("93.184.20.9", desktopBrowser, map[string]any{"username": "service-desk-anna", "method": "interactive"}),
		"from inside":               signIn("10.3.3.3", desktopBrowser, map[string]any{"username": "svc-build", "method": "interactive"}),
		"refused":                   signIn("93.184.20.9", desktopBrowser, map[string]any{"username": "svc-build", "method": "interactive", "success": false}),
	} {
		if got := loudest(t, events, 0); got["service_account_signin"] >= core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
	events := signIn("93.184.20.9", desktopBrowser, map[string]any{"username": "svc-build", "method": "interactive"})
	events = append(events, authEvent("api_key_usage", "93.184.20.9", "", map[string]any{"username": "svc-build", "token_id": "k1", "action": "secretsmanager:GetSecretValue"}))
	if got := loudest(t, events, time.Minute); got["service_account_signin"] != core.SeverityCritical {
		t.Errorf("secrets after the sign-in: %v", got)
	}
}

func TestOneKindOfCallIsOneAction(t *testing.T) {
	calls := func(action func(i int) string) []*core.SecurityEvent {
		events := []*core.SecurityEvent{}
		for i := range 60 {
			events = append(events, authEvent("api_key_usage", "10.3.3.3", "", map[string]any{"username": "builder", "token_id": "k9", "action": action(i)}))
		}
		return events
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"numbered records": calls(func(i int) string { return fmt.Sprintf("GET /api/builds/%d/log?page=%d", 700+i, i) }),
		"record ids":       calls(func(i int) string { return fmt.Sprintf("GET /blobs/9f1c2a7e4b%04dabcd", i) }),
	} {
		if got := loudest(t, events, time.Second); got["anomalous_token_activity"] >= core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
	events := calls(func(i int) string {
		return []string{"GET /a", "GET /b", "GET /c", "GET /d", "GET /e", "GET /f"}[i%6]
	})
	events = append(events, authEvent("api_key_usage", "10.3.3.3", "", map[string]any{"username": "builder", "token_id": "k9", "action": "DELETE /api/users/55"}))
	// Most calls are new on the first day of a key. Later a new one stands out.
	if got := loudest(t, events, time.Second); got["anomalous_token_activity"] != core.SeverityLow {
		t.Errorf("a new kind of action on the first day: %v", got)
	}
	if got := loudest(t, events, 30*time.Minute); got["anomalous_token_activity"] != core.SeverityMedium {
		t.Errorf("a new kind of action later: %v", got)
	}
}

func TestCompanyVPNWithCertificate(t *testing.T) {
	move := func(method string) []*core.SecurityEvent {
		var events []*core.SecurityEvent
		for _, at := range []struct{ ip, country string }{{"93.184.20.9", "FR"}, {"93.184.77.3", "PL"}} {
			events = append(events, authEvent("login_success", at.ip, desktopBrowser, map[string]any{"username": "a.roux", "auth_method": method, "country_code": at.country}))
		}
		return events
	}
	for _, method := range []string{"mfa_certificate", "Windows Hello for Business", "x509_mfa"} {
		if got := loudest(t, move(method), 10*time.Minute); got["distant_login"] >= core.SeverityMedium {
			t.Errorf("%s: %v", method, got)
		}
	}
	for _, method := range []string{"password_mfa", "certificate_skipped"} {
		if got := loudest(t, move(method), 10*time.Minute); got["distant_login"] < core.SeverityMedium {
			t.Errorf("%s: %v", method, got)
		}
	}
}
