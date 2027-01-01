package apifortress

import (
	"context"
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func alertTypes(t *testing.T, events ...*core.SecurityEvent) map[string]core.Severity {
	t.Helper()
	found := map[string]core.Severity{}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) { found[a.Type] = max(found[a.Type], a.Severity) })
	f := New()
	if err := f.Start(context.Background(), nil, pipeline, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	for _, e := range events {
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return found
}

func request(kind string, details map[string]any) *core.SecurityEvent {
	e := core.NewSecurityEvent("test", kind, core.SeverityInfo, "")
	e.SourceIP, e.Details = "198.51.100.4", details
	return e
}

func TestCodeTriedAcrossRequests(t *testing.T) {
	many := func(n int, kind string, details func(i int) map[string]any) []*core.SecurityEvent {
		var out []*core.SecurityEvent
		for i := range n {
			out = append(out, request(kind, details(i)))
		}
		return out
	}
	graphql := func(user string) func(int) map[string]any {
		return func(i int) map[string]any {
			return map[string]any{"body": fmt.Sprintf(`{"query":"mutation { verifyOtp(email: \"%s\", code: \"%06d\"){ok} }"}`, user, i)}
		}
	}
	rest := func(i int) map[string]any {
		return map[string]any{"method": "POST", "path": "/api/auth/otp/verify", "body": fmt.Sprintf(`{"phone":"+15550100","code":"%06d"}`, i), "status_code": 401}
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"graphql": many(manyCodeTries, "graphql_request", graphql("a@b.example")),
		"rest":    many(manyCodeTries, "api_request", rest),
	} {
		if alertTypes(t, events...)["code_guessing"] != core.SeverityHigh {
			t.Errorf("%s guessing was missed", name)
		}
	}
	// One account, tried by its name and by its mail address in turn.
	names := []string{"ana", "ANA@b.example", "+15550100"}
	byTurns := func(id bool) []*core.SecurityEvent {
		return many(manyCodeTries, "graphql_request", func(i int) map[string]any {
			key := []string{"username", "email", "phone"}[i%3]
			d := map[string]any{key: names[i%3], "body": fmt.Sprintf(`{"query":"mutation { verifyOtp(%s: \"%s\", code: \"%06d\"){ok} }"}`, key, names[i%3], i)}
			if id {
				d["user_id"] = "u-ana"
			}
			return d
		})
	}
	if alertTypes(t, byTurns(true)...)["code_guessing"] != core.SeverityHigh {
		t.Error("three names of one account were counted apart")
	}
	if _, ok := alertTypes(t, byTurns(false)...)["code_guessing"]; ok {
		t.Error("without an ID these are three accounts")
	}
	// A thief signs in with an own account and guesses the codes of somebody else.
	victim := many(manyCodeTries, "graphql_request", func(i int) map[string]any {
		d := graphql("a@b.example")(i)
		d["username"], d["user_id"] = "thief", fmt.Sprint("t", i%4)
		return d
	})
	if alertTypes(t, victim...)["code_guessing"] != core.SeverityHigh {
		t.Error("the account in the text must count")
	}
	if _, ok := alertTypes(t, many(5, "graphql_request", graphql("a@b.example"))...)["code_guessing"]; ok {
		t.Error("five tries are a person who mistypes")
	}
	lookups := many(30, "graphql_request", func(int) map[string]any {
		return map[string]any{"user_id": "u1", "body": `query { checkFlight(code: "LHR"){ok} }`}
	})
	if _, ok := alertTypes(t, lookups...)["code_guessing"]; ok {
		t.Error("a code that names a thing is no secret")
	}
	different := many(30, "graphql_request", func(i int) map[string]any { return graphql(fmt.Sprintf("u%d@b.example", i))(i) })
	if _, ok := alertTypes(t, different...)["code_guessing"]; ok {
		t.Error("one try each for many accounts behind one address")
	}
}

func TestWrongSignatureAccepted(t *testing.T) {
	message := func(status int, extra map[string]any) *core.SecurityEvent {
		details := map[string]any{"method": "POST", "path": "/webhooks/payments", "status_code": status, "body": `{"type":"checkout.session.completed","payment_status":"paid"}`}
		for k, v := range extra {
			details[k] = v
		}
		return request("api_request", details)
	}
	stripe := map[string]any{"webhook_provider": "stripe", "validated": false}
	if got := alertTypes(t, message(200, stripe))["webhook_signature_ignored"]; got != core.SeverityCritical {
		t.Errorf("accepted forged payment: %v", got)
	}
	if got := alertTypes(t, message(200, map[string]any{"signature_valid": "false"}))["webhook_signature_ignored"]; got == 0 {
		t.Error("a bad signature on a webhook address was missed")
	}
	for name, e := range map[string]*core.SecurityEvent{
		"refused":          message(401, stripe),
		"good signature":   message(200, map[string]any{"webhook_provider": "stripe", "validated": true}),
		"no signed sender": message(200, map[string]any{"validated": false}),
	} {
		if _, ok := alertTypes(t, e)["webhook_signature_ignored"]; ok {
			t.Errorf("%s was reported", name)
		}
	}
}

func TestSharePointPageWrittenAnyWay(t *testing.T) {
	for _, path := range []string{"/_layouts/15/ToolPane.aspx", "/_layouts/15/ToolPane.aspx/", "/_layouts/15//toolpane.aspx/x", "/_layouts/15/ToolPane%2Easpx/?DisplayMode=Edit", `/_layouts\15\ToolPane.aspx.`} {
		e := request("http_request", map[string]any{"method": "POST", "path": path, "body": "MSOTlPn_DWP=x", "status_code": 200})
		if alertTypes(t, e)["known_auth_bypass"] != core.SeverityCritical {
			t.Errorf("%s was missed", path)
		}
	}
	e := request("http_request", map[string]any{"method": "POST", "path": "/_layouts/15/viewlsts.aspx/toolpane", "body": "MSOTlPn_DWP=x", "status_code": 200})
	if _, ok := alertTypes(t, e)["known_auth_bypass"]; ok {
		t.Error("another page was reported")
	}
}
