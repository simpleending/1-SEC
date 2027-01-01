package core

import (
	"strings"
	"testing"
)

// An exception for one thing must never quiet the same finding about another.
func TestAnExceptionCoversOneResource(t *testing.T) {
	alert := func(details map[string]any) *Alert {
		e := NewSecurityEvent("supply_chain", "package_install", SeverityHigh, "x")
		for key, value := range details {
			e.Details[key] = value
		}
		a := NewAlert(e, "Typosquatting Suspected", "x")
		a.Type = "typosquatting"
		return a
	}
	long := strings.Repeat("a", 400)
	for _, c := range []struct{ same, other map[string]any }{
		{map[string]any{"package_name": "lodahs", "version": "1"}, map[string]any{"package_name": "expresss", "version": "1"}},
		{map[string]any{"namespace": "test-area", "user": "ana"}, map[string]any{"namespace": "production", "user": "ana"}},
		{map[string]any{"namespace": "a", "resource": "b"}, map[string]any{"namespace": "a"}},
		{map[string]any{"resource": long + "1"}, map[string]any{"resource": long + "2"}},
		{map[string]any{"resource": "a\u202eb"}, map[string]any{"resource": "a\u202ec"}},
		{map[string]any{"package_name": "x"}, map[string]any{}},
		{map[string]any{}, map[string]any{"package_name": "x"}},
	} {
		x := OpenAlertExceptions(t.TempDir())
		_, conditions, err := x.Add(alert(c.same), ExceptionRequest{Reason: "checked", Author: "me", AcceptRisk: true})
		if err != nil {
			t.Fatal(err)
		}
		shown := false
		for _, condition := range conditions {
			shown = shown || condition.Name == "resource"
		}
		if shown != (alert(c.same).About().Resource != "") {
			t.Errorf("%v: the explanation is %v", c.same, conditions)
		}
		if x.apply(alert(c.same)) == "" {
			t.Errorf("%v is not covered", c.same)
		}
		if x.apply(alert(c.other)) != "" {
			t.Errorf("an exception for %v also covers %v", c.same, c.other)
		}
	}
}

func TestNoExceptionForAlertsThatAddUpAddresses(t *testing.T) {
	for _, title := range []string{distributedTitle, "Many Port Scans From The Internet"} {
		a := NewAlert(NewSecurityEvent("m", "t", SeverityMedium, "x"), title, "x")
		if _, _, err := OpenAlertExceptions(t.TempDir()).Propose(a, ExceptionRequest{AcceptRisk: true}); err == nil {
			t.Errorf("%q can get an exception", title)
		}
	}
}
