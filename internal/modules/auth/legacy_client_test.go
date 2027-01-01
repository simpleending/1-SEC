package auth

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestOldProtocolIsToldOnce(t *testing.T) {
	cp := makeCapturingPipeline()
	f := startedModuleWithPipeline(t, cp)
	defer f.Stop()
	signIn := func(kind, user, client string) int {
		before := cp.countType("legacy_sign_in")
		e := core.NewSecurityEvent("entra", kind, core.SeverityInfo, "sign-in")
		e.ObservationOnly, e.SourceIP = true, "198.51.100.20"
		e.Details = map[string]any{"username": user, "provider": "entra", "client_app": client}
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		return cp.countType("legacy_sign_in") - before
	}
	for _, client := range []string{"IMAP4", "POP3", "Authenticated SMTP", "Exchange ActiveSync", "Other clients", "MAPI Over HTTP"} {
		if signIn("auth_success", "ana@corp.example", client) != 1 {
			t.Error(client, "must be told")
		}
		if signIn("auth_success", "ana@corp.example", client) != 0 {
			t.Error(client, "must be told once")
		}
	}
	if signIn("auth_success", "ben@corp.example", "IMAP4") != 1 {
		t.Error("another account counts for itself")
	}
	for _, client := range []string{"", "Browser", "Mobile Apps and Desktop clients", "modern clients", "IMAP reader for teams", "Outlook", "Popcorn", "SMTP2GO"} {
		if signIn("auth_success", "cat@corp.example", client) != 0 {
			t.Error(client, "is not an old protocol")
		}
	}
	if signIn("auth_failure", "dan@corp.example", "IMAP4") != 0 {
		t.Error("a refused sign-in is a guess, not a use")
	}
	for _, a := range cp.alerts {
		if a.Type == "legacy_sign_in" && a.Severity != core.SeverityMedium {
			t.Fatal(a)
		}
	}
}

func TestNTLMVersionOneIsLowAndOnceADay(t *testing.T) {
	cp := makeCapturingPipeline()
	f := startedModuleWithPipeline(t, cp)
	defer f.Stop()
	signIn := func(user, key, value string) int {
		before := cp.countType("ntlmv1_sign_in")
		e := core.NewSecurityEvent("windows", "auth_success", core.SeverityInfo, "sign-in")
		e.SourceIP = "10.2.3.4"
		e.Details = map[string]any{"username": user, key: value}
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		return cp.countType("ntlmv1_sign_in") - before
	}
	if signIn("ana", "lm_package", "NTLM V1") != 1 || signIn("ben", "auth_protocol", "ntlmv1") != 1 || signIn("cat", "auth_protocol", "NTLMv1") != 1 {
		t.Error("version 1 must be told")
	}
	if signIn("ana", "lm_package", "NTLM V1") != 0 {
		t.Error("once a day is enough")
	}
	for _, quiet := range [][3]string{{"dan", "lm_package", "NTLM V2"}, {"dan", "lm_package", "-"}, {"dan", "auth_protocol", "ntlm"}, {"dan", "auth_protocol", "Kerberos"},
		{"ANONYMOUS LOGON", "lm_package", "NTLM V1"}, {"", "lm_package", "NTLM V1"}, {"dan", "lm_package", "LM"}, {"dan", "auth_protocol", "ntlmv10"}} {
		if signIn(quiet[0], quiet[1], quiet[2]) != 0 {
			t.Error(quiet)
		}
	}
	for _, a := range cp.alerts {
		if a.Type == "ntlmv1_sign_in" && a.Severity != core.SeverityLow {
			t.Error(a.Severity)
		}
	}
}
