package deepfake

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// run sends events through a new shield and returns the worst severity of each
// alert type.
func run(t *testing.T, send func(event func(kind string, details map[string]any))) map[string]core.Severity {
	t.Helper()
	found := map[string]core.Severity{}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) { found[a.Type] = max(found[a.Type], a.Severity) })
	s := startedShield(t, pipeline)
	defer s.Stop()
	send(func(kind string, details map[string]any) {
		e := core.NewSecurityEvent("test", kind, core.SeverityInfo, "")
		e.Details = details
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	})
	return found
}

func TestOneMailboxSendsTheSameShareToMany(t *testing.T) {
	wave := func(n int, extra map[string]any) map[string]core.Severity {
		return run(t, func(event func(string, map[string]any)) {
			for i := range n {
				details := map[string]any{"sender": "a@corp.example", "subject": "A.Smith shared 'Plan' with you",
					"body": fmt.Sprintf("Please review and sign: https://files.elsewhere.example/s/%d", i)}
				for k, v := range extra {
					details[k] = v
				}
				event("email_sent", details)
			}
		})
	}
	if wave(manyLured, nil)["lure_wave"] != core.SeverityHigh {
		t.Error("the wave was missed")
	}
	if _, ok := wave(manyLured-1, nil)["lure_wave"]; ok {
		t.Error("a team share is not a wave")
	}
	if _, ok := wave(manyLured, map[string]any{"body": "Please review and sign: https://docs.corp.example/s/1"})["lure_wave"]; ok {
		t.Error("a link to the own site")
	}
	if _, ok := wave(manyLured, map[string]any{"subject": "Our spring offer", "body": "See https://shop.elsewhere.example"})["lure_wave"]; ok {
		t.Error("a mailing that shares nothing")
	}
	list := map[string]any{"headers": "List-Unsubscribe: <mailto:off@corp.example>\nPrecedence: bulk"}
	if wave(manyLured, list)["lure_wave"] != core.SeverityLow {
		t.Error("a newsletter is recorded at LOW")
	}
	if wave(manyLured, map[string]any{"headers": "List-Unsubscribe: <mailto:off@corp.example>"})["lure_wave"] != core.SeverityHigh {
		t.Error("one header is not enough")
	}
}

func TestProgramDressedUpAsADocument(t *testing.T) {
	for _, tc := range []struct {
		name, body, files string
		want              core.Severity
	}{
		{"double ending", "see attached", "invoice.pdf.exe", core.SeverityHigh},
		{"locked and disguised", "the password is 2026", "cv.zip containing cv.docx.lnk", core.SeverityCritical},
		{"locked program", "Passwort: geheim1", "tool.7z (tool.scr)", core.SeverityHigh},
		{"locked documents", "password: x7k2m", "salaries.zip", 0},
		{"a program without lock", "as discussed", "setup.exe", 0},
		{"plain document", "password: x7k2m", "report.final.pdf", 0},
	} {
		got := run(t, func(event func(string, map[string]any)) {
			event("email_received", map[string]any{"sender": "a@b.example", "body": tc.body, "attachments": tc.files})
		})["disguised_attachment"]
		if got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestUsualPaymentIsLearned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var last core.Severity
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
		pipeline.AddHandler(func(a *core.Alert) {
			if a.Type == "suspicious_request" {
				last = a.Severity
			}
		})
		s := startedShield(t, pipeline)
		defer s.Stop()
		pay := func(change map[string]any) core.Severity {
			last = 0
			e := core.NewSecurityEvent("test", "wire_transfer_request", core.SeverityInfo, "")
			e.Details = map[string]any{"requester": "ap@corp.example", "request_type": "payment_run", "channel": "erp",
				"payee_account": "DE00 1", "currency": "EUR", "amount": 180000.0, "urgency": "high"}
			for k, v := range change {
				e.Details[k] = v
			}
			if err := s.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			return last
		}
		for day := range habitDays {
			if got := pay(nil); got != core.SeverityCritical {
				t.Errorf("day %d: %v", day, got)
			}
			pay(nil) // a second request of the same day is not another day
			time.Sleep(7 * 24 * time.Hour)
		}
		if got := pay(nil); got != core.SeverityLow {
			t.Errorf("usual payment: %v", got)
		}
		for name, change := range map[string]map[string]any{
			"new account":     {"payee_account": "GB00 9"},
			"other channel":   {"channel": "email"},
			"far larger":      {"amount": 900000.0},
			"asks for secret": {"body": "Do not tell anyone about this"},
		} {
			if got := pay(change); got < core.SeverityHigh {
				t.Errorf("%s: %v", name, got)
			}
		}
		if got := pay(map[string]any{"payee_account": "FR00 7", "urgency": "normal", "amount": 4000.0}); got < core.SeverityHigh {
			t.Errorf("a known payer with a new account is not a new name: %v", got)
		}
	})
}

// A mailbox that is taken over asks for a large sum at once.
func TestFirstPaymentOfAKnownWriter(t *testing.T) {
	for amount, want := range map[float64]core.Severity{45000: core.SeverityHigh, 9000: 0} {
		got := run(t, func(event func(string, map[string]any)) {
			for range 30 {
				event("email_received", map[string]any{"sender": "cfo@corp.example", "subject": "Numbers", "body": "The report is attached."})
			}
			event("wire_transfer_request", map[string]any{"requester": "cfo@corp.example", "request_type": "wire", "channel": "email", "amount": amount, "urgency": "normal"})
		})["suspicious_request"]
		if got != want {
			t.Errorf("%.0f: %v, want %v", amount, got, want)
		}
	}
}

func TestStaffNoticeAsksForNothing(t *testing.T) {
	notice := func(kind, body string) core.Severity {
		return run(t, func(event func(string, map[string]any)) {
			event("urgent_request", map[string]any{"requester": "it@corp.example", "request_type": kind, "urgency": "high", "body": body})
		})["suspicious_request"]
	}
	if got := notice("all_staff_notice", "The file server is down. Never send us your password."); got != core.SeverityLow {
		t.Errorf("notice: %v", got)
	}
	for name, got := range map[string]core.Severity{
		"asks for a code":  notice("all_staff_notice", "Reply with your code today."),
		"asks with a link": notice("notice", "Never send your password. Confirm at https://x.example"),
		"not a notice":     notice("favour", "Are you at your desk?"),
	} {
		if got < core.SeverityHigh {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestLettersOnlySignInCode(t *testing.T) {
	const page = "Join here: https://microsoft.com/devicelogin "
	for text, want := range map[string]bool{
		page + "and enter the code BXKDQWMTL":  true,
		page + "Code: HJKD-QMZP":               true,
		page + "\nQWKDMNBVC\n":                 true,
		page + "IMPORTANT meeting at noon":     false,
		page + "Your meeting code is abcdefgh": false,
		"Meeting code: BXKDQWMTL":              false,
	} {
		if got := codeInvitation(core.NewRuleText(text), text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestSalaryChangeFromSomebodyWhoCannotBeCalled(t *testing.T) {
	for _, body := range []string{
		"He cerrado mi cuenta anterior. ¿Puedes ingresar mi nómina en otra? No puedo atender llamadas.",
		"Ich kann gerade nicht telefonieren. Mein Konto wurde geschlossen, bitte das Gehalt neu überweisen.",
		"I closed my old account, please update my direct deposit. I cannot take calls today.",
	} {
		got := run(t, func(event func(string, map[string]any)) {
			event("email_received", map[string]any{"sender": "a@b.example", "body": body})
		})["payment_redirect"]
		if got < core.SeverityMedium {
			t.Errorf("%q: %v", body, got)
		}
	}
}
