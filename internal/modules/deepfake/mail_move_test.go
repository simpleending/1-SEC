package deepfake

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// quietBox takes every mail and notes which.
type quietBox struct{ moved chan core.MailPlace }

func (b quietBox) Name() string { return "imap://mail.harborline.example/INBOX" }
func (b quietBox) MoveMail(_ context.Context, p core.MailPlace) (string, string, error) {
	b.moved <- p
	return "mail-1", "moved", nil
}
func (b quietBox) ReturnMail(_ context.Context, id string) error {
	if id != "mail-1" {
		return core.ErrNoSuchMail
	}
	return nil
}

// movedOf plays mails with the numbers 1, 2, 3 and returns those that were moved.
func movedOf(t *testing.T, dry bool, change func(*core.SecurityEvent), mails ...*core.SecurityEvent) (got []uint32) {
	t.Helper()
	box := quietBox{make(chan core.MailPlace, 100)}
	core.RegisterMailMover("box", box)
	defer core.RegisterMailMover("box", nil)
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"mail": map[string]any{"own_domains": []any{"harborline.example"}}}}
	cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: dry, Policies: map[string]core.ResponsePolicyYAML{
		ModuleName: {Enabled: true, MinSeverity: "MEDIUM", MaxActionsPerMin: 1000, Actions: []core.ResponseRuleYAML{{Action: "move_mail", MinSeverity: "MEDIUM"}}}}}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	re := core.NewResponseEngine(zerolog.Nop(), nil, pipeline, cfg)
	re.Start(t.Context())
	s := New()
	if err := s.Start(t.Context(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	for i, e := range mails {
		core.MarkMail(e, core.MailPlace{Mailbox: "box", Validity: 7, UID: uint32(i + 1), Key: "k"})
		if change != nil {
			change(e)
		}
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond) // the action runs beside the alerts
	re.Stop()
	_ = s.Stop()
	close(box.moved)
	for p := range box.moved {
		got = append(got, p.UID)
	}
	slices.Sort(got)
	return got
}

func fraudMails() []*core.SecurityEvent {
	program := letter("Li Wei <li@stranger.example>", "", "Papers", "See the file.")
	program.Details["attachment_details"] = []any{map[string]any{"name": "invoice.pdf.exe", "findings": []any{fileDisguised}}}
	return []*core.SecurityEvent{
		letter("Tom <tom@harborline.example>", strict, "Minutes", "Hello."),
		letter("Tom <tom@harbor1ine.example>", passes("harbor1ine.example"), "Hi", "Hello."),
		program,
		letter("Ann <ann@harborline.example>", strict, "Lunch", "Hello."), // the same campaign
	}
}

func TestOnlySureFraudIsMoved(t *testing.T) {
	if got := movedOf(t, false, nil, fraudMails()...); !slices.Equal(got, []uint32{1, 2, 3, 4}) {
		t.Errorf("moved %v of four frauds", got)
	}
	// These give alerts, but an honest mail can look like this.
	if got := movedOf(t, false, nil,
		letter("Tom <tom@harborline.example>", failed, "Minutes", "Hello."),                                           // the domain has no rule
		letter("News <news@harborline.example>", failed, "Invoice", "Please settle the attached invoice."),            // HIGH, but perhaps a service that is not set up yet
		letter("Tom <tom@harborline.example>", strict+"; arc=pass", "Invoice", "Please settle the attached invoice."), // a forwarder changed it
		letter("Tom <tom@harborline.example>", strings.Replace(strict, "spf=fail smtp.mailfrom=bulk.elsewhere.example", "spf=pass smtp.mailfrom=bounces.lists.apache.example", 1), "Re: invoice", "The invoice module fails.", "List-Id: Dev <dev.lists.apache.example>"), // a list changed it
		letter("PayPal <service@paypa1.example>", passes("paypa1.example"), "Your account", "Verify your password."),                                                                                                                                                      // a name that is not ours
		letter("Ben <ben@partner.example>", passes("partner.example"), "New bank details", "Our bank account changed. Please pay the invoice to IBAN DE02 1203 0000 0000 2020 51."),
		letter("Ben <ben@partner.example>", passes("partner.example"), "Hi", "Hello."),
	); len(got) != 0 {
		t.Errorf("moved %v of mails that nobody can be sure about", got)
	}
	// A forgery that cannot be proven does not hide the next one that can.
	if got := movedOf(t, false, nil,
		letter("Tom <tom@harborline.example>", strict+"; arc=pass", "Invoice", "Please settle the attached invoice."),
		letter("Tom <tom@harborline.example>", strict, "Invoice", "Please settle the attached invoice."),
	); !slices.Equal(got, []uint32{2}) {
		t.Errorf("moved %v, want only the second", got)
	}
	if got := movedOf(t, true, nil, fraudMails()...); len(got) != 0 {
		t.Errorf("a dry run moved %v", got)
	}
}

func TestOnlyOurOwnReaderNamesAMail(t *testing.T) {
	if got := movedOf(t, false, func(e *core.SecurityEvent) { e.Details["mail_mark"] = "box 7 9 k 00" }, fraudMails()...); len(got) != 0 {
		t.Errorf("an invented mark moved %v", got)
	}
	if got := movedOf(t, false, func(e *core.SecurityEvent) { delete(e.Details, "mail_mark") }, fraudMails()...); len(got) != 0 {
		t.Errorf("without a mark %v was moved", got)
	}
}

func TestReturnAsksEachMailbox(t *testing.T) {
	core.RegisterMailMover("box", quietBox{})
	defer core.RegisterMailMover("box", nil)
	if err := core.ReturnMail(context.Background(), "mail-1"); err != nil {
		t.Error(err)
	}
	if err := core.ReturnMail(context.Background(), "mail-2"); !errors.Is(err, core.ErrNoSuchMail) {
		t.Error(err)
	}
}
