package deepfake

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

var boss = map[string]any{"mail": map[string]any{"people": []any{"Anna Böss-Müller <anna@harborline.example>, <anna.private@gmail.com>", "Tom Reed <tom@harborline.example>", "田中太郎 <tanaka@harborline.example>"}}}

func TestColleagueNameOnAnotherAddress(t *testing.T) {
	calm := "The minutes of the meeting are on the intranet."
	for name, tc := range map[string]struct {
		mail *core.SecurityEvent
		want core.Severity
	}{
		"free mail":         {letter("Tom Reed <ceo.office@gmail.com>", passes("gmail.com"), "Hello", "Are you at your desk?"), core.SeverityHigh},
		"gift cards":        {letter("Tom Reed <x1@outlook.com>", "", "Task", "I need you to buy gift cards for a client today."), core.SeverityHigh},
		"invoice":           {letter("Tom Reed <tom@reed-office.example>", passes("reed-office.example"), "Invoice", "Please pay the attached invoice today."), core.SeverityHigh},
		"secrecy":           {letter("Tom Reed <x2@web.example>", "", "Project", "Do not tell anyone about this yet."), core.SeverityHigh},
		"phone number":      {letter("Tom Reed <x3@web.example>", "", "Hi", "Send me your WhatsApp number."), core.SeverityHigh},
		"German":            {letter("Tom Reed <x4@web.example>", "", "Hallo", "Sind Sie gerade im Büro?"), core.SeverityHigh},
		"last name first":   {letter("Reed, Tom <x5@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"in quotes":         {letter(`"Tom Reed" <x6@web.example>`, "", "Minutes", calm), core.SeverityMedium},
		"no accents":        {letter("Anna Boss-Muller <x7@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"Cyrillic letters":  {letter("Тоm Rееd <x8@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"capitals":          {letter("TOM REED <x9@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"Japanese":          {letter("田中太郎 <x10@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"address as name":   {letter("tom@harborline.example <x11@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"a fake robot":      {letter("Tom Reed <noreply@web.example>", "", "Minutes", calm), core.SeverityMedium},
		"a robot that asks": {letter("Tom Reed <noreply@web.example>", passes("web.example"), "Payment", "Please wire the payment today."), core.SeverityMedium},
	} {
		got, _ := judgedWith(t, boss, tc.mail)
		if got["colleague_name"] != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, mail := range map[string]*core.SecurityEvent{
		"from the office":     letter("Tom Reed <tom@harborline.example>", passes("harborline.example"), "Minutes", calm),
		"private address":     letter("Anna Boss-Müller <anna.private@gmail.com>", passes("gmail.com"), "Hi", "Are you at your desk?"),
		"another office name": letter("Tom Reed <tom.reed@harborline.example>", passes("harborline.example"), "Minutes", calm),
		"other person":        letter("Tom Green <tom@web.example>", "", "Minutes", calm),
		"one word":            letter("Tom <tom@web.example>", "", "Minutes", calm),
		"only an address":     letter("tom.reed@web.example", "", "Minutes", calm),
		"a name inside":       letter("Tom Reed Foundation News <news@reed.example>", passes("reed.example"), "News", calm),
		"Jira":                letter("Tom Reed <jira@tickets.example>", passes("tickets.example"), "[OPS-4] Printer", calm),
		"GitHub":              letter("Tom Reed <notifications@github.com>", passes("github.com"), "[app] Fix", calm, "X-GitHub-Reason: mention"),
		"shared file":         letter("Tom Reed <drive-shares-noreply@google.com>", passes("google.com"), "Plan", calm),
		"invitation":          letter("Tom Reed <calendar-notification@google.com>", passes("google.com"), "Invitation: meeting", calm),
		"mailing list":        letter("Tom Reed <dev@lists.apache.example>", passes("lists.apache.example"), "Re: build", calm, "List-Id: Dev <dev.lists.apache.example>"),
		"out of office":       letter("Tom Reed <tom@other.example>", passes("other.example"), "Away", calm, "Auto-Submitted: auto-replied"),
		"text about them":     letter("Li Wei <li@web.example>", "", "Minutes", "Tom Reed asked me to send the minutes."),
	} {
		got, _ := judgedWith(t, boss, mail)
		if got["colleague_name"] != 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
	// One address is told once a day, others still are.
	a := func(from string) *core.SecurityEvent { return letter("Tom Reed <"+from+">", "", "Minutes", calm) }
	if _, n := judgedWith(t, boss, a("x@web.example"), a("x@web.example"), a("y@web.example")); n != 2 {
		t.Errorf("%d alerts", n)
	}
}

// days plays mail on following days and returns what the last one raised.
func days(t *testing.T, settings map[string]any, perDay ...[]*core.SecurityEvent) []*core.Alert {
	t.Helper()
	var found []*core.Alert
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) { found = append(found, a) })
	s := New()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	if err := s.Start(t.Context(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	now := time.Now()
	s.book.now = func() time.Time { return now }
	for _, events := range perDay {
		found = nil
		s.told.Purge()
		for _, e := range events {
			if err := s.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(24 * time.Hour)
	}
	return found
}

func only(found []*core.Alert, kind string) *core.Alert {
	for _, a := range found {
		if a.Type == kind {
			return a
		}
	}
	return nil
}

func TestLearnedNames(t *testing.T) {
	calm := "The minutes of the meeting are on the intranet."
	own := []*core.SecurityEvent{letter("Mia Stone <mia@harborline.example>", passes("harborline.example"), "Minutes", calm)}
	unproven := []*core.SecurityEvent{letter("Mia Stone <mia@harborline.example>", "", "Minutes", calm)}
	asks := []*core.SecurityEvent{letter("Mia Stone <mia@web.example>", "", "Quick favour", "Are you available? I need a favour.")}
	quiet := []*core.SecurityEvent{letter("Mia Stone <mia@web.example>", "", "Minutes", calm)}
	for name, tc := range map[string]struct {
		days [][]*core.SecurityEvent
		want core.Severity
		any  bool
	}{
		"after three days":    {[][]*core.SecurityEvent{own, own, own, asks}, core.SeverityMedium, true},
		"only the same name":  {[][]*core.SecurityEvent{own, own, own, quiet}, core.SeverityLow, true},
		"after two days":      {[][]*core.SecurityEvent{own, own, asks}, 0, false},
		"without a proof":     {[][]*core.SecurityEvent{unproven, unproven, unproven, asks}, 0, false},
		"an old acquaintance": {[][]*core.SecurityEvent{own, own, own, quiet, quiet, quiet, quiet}, 0, false},
		"the colleague's own": {[][]*core.SecurityEvent{own, own, own, own}, 0, false},
	} {
		a := only(days(t, nil, tc.days...), "colleague_name")
		if (a != nil) != tc.any || a != nil && a.Severity != tc.want {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestFirstContact(t *testing.T) {
	settings := map[string]any{"mail": map[string]any{"sender_memory": filepath.Join(t.TempDir(), "sub", "senders.json")}}
	bait := func() []*core.SecurityEvent {
		return []*core.SecurityEvent{letter("Support <help@microsoft-account.example>", "", "Account", "Please send the password of your account.")}
	}
	hello := []*core.SecurityEvent{letter("Li Wei <li@web.example>", "", "Hello", "Nice to meet you. The brochure is on our page.")}
	var week [][]*core.SecurityEvent
	for range 8 {
		week = append(week, hello)
	}
	// On the first day everybody is new, so nobody is.
	young := only(days(t, settings, bait()), "brand_in_domain")
	if young == nil || young.Severity != core.SeverityMedium || strings.Contains(young.Description, "never wrote") {
		t.Fatalf("%+v", young)
	}
	_ = os.Remove(settings["mail"].(map[string]any)["sender_memory"].(string))
	old := only(days(t, settings, append(week, bait())...), "brand_in_domain")
	if old == nil || old.Severity != core.SeverityHigh || !strings.Contains(old.Description, "never wrote here before") {
		t.Fatalf("%+v", old)
	}
	// A greeting from somebody new is no finding.
	_ = os.Remove(settings["mail"].(map[string]any)["sender_memory"].(string))
	new := []*core.SecurityEvent{letter("Eva Hill <eva@shop.example>", "", "Hello", "Nice to meet you. The brochure is on our page.")}
	if found := days(t, settings, append(week, new)...); len(found) != 0 {
		t.Fatalf("%+v", found[0])
	}
	// Somebody whom a colleague wrote to is known.
	_ = os.Remove(settings["mail"].(map[string]any)["sender_memory"].(string))
	out := core.NewSecurityEvent("mail", "email_sent", core.SeverityInfo, "sent")
	out.Details = map[string]any{"sender": "anna@harborline.example", "recipient": "Help <help@microsoft-account.example>"}
	if a := only(days(t, settings, append(week, []*core.SecurityEvent{out}, bait())...), "brand_in_domain"); a == nil || a.Severity != core.SeverityMedium {
		t.Fatalf("%+v", a)
	}
}

func TestSenderMemoryFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "senders.json")
	b, err := openSenderBook(path)
	if err != nil {
		t.Fatal(err)
	}
	b.saw("li@web.example", true)
	b.learnName("reed tom", "tom@harborline.example")
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if text := string(raw); strings.Contains(text, ".example") || strings.Contains(text, "reed tom") || strings.Contains(text, "tom@") { // three letters can also stand in a code
		t.Fatalf("names stand in the file: %s", text)
	}
	again, err := openSenderBook(path)
	if err != nil {
		t.Fatal(err)
	}
	again.now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if n, _ := again.contact("LI@web.example", true); n != 1 {
		t.Errorf("%d days", n)
	}
	// Writing an address is not being its owner.
	if n, _ := again.contact("li@web.example", false); n != 0 {
		t.Errorf("%d days for a claimed sender", n)
	}
	for _, wrong := range []string{"", "{}", `{"version":2}`, `{"version":1,"salt":"AA==","since":1,"senders":{},"names":{}}`} {
		if os.WriteFile(path, []byte(wrong), 0o600) != nil {
			t.Fatal("write")
		}
		if _, err := openSenderBook(path); err == nil || !strings.Contains(err.Error(), "mail.sender_memory") {
			t.Errorf("%q: %v", wrong, err)
		}
	}
	if _, err := openSenderBook(t.TempDir()); err == nil {
		t.Error("a folder was accepted")
	}

	// The list stays bounded, and the oldest leave first.
	full, _ := openSenderBook("")
	full.now = func() time.Time { return time.Unix(secondsOfDay*100, 0) }
	full.saw("old@web.example", true)
	full.now = func() time.Time { return time.Unix(secondsOfDay*101, 0) }
	for i := range maxSenders + 5 {
		full.saw(fmt.Sprintf("a%d@web.example", i), true)
	}
	if n := len(full.data.Senders); n > maxSenders || full.data.Senders[full.hash("proven", "old@web.example")] != nil {
		t.Errorf("%d senders, or the oldest stayed", n)
	}
	full.path = filepath.Join(t.TempDir(), "file", "x")
	if os.WriteFile(filepath.Dir(full.path), nil, 0o600) != nil || full.save() == nil || full.fails != 1 || !full.dirty {
		t.Error("a failed save was not noticed")
	}
}
