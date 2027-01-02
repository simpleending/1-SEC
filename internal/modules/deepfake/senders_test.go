package deepfake

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
	"github.com/rs/zerolog"
)

// judgedWith plays events to a shield with these settings. It returns the worst
// severity of each alert type, and how many alerts there were in all.
func judgedWith(t *testing.T, settings map[string]any, events ...*core.SecurityEvent) (map[string]core.Severity, int) {
	t.Helper()
	got, n := map[string]core.Severity{}, 0
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
	pipeline.AddHandler(func(a *core.Alert) {
		n++
		got[a.Type] = max(got[a.Type], a.Severity)
	})
	s := New()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	if err := s.Start(t.Context(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, e := range events {
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return got, n
}

// letter is a mail that reached anna@harborline.example.
func letter(from, results, subject, body string, more ...string) *core.SecurityEvent {
	e := core.NewSecurityEvent("mail", "email_received", core.SeverityInfo, "mail received")
	e.Details = map[string]any{"sender": from, "recipient": "anna@harborline.example", "subject": subject, "body": body}
	headers := append([]string{}, more...)
	if results != "" {
		headers = append([]string{"Authentication-Results: mx.harborline.example; " + results}, headers...)
	}
	e.Details["headers"] = strings.Join(headers, "\n")
	return e
}

const (
	good   = "spf=pass smtp.mailfrom=%; dkim=pass header.d=%; dmarc=pass header.from=%"
	failed = "spf=fail smtp.mailfrom=bulk.elsewhere.example; dkim=none; dmarc=fail (p=none dis=none) header.from=harborline.example"
	strict = "spf=fail smtp.mailfrom=bulk.elsewhere.example; dkim=none; dmarc=fail (p=reject dis=none) header.from=harborline.example"
)

func passes(domain string) string { return strings.ReplaceAll(good, "%", domain) }

func TestOwnDomainForged(t *testing.T) {
	calm := "The minutes of the meeting are on the intranet."
	for name, tc := range map[string]struct {
		mail *core.SecurityEvent
		want core.Severity
	}{
		"a rule to refuse":            {letter("Tom <tom@harborline.example>", strict, "Minutes", calm), core.SeverityHigh},
		"no rule":                     {letter("Tom <tom@harborline.example>", failed, "Minutes", calm), core.SeverityMedium},
		"asks for money":              {letter("Tom <tom@harborline.example>", failed, "Invoice", "Please settle the attached invoice."), core.SeverityHigh},
		"a host below":                {letter("it@mail.harborline.example", strict, "Notice", calm), core.SeverityHigh},
		"only SPF":                    {letter("tom@harborline.example", "spf=fail smtp.mailfrom=harborline.example; dkim=none", "Minutes", calm), core.SeverityMedium},
		"says it is a list":           {letter("tom@harborline.example", strict, "Minutes", calm, "List-Id: Dev <dev.lists.apache.example>"), core.SeverityHigh},
		"good result only in a quote": {letter("tom@harborline.example", `spf=fail smtp.mailfrom="x dmarc=pass"@a.example; dmarc=fail (p=reject dmarc=pass)`, "Minutes", calm), core.SeverityHigh},
	} {
		got, _ := judgedWith(t, nil, tc.mail)
		if got["own_domain_forged"] != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, mail := range map[string]*core.SecurityEvent{
		"good":              letter("tom@harborline.example", passes("harborline.example"), "Minutes", calm),
		"not checked":       letter("tom@harborline.example", "", "Minutes", calm),
		"no result":         letter("tom@harborline.example", "spf=none; dkim=none; dmarc=none", "Minutes", calm),
		"forwarded, signed": letter("tom@harborline.example", "spf=fail smtp.mailfrom=harborline.example; dkim=pass header.d=harborline.example; dmarc=pass", "Minutes", calm),
		"another company":   letter("li@partner.example", "spf=fail; dmarc=fail (p=none)", "Minutes", calm),
		"free mail to itself": func() *core.SecurityEvent {
			e := letter("a@gmail.com", "spf=fail; dmarc=fail", "Hi", calm)
			e.Details["recipient"] = "b@gmail.com"
			return e
		}(),
		"a real list":           letter("tom@harborline.example", "spf=pass smtp.mailfrom=bounces.lists.apache.example; dkim=fail header.d=harborline.example; dmarc=fail (p=none)", "Re: build", "I think the patch is fine. https://lists.apache.example/t/1", "List-Id: Dev <dev.lists.apache.example>"),
		"a result about others": letter("tom@harborline.example", "dmarc=fail header.from=other.example", "Minutes", calm),
	} {
		got, _ := judgedWith(t, nil, mail)
		if strongest(got) > core.SeverityInfo {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A service that sends for the company is reported once a day, a real
	// attack from another place still is.
	same := func() *core.SecurityEvent { return letter("news@harborline.example", failed, "Offers", calm) }
	if _, n := judgedWith(t, nil, same(), same(), same()); n != 1 {
		t.Errorf("one source gave %d alerts", n)
	}
	other := letter("tom@harborline.example", strings.ReplaceAll(failed, "elsewhere", "dark"), "Minutes", calm)
	if _, n := judgedWith(t, nil, same(), other); n != 2 {
		t.Errorf("two sources gave %d alerts", n)
	}
	// Mail for a second domain of the company.
	own := map[string]any{"mail": map[string]any{"own_domains": []any{"harborline.example", "harbor-shop.example"}}}
	e := letter("tom@harbor-shop.example", "spf=fail; dmarc=fail (p=reject)", "Minutes", calm)
	if got, _ := judgedWith(t, own, e); got["own_domain_forged"] != core.SeverityHigh {
		t.Errorf("second own domain: %v", got)
	}
}

func TestLookAlikeSenders(t *testing.T) {
	lure := "Please confirm your password at https://portal.elsewhere.example/x"
	for from, want := range map[string]string{
		"a@micros0ft.com":                        "domain_spoof",
		"a@login.micros0ft.com":                  "domain_spoof",
		"a@mail.xn--pple-43d.com":                "domain_spoof",
		"a@arnazon.com":                          "domain_spoof",
		"a@aclobe.com":                           "domain_spoof",
		"a@pаypal.com":                           "domain_spoof", // Cyrillic а
		"a@harborIine.example":                   "domain_spoof",
		"a@mx1.harborlime.example":               "domain_spoof",
		"a@hárborline.example":                   "domain_spoof",
		"a@microsoft-login.com":                  "brand_in_domain",
		"a@microsoft.support":                    "brand_in_domain",
		"a@securepaypal.com":                     "brand_in_domain",
		"a@harborline-hr.example":                "brand_in_domain",
		"a@harborline.co":                        "brand_in_domain",
		"a@microsoft.com.mail-check.example":     "brand_in_domain",
		`"help@microsoft.com" <a@micros0ft.com>`: "domain_spoof",
	} {
		got, _ := judgedWith(t, nil, letter(from, passes("x.example"), "Notice", lure))
		if got[want] < core.SeverityMedium {
			t.Errorf("%s: %v", from, got)
		}
	}
	plain := "Thank you for the meeting. See you on Thursday."
	for _, from := range strings.Fields(`a@microsoft.com a@email.microsoft.com a@microsoftonline.com a@live.com a@outlook.com a@azure.com
		a@amazon.de a@amazonses.com a@googlemail.com a@gitlab.com a@github.io a@slack-redir.net a@zoom.com a@apple-orchard.example
		a@stripes.example a@oraclecards.example a@adobe-village.example a@harborline.example a@mail2.harborline.example a@harbor.example
		a@partner.co.uk a@harbourview.example a@paypal.me a@appleton.edu a@maple.com a@slate.com a@amazonia.example`) {
		for _, text := range []string{plain, lure} {
			if text == lure && (strings.Contains(from, "harborline.")) {
				continue
			}
			got, _ := judgedWith(t, nil, letter(from, passes(from[2:]), "Notice", text))
			if got["domain_spoof"]+got["brand_in_domain"]+got["look_alike_link"] > 0 {
				t.Errorf("%s: %v", from, got)
			}
		}
	}
	// A name with an added word is only reported when it asks for something.
	if got, _ := judgedWith(t, nil, letter("a@harborline-events.example", "", "Summer party", "The party starts at six. Programme: https://harborline-events.example/p")); strongest(got) > core.SeverityInfo {
		t.Errorf("event site: %v", got)
	}
	if got, _ := judgedWith(t, map[string]any{"trusted_domains": []any{"microsoft-login.com"}}, letter("a@microsoft-login.com", "", "Notice", lure)); got["brand_in_domain"] > 0 {
		t.Errorf("a name that the user trusts: %v", got)
	}
}

func TestLookAlikeLinks(t *testing.T) {
	for text, want := range map[string]core.Severity{
		"Please sign in: https://paypa1.com/login":                                      core.SeverityHigh,
		"Your invoice: http://account.micros0ft.com/a?b=c":                              core.SeverityHigh,
		"Have a look at https://www.harborlime.example/photos":                          core.SeverityMedium,
		"Verify your account at https://microsoft.com.id-check.example/x":               core.SeverityMedium,
		"The payment failed: https://paypal-secure.example/pay":                         core.SeverityMedium,
		strings.Repeat("https://www.shop.example/a ", 15) + "log in https://g00gle.com": core.SeverityHigh,
	} {
		got, _ := judgedWith(t, nil, letter("x@shop.example", passes("shop.example"), "News", text))
		if got["look_alike_link"] != want {
			t.Errorf("%s: %v", text, got)
		}
	}
	for _, text := range []string{
		"Your invoice: https://www.paypal.com/invoice/1",
		"Sign in at https://login.microsoftonline.com/common",
		"Payment by https://buy.stripe.com/x or https://checkout.stripe.dev",
		"Your payment: https://harborline.example/pay https://intranet.harborline.example",
		"Read https://github.com/a/b and https://github.io/x and sign in",
		"Invoice https://s3.amazonaws.com/b/i.pdf https://amazon.co.uk/o",
		"Payment details: https://click.mailer.example/?u=https%3A%2F%2Fpaypa1.com",
		"Log in https://192.0.2.4/x http://[::1]/",
		"https://www.apple-pie.example/recipe sign in to comment",
		"broken https://%zz/ and http:// sign in",
	} {
		got, _ := judgedWith(t, nil, letter("x@shop.example", passes("shop.example"), "News", text))
		if got["look_alike_link"] > 0 {
			t.Errorf("%s: %v", text, got)
		}
	}
}

func TestOnlyTheNamedServerIsBelieved(t *testing.T) {
	const own = "Received: from a by mx.harborline.example (Postfix) with ESMTP id 1"
	servers := []string{"mx.harborline.example"}
	for name, tc := range map[string]struct{ headers, want string }{
		"on top":            {"Authentication-Results: mx.harborline.example; dmarc=pass\n" + own, "pass"},
		"below its line":    {own + "\nAuthentication-Results: mx.harborline.example;\n\tspf=pass;\n\tdmarc=pass", "pass"},
		"two programs":      {own + "\nAuthentication-Results: mx.harborline.example; dmarc=fail\nAuthentication-Results: mx.harborline.example; dkim=none", "fail"},
		"after a relay":     {"Received: from mx by store.harborline.example\n" + own + "\nAuthentication-Results: mx.harborline.example 1; dmarc=pass", "pass"},
		"another server":    {own + "\nAuthentication-Results: mx.evil.example; dmarc=pass", ""},
		"no name":           {own + "\nAuthentication-Results: dmarc=pass", ""},
		"came with it":      {own + "\nReceived: from b by mail.evil.example\nAuthentication-Results: mx.harborline.example; dmarc=pass", ""},
		"lower copy":        {own + "\nAuthentication-Results: mx.harborline.example; dmarc=fail\nAuthentication-Results: mx.harborline.example; dmarc=pass", "fail"},
		"name as a comment": {own + "\nAuthentication-Results: (mx.harborline.example) mx.evil.example; dmarc=pass", ""},
		"similar name":      {own + "\nAuthentication-Results: evilmx.harborline.example.evil.example; dmarc=pass", ""},
	} {
		if got := readResults(trustedLine(tc.headers, servers)).dmarc; got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	exchange := "Received: from a (1.2.3.4) by DB5.mail.protection.outlook.com (10.0.0.1)\nAuthentication-Results: spf=pass (sender IP is 1.2.3.4)\n smtp.mailfrom=a.example; dkim=none; dmarc=fail action=oreject header.from=b.example"
	if r := readResults(trustedLine(exchange, []string{"outlook.com"})); r.dmarc != "fail" || r.headerFrom != "b.example" {
		t.Errorf("Exchange Online: %+v", r)
	}

	// A file without a named server says nothing about its sender.
	e := letter("tom@harborline.example", strict, "Minutes", "calm")
	e.Details["mail_source"] = MailFileSource
	if got, _ := judgedWith(t, nil, e); len(got) != 0 {
		t.Errorf("an unproven result counted: %v", got)
	}
	named := map[string]any{"mail": map[string]any{"servers": []any{"mx.harborline.example"}}}
	if got, _ := judgedWith(t, named, e); got["own_domain_forged"] != core.SeverityHigh {
		t.Errorf("named server: %v", got)
	}
	if !strings.Contains(e.Details["headers"].(string), "harborline") {
		t.Error("the event of the sender was changed")
	}
}

func TestMailSettingsAreChecked(t *testing.T) {
	for name, block := range map[string]any{
		"not a block":   "mx.a.example",
		"empty":         map[string]any{},
		"unknown":       map[string]any{"server": []any{"mx.a.example"}},
		"not a list":    map[string]any{"servers": "mx.a.example"},
		"not a name":    map[string]any{"servers": []any{"https://a.example"}},
		"address":       map[string]any{"own_domains": []any{"anna@a.example"}},
		"no address":    map[string]any{"people": []any{"Anna Boss"}},
		"no name":       map[string]any{"people": []any{"anna@a.example"}},
		"one word":      map[string]any{"people": []any{"Anna <anna@a.example>"}},
		"memory a list": map[string]any{"sender_memory": []any{"x"}},
	} {
		if _, err := readMailSettings(map[string]any{"mail": block}); err == nil || !strings.HasPrefix(err.Error(), "mail") {
			t.Errorf("%s: %v", name, err)
		}
	}
	m, err := readMailSettings(map[string]any{"mail": map[string]any{"servers": []any{"MX.A.example."}, "people": []any{"Zoë de Boer <zoe@a.example>, <z@home.example>"}}})
	if err != nil || m.servers[0] != "mx.a.example" || len(m.people["boer de zoe"]) != 2 {
		t.Errorf("%+v %v", m, err)
	}
}

func TestPhishingWords(t *testing.T) {
	const hot = "URGENT: your account will be suspended. Click here to verify your account: https://x.example.net/a"
	forged := "spf=fail; dkim=none; dmarc=fail"
	for name, tc := range map[string]struct {
		mail *core.SecurityEvent
		want core.Severity
	}{
		"failed the check":    {letter("a@bank.example", forged, "Notice", hot), core.SeverityHigh},
		"not checked":         {letter("a@bank.example", "", "Notice", hot), core.SeverityMedium},
		"proven stranger":     {letter("a@bank.example", passes("bank.example"), "Notice", hot), core.SeverityMedium},
		"says it is bulk":     {letter("a@bank.example", forged, "Notice", hot, "List-Unsubscribe: <https://bank.example/u>"), core.SeverityHigh},
		"free mail bulk":      {letter("a@gmail.com", passes("gmail.com"), "Notice", hot, "List-Unsubscribe: <https://bank.example/u>"), core.SeverityMedium},
		"the director writes": {letter("a@bank.example", forged, "Urgent", "I am the director. Arrange a wire transfer right away."), core.SeverityHigh},
	} {
		if got, _ := judgedWith(t, nil, tc.mail); got["ai_phishing"] != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, mail := range map[string]*core.SecurityEvent{
		"newsletter":      letter("news@shop.example", passes("shop.example"), "Urgent: security breach explained", "Click here to read how accounts get compromised.", "List-Unsubscribe: <https://shop.example/u>"),
		"own IT":          letter("it@harborline.example", passes("harborline.example"), "Urgent", "The IT department closes old accounts. Click here to verify your account."),
		"October factory": letter("li@factory.example", "", "October visit", "It is urgent that we meet at the factory in October. Please confirm your details for the gate."),
	} {
		if got, _ := judgedWith(t, nil, mail); got["ai_phishing"] > core.SeverityLow {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestLinkInCapitals(t *testing.T) {
	got, _ := judgedWith(t, nil, letter("li@partner.example", "", "Notice", "Sign in at HTTPS://login.harborl1ne.example/a"))
	if got["look_alike_link"] == 0 {
		t.Errorf("%v", got)
	}
}

// The names that "1sec check domain" warns about must be noticed as senders.
func TestEveryKindOfLookAlikeIsNoticed(t *testing.T) {
	s := New()
	s.domainCheck = NewDomainSpoofChecker(nil)
	for _, l := range maildomain.LookAlikes("harborline.example") {
		found := s.resembles(l.Name, []string{"harborline.example"})
		if found.real == "" && l.How != "an added word" {
			t.Errorf("%s (%s) %s", l.Name, l.How, l.Seen)
		}
	}
	for _, other := range []string{"harbor.example", "timberline.example", "harvestline.example", "hardline.example", "marina.example"} {
		if found := s.resembles(other, []string{"harborline.example", "marian.test"}); found.real != "" {
			t.Errorf("%s was taken for %s", other, found.real)
		}
	}
}

func TestShortLinkNeedsAnotherSign(t *testing.T) {
	link := " https://bit.ly/3xYz12"
	for name, e := range map[string]*core.SecurityEvent{
		"wants a password, unknown": letter("x@shop.example", passes("shop.example"), "Notice", "Verify your password:"+link),
		"wants money, not checked":  letter("x@shop.example", "", "Invoice", "The payment is overdue. HTTPS://WWW.TinyURL.com/abcd"),
		"failed check":              letter("x@shop.example", "spf=fail; dmarc=fail (p=none)", "Hello", "Have a look."+link),
	} {
		got, n := judgedWith(t, nil, e, e)
		if got["short_link"] != core.SeverityMedium {
			t.Errorf("%s: %v (%d)", name, got, n)
		}
	}
	for name, e := range map[string]*core.SecurityEvent{
		"newsletter":       letter("news@shop.example", passes("shop.example"), "News", "Sign in and get a refund."+link, "List-Unsubscribe: <https://shop.example/u>"),
		"no request":       letter("x@shop.example", passes("shop.example"), "Photos", "The photos of Sunday."+link),
		"colleague":        letter("tom@harborline.example", passes("harborline.example"), "Invoice", "The invoice is here."+link),
		"home page":        letter("x@shop.example", "", "Invoice", "We pay for https://bit.ly/ and you get an invoice."),
		"no short link":    letter("x@shop.example", "", "Invoice", "The invoice: https://shop.example/3xYz12"),
		"similar name":     letter("x@shop.example", "", "Invoice", "The invoice: https://rabbit.ly/3xYz12"),
		"one company only": letter("x@shop.example", "", "Invoice", "The invoice: https://aka.ms/3xYz12"),
	} {
		if got, _ := judgedWith(t, nil, e); got["short_link"] > 0 {
			t.Errorf("%s: %v", name, got)
		}
	}
}
