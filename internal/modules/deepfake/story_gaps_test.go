package deepfake

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func judged(t *testing.T, events ...*core.SecurityEvent) map[string]core.Severity {
	t.Helper()
	got := map[string]core.Severity{}
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
	pipeline.AddHandler(func(a *core.Alert) {
		if old, ok := got[a.Type]; !ok || a.Severity > old {
			got[a.Type] = a.Severity
		}
	})
	s := startedShield(t, pipeline)
	for _, e := range events {
		if err := s.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

func mail(from, domain, subject, body string, checked bool) *core.SecurityEvent {
	e := core.NewSecurityEvent("mail", "email_received", core.SeverityInfo, "mail")
	e.SourceIP = "93.184.20.9"
	e.Details["sender"], e.Details["sender_domain"] = from, domain
	e.Details["subject"], e.Details["body"] = subject, body
	verdict := "spf=fail; dmarc=fail"
	if checked {
		verdict = "spf=pass; dkim=pass; dmarc=pass"
		e.SourceIP = "10.3.3.3"
	}
	e.Details["headers"] = map[string]any{"Authentication-Results": verdict}
	return e
}

func strongest(got map[string]core.Severity) core.Severity {
	worst := core.SeverityInfo
	for _, s := range got {
		worst = max(worst, s)
	}
	return worst
}

func outsider(body string) *core.SecurityEvent {
	return mail("desk@help-pages.example", "help-pages.example", "info", body, false)
}

func colleagueMail(body string) *core.SecurityEvent {
	return mail("office@works.example", "works.example", "info", body, true)
}

func TestAccountAndCardLuresInManyLanguages(t *testing.T) {
	link := " https://portal.other-site.example/x"
	for name, body := range map[string]string{
		"japanese account": "アカウントは今日中にロックされます。ログインしてください:" + link,
		"korean account":   "비밀번호가 오늘 만료됩니다. 여기에서 연장하세요:" + link,
		"russian account":  "Срочно: ваш почтовый ящик будет отключён сегодня." + link,
		"turkish account":  "Şifrenizin süresi bugün doluyor, hesabınız kapatılacak." + link,
		"card by code":     "Scan the QR code and enter your card number and CVV to receive the refund.",
		"card in chinese":  "请立即扫描二维码并输入银行卡号和支付密码。",
		"sms code by link": "Introduzca hoy el código SMS para no perder el reembolso:" + link,
	} {
		if got := judged(t, outsider(body)); got["credential_lure"] < core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, event := range map[string]*core.SecurityEvent{
		"japanese newsletter":      outsider("今月のメールマガジンです。詳しくはこちら:" + link),
		"korean meeting":           outsider("오늘 회의 자료입니다:" + link),
		"russian new invoice":      outsider("Новый счет на оплату во вложении. Просим оплатить до пятницы."),
		"a warning, chinese":       outsider("请勿向任何人提供短信验证码，我们不会索要。扫描二维码了解更多。"),
		"a warning, english":       outsider("Never send your card number or CVV to anyone. Scan the QR code to read our safety tips today."),
		"thai delivery":            outsider("พัสดุของคุณจะถึงวันนี้ ติดตามได้ที่:" + link),
		"own office, password":     colleagueMail("パスワードの有効期限が本日までです。社内ポータルで更新してください。"),
		"the card itself, in post": outsider("Your new bank card number ends in 4410 and arrives by post."),
	} {
		if got := judged(t, event); strongest(got) >= core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestSalaryAccountFromFreeMail(t *testing.T) {
	for name, body := range map[string]string{
		"french":  "J'ai changé de banque, merci de mettre à jour mon salaire. Répondez uniquement par e-mail.",
		"korean":  "급여 계좌를 변경해 주세요. 지금 전화를 받을 수 없습니다.",
		"russian": "Я сменил банк, переведите зарплату на новые реквизиты.",
		"spanish": "He cambiado de banco, por favor actualice mi nómina con la nueva cuenta.",
	} {
		got := judged(t, mail("m.petit@laposte.net", "laposte.net", "info", body, true))
		if got["payment_redirect"] < core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, body := range map[string]string{
		"payslip":       "Votre fiche de paie du mois est disponible dans le portail.",
		"korean raise":  "이번 달 급여가 지급되었습니다. 감사합니다.",
		"russian bonus": "Зарплата за декабрь будет выплачена 28 числа.",
	} {
		if got := judged(t, colleagueMail(body)); strongest(got) >= core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestLockedArchiveNamedInTheMessage(t *testing.T) {
	for name, body := range map[string]string{
		"german": "Die Unterlagen liegen in Mahnung.zip (Mahnung.pdf.exe). Passwort: 8812",
		"korean": "첨부한 문서.zip 안의 계약서.scr 를 실행하세요. 비밀번호: 2024",
		"polish": "W archiwum pismo.7z jest pismo.lnk, hasło: 5531",
	} {
		if got := judged(t, outsider(body)); got["disguised_attachment"] < core.SeverityHigh {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, event := range map[string]*core.SecurityEvent{
		"photos":               outsider("The pictures are in holiday.zip, password: sunny24. See you."),
		"colleague's tool":     colleagueMail("The installer is tools.zip with setup.exe, password: build77"),
		"advice without a key": outsider("Never run files like invoice.pdf.exe from a zip."),
	} {
		if got := judged(t, event); got["disguised_attachment"] >= core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestPaymentRunNamedInCheckedMail(t *testing.T) {
	announce := func(checked bool) *core.SecurityEvent {
		return mail("ola.berg@works.example", "works.example", "March run", "Please release BR-30017 in the finance system.", checked)
	}
	run := func(ip, channel, reference string, payee bool) *core.SecurityEvent {
		e := core.NewSecurityEvent("erp", "wire_transfer_request", core.SeverityInfo, "run")
		e.SourceIP = ip
		e.Details["requester"], e.Details["amount"] = "ola.berg@works.example", 420000.0
		e.Details["channel"], e.Details["references"] = channel, []any{reference}
		if payee {
			e.Details["beneficiary"], e.Details["iban"] = "New Holdings", "XX00 1111 2222 3333"
		}
		return e
	}
	if got := judged(t, announce(true), run("10.3.3.3", "erp", "BR-30017", false)); got["suspicious_request"] > core.SeverityLow {
		t.Errorf("announced run: %v", got)
	}
	for name, events := range map[string][]*core.SecurityEvent{
		"nothing announced":  {run("10.3.3.3", "erp", "BR-30017", false)},
		"unchecked mail":     {announce(false), run("10.3.3.3", "erp", "BR-30017", false)},
		"another number":     {announce(true), run("10.3.3.3", "erp", "BR-99999", false)},
		"from outside":       {announce(true), run("93.184.20.9", "erp", "BR-30017", false)},
		"asked by telephone": {announce(true), run("10.3.3.3", "phone", "BR-30017", false)},
	} {
		if got := judged(t, events...); got["suspicious_request"] < core.SeverityMedium {
			t.Errorf("%s: %v", name, got)
		}
	}
}
