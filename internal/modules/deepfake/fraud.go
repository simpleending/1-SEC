package deepfake

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	bankChange = regexp.MustCompile(`(?i)\b(bank(ing)?|payment|remittance|iban|account)\b[^.!?\n]{0,40}\b(has|have)\s+(now\s+|recently\s+|been\s+)*(changed|been\s+updated|updated)\b|\b(new|updated|changed)\s+(bank(ing)?\s+(account|details|information)|iban|account\s+(number|details)|(remittance|payment)\s+(details|information|instructions))\b|\b(bank|account|iban)\b[^.!?\n]{0,40}\b(can\s*not|can\s+no\s+longer|no\s+longer|unable\s+to)\s+(receive|accept|take|be\s+used)\b`)
	bankUse    = regexp.MustCompile(`(?i)\b(use|pay|remit|transfer|wire|send|direct|make|settle)\b[^!?\n]{0,120}\b(new|updated|below|following|attached)\b[^.!?\n]{0,60}\b(account|iban|bank|details|payments?|invoices?)\b`)
	cardBuy    = regexp.MustCompile(`(?i)\b(buy|purchase|get\s+(me|us|some|\w+teen|\w+ty|two|three|four|five|six|eight|ten|\d+)|pick\s+up|grab|order|(i|we)\s+(need|want))\b[^.!?\n]{0,60}\b(gift|itunes|steam|google\s+play|apple|amazon|vanilla|razer)\s+(gift\s+)?(cards?|vouchers?)\b`)
	cardSend   = regexp.MustCompile(`(?i)\b(send|text|e?mail|share|forward|scratch|reply)\b[^.!?\n]{0,60}\b(codes?|pins?|photos?|pictures?|numbers?)\b`)

	wageWord   = regexp.MustCompile(`(?i)\b(direct\s+deposit|payroll|salary|wages?|pay\s*(cheque|check|slip)|my\s+pay)\b`)
	wageChange = regexp.MustCompile(`(?i)\b(chang(e|ed|ing)|switch(ed)?|clos(ed|ing)|update|new|different)\b[^.!?\n]{0,50}\b(banks?|accounts?|direct\s+deposit|details)\b`)

	// Fake mailbox warnings in the languages that they are sent in most.
	mailboxWord = regexp.MustCompile(`(?i)\b(e?-?mail(box)?|account|password|access|authenticator|2fa|mfa|two.factor|sign.?in|buz[oó]n|cuenta|contraseña|acceso|konto|postfach|passwort|zugang|compte|messagerie|mot\s+de\s+passe|accès|conta|senha|caixa\s+de\s+correio|acesso|casella|password|accesso|mailbox|wachtwoord|toegang)`)
	mailboxLost = regexp.MustCompile(`(?i)\b(suspend(ed)?|deactivat(ed?|ion)|disabled?|closed?|clos(ing|ure)|block(ed)?|lock(ed)?|terminat(ed?|ion)|expir(es?|ed|ing|y)|lose\s+access|keep\s+access|desactivad[oa]|bloquead[oa]|suspendid[oa]|caduca|gesperrt|deaktiviert|abgelaufen|l[aä]uft\s+ab|suspendu|bloqué|désactivé|expire|bloqueada|desativad[oa]|suspensa|expira|sospes[oa]|bloccat[oa]|disattivat[oa]|scade|geblokkeerd|verloopt|opgeschort)`)
	mailboxSoon = regexp.MustCompile(`(?i)\b(today|tonight|immediately|within\s+\d+|in\s+\d+\s+(hours?|days?)|\d+\s*(h|hrs?|hours?)\b|final\s+(notice|warning)|last\s+(notice|warning|chance)|\d+\s+horas|hoy|aviso\s+final|inmediat|heute|\d+\s+stunden|sofort|letzte\s+(mahnung|warnung)|aujourd|\d+\s+heures|immédiat|dernier\s+(avis|rappel)|hoje|imediat|oggi|\d+\s+ore|subito|vandaag|\d+\s+uur|direct)`)
	qrCode      = regexp.MustCompile(`(?i)\bqr[\s-]*(code|target|código)?\b[^\n]{0,80}|\b(scan|escanee|scannen|scannez)\b[^.\n]{0,60}\b(code|código)\b|二维码|二維碼|qr(コード|코드|-код)|큐알|คิวอาร์|掃描條碼`)
	webAddress  = regexp.MustCompile(`(?i:https?)://[^\s"'<>)\]]+`)

	// The same requests in the other languages that office mail is written in.
	newAccount = regexp.MustCompile(`(?i)\b(neue[mnrs]?|geänderte[mnrs]?|andere[mnrs]?)\s+(\pL+\s+)?(konto|kontonummer|bankverbindung|bankdaten|iban)|\bkonto\w*\s[^.!?\n]{0,40}\b(geändert|gesperrt)|\bbank\s+gewechselt|\b(nueva|otra)\s+(cuenta|iban)|\bnuev[oa]s?\s+(n[uú]mero\s+de\s+cuenta|datos\s+bancarios|iban)|\b(cambi\pL+)\s+(de|nuestra|la|mi)\s+(banco|cuenta)|\bnouve(au|l|lle|lles|aux)\s+(compte|rib|iban|coordonnées\s+bancaires)|\bchang\pL+\s+de\s+(banque|compte)|\bnov[ao]s?\s+(conta|iban|dados\s+bancários)|\bconta\s+nova\b|\b(troquei|mudei|mudámos|mudamos|trocamos)\s+de\s+(banco|conta)|\bnuov[oaei]\s+(conto|iban|coordinate\s+bancarie)|\bcambiat\pL\s+(banca|conto)|\bnieuwe?\s+(bank)?(rekening\w*|iban)|(振込先|口座).{0,12}(変更|変わり)|新しい(振込先|口座)|(变更|更改|更换|新的?).{0,6}(银行|收款)?(账户|账号|帐户|帐号)|\b(cerr\pL+|cancel\pL+)\s+(mi|la|nuestra)\s+(\pL+\s+)?cuenta\b|\b(cuenta|compte|conto|conta)\s+(distint|differen|diferen|différen)\pL*|\bkonto\b[^.!?\n]{0,30}\b(gekündigt|geschlossen|aufgelöst)|\b(fermé|clôturé)\s+(mon|le|notre)\s+(\pL+\s+)?compte|\bchiuso\s+(il\s+)?(mio\s+|nostro\s+)?(\pL+\s+)?conto|\b(fechei|encerrei)\s+(\pL+\s+){0,2}conta\b|\brekening\b[^.!?\n]{0,30}\b(opgeheven|gesloten)|口座.{0,8}解約|(账户|账号).{0,6}(注销|停用)|(새|변경된|바뀐)\s*(급여\s*)?계좌|계좌.{0,10}(변경|바꿨|바꾸)|нов(ый|ые|ого|ому|ую)\s+(банковск\pL+\s+(сч[её]т|реквизит|карт)|реквизит|расч[её]тн\pL+\s+сч[её]т)|(сменил|изменил|поменял)\pL*\s+(мо[ий]\s+)?(банк\b|банк\s|реквизит|банковск\pL+|расч[её]тн\pL+\s+сч[её]т)|(حسابي|الآيبان|الحساب البنكي|حساب مصرفي)[^.\n]{0,20}(جديد|تغير|تغيير)|(غيرت|تغيير)[^.\n]{0,20}(البنك|حسابي|الحساب البنكي)|บัญชี(ธนาคาร|รับเงิน|เงินเดือน)[^.\n]{0,12}(ใหม่|เปลี่ยน)|เปลี่ยน[^.\n]{0,12}(บัญชีธนาคาร|บัญชีรับเงิน|บัญชีเงินเดือน|ธนาคาร)|(tài khoản ngân hàng|số tài khoản|ngân hàng)[^.!?\n]{0,15}mới|(đổi|thay đổi)[^.!?\n]{0,15}(số tài khoản|ngân hàng)|yeni\s+(banka\s+hesab|iban|hesap\s+numara)|(banka\s+hesab\pL*|iban\pL*|hesap\s+numara\pL*)[^.!?\n]{0,20}değiş|now\pL+\s+(numer\s+(konta|rachunku)|rachunek\s+bankowy|konto\s+bankowe|iban)|zmieni\pL+\s+(\pL+\s+)?(bank|konto\s+bankowe|numer\s+(konta|rachunku))`)
	payOther   = regexp.MustCompile(`(?i)überweis|\b(be)?zahl(en|ung|t)\b|\bbegleich|\b(pag(ar|ue|uen|o|os|amento|amenti|are|hi)|transfer\pL+|ingres\pL+|abon(ar|en|e))\b|\bvirement|\b(régler|payer|verser)\b|\bbonific\pL|\bversa(re|menti?)\b|\bovermak|\boverschrijv|\bbetal(en|ing)\b|振込|振り込|お支払|付款|汇款|转账|打款|송금|입금|지급|결제|оплат|перевод|перевес|плат[её]ж|تحويل|الدفع|السداد|โอนเงิน|ชำระ|thanh toán|chuyển khoản|ödeme|havale|płatno|przelew|zapła`)
	wageOther  = regexp.MustCompile(`(?i)\b(gehalt\w*|lohn\w*|sal[aá]rio|n[oó]mina|sueldo|salaire|fiche\s+de\s+paie|stipendio|busta\s+paga|salaris\w*|folha\s+de\s+pagamento)\b|給与|給料|工资|薪资|급여|월급|зарплат|заработн|راتب|เงินเดือน|tiền lương|maaş|wypłat|pensj[aię]|wynagrodzeni`)

	fromIT      = regexp.MustCompile(`(?i)\b(this\s+is|from|calling\s+from|i'?m\s+(with|from))\s+(the\s+|your\s+)?(it|help\s*-?desk|tech(nical)?\s+support|microsoft)\b|\b(it|help)\s*-?\s*(help\s*)?(desk|support|department)\b`)
	externalSrc = regexp.MustCompile(`(?i)\b(external|outside|guest)\s+(tenant|organi[sz]ation|user|sender|account)|\bfederated\b`)
	drawing     = regexp.MustCompile(`(?i)<svg\b`)
	pictureCode = regexp.MustCompile(`(?i)<svg\b[^>]*\bon(load|error|click|begin)\s*=|<(script|foreignObject)\b`)
	svgFile     = regexp.MustCompile(`(?i)[\w-]\.svgz?\b`)

	phoneNumber = regexp.MustCompile(`(\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b`)
	unwanted    = regexp.MustCompile(`(?i)\b(did\s*n[o']?t|did\s+not|have\s*n[o']?t|have\s+not|if\s+not)\s+(you\b|(authori[sz]e|make|place|order|request|recogni[sz]e))|\bunauthori[sz]ed\b|\bto\s+(cancel|dispute|stop)\b`)
	chargeMade  = regexp.MustCompile(`(?i)\b(charged?|debit(ed)?|renew(al|ed)|subscription|invoice|order|refund)\b`)
	remoteTool  = regexp.MustCompile(`(?i)\b(anydesk|teamviewer|ultraviewer|screenconnect|quick\s*assist|rustdesk|supremo|logmein|remote\s+(help|support|access|desktop))\b`)

	replyTo  = regexp.MustCompile(`(?i)"?reply-to"?\s*:\s*"?[^"\n]*?[\w.+'-]+@([\w-]+(\.[\w-]+)+)`)
	receiver = regexp.MustCompile(`(?i)"to"\s*:\s*"[^"]*?[\w.+'-]+@([\w-]+(\.[\w-]+)+)|(?m)^to:.*?[\w.+'-]+@([\w-]+(\.[\w-]+)+)`)
	authLine = regexp.MustCompile(`(?im)(^|"|\n)(arc-)?authentication-results"?\s*[:=]\s*([^\n]*(\n[ \t][^\n]*)*)`)
)

// paymentRedirect finds a message that moves payments to another account.
// Honest suppliers write this too, and then a call to a known number settles it.
func paymentRedirect(text core.RuleText) bool {
	return text.Match(bankChange) && text.Match(bankUse) || text.Match(newAccount) && text.Match(payOther) && text.Match(bankWord) && !text.Match(newCustomer)
}

// quotedText returns the text of a forwarded or spoken message. Lines that
// answer an earlier mail were written by somebody else.
func quotedText(event *core.SecurityEvent, quoted string) string {
	if event.Type != "message_received" {
		return ""
	}
	return quoted
}

// giftCardRequest finds a request to buy cards and hand over their codes.
func giftCardRequest(text core.RuleText) bool {
	return text.Match(cardBuy) && text.Match(cardSend) || text.Match(cardOther) && text.Match(codeOther)
}

// headerText accepts mail headers as one text or as named fields.
func headerText(event *core.SecurityEvent) string {
	fields, ok := event.Details["headers"].(map[string]any)
	if !ok {
		return getStringDetail(event, "headers")
	}
	lines := make([]string, 0, len(fields))
	for name, value := range fields {
		if list, ok := value.([]any); ok {
			for _, item := range list {
				lines = append(lines, fmt.Sprintf("%s: %v", name, item))
			}
			continue
		}
		lines = append(lines, fmt.Sprintf("%s: %v", name, value))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// origin says how sure the receiver can be about who sent a message.
type origin struct {
	domain    string
	proven    bool // the owner of the domain sent it
	forged    bool // the check for that failed
	elsewhere bool // answers go to another domain
	stranger  bool // from outside the receiver's own organisation
	inside    bool // sender and receiver use the same domain
	checks    checkResults
}

// checkedBy returns what the receiving server found out about the sender. Only
// the topmost line is its own; everything below may come from the sender.
func checkedBy(event *core.SecurityEvent, headers string) string {
	if fields, ok := event.Details["headers"].(map[string]any); ok {
		for name, value := range fields {
			if !strings.EqualFold(name, "authentication-results") {
				continue
			}
			if list, ok := value.([]any); ok && len(list) > 0 {
				value = list[0]
			}
			return fmt.Sprint(value)
		}
		return ""
	}
	if m := authLine.FindStringSubmatch(headers); m != nil {
		return m[3]
	}
	if start := strings.TrimSpace(headers); authStart.MatchString(start) {
		first, _, _ := strings.Cut(start, "\n")
		return first
	}
	return ""
}

var authStart = regexp.MustCompile(`(?i)^(spf|dkim|dmarc)=`)

func messageOrigin(event *core.SecurityEvent) origin {
	headers, _ := core.ScanText(headerText(event), core.LongText)
	checked := readResults(checkedBy(event, headers))
	o := origin{domain: strings.ToLower(strings.Trim(getStringDetail(event, "sender_domain"), ".")), checks: checked}
	if o.domain == "" {
		// The address stands at the end. A name may hold another one.
		if all := mailAt.FindAllStringSubmatch(getStringDetail(event, "sender"), 20); all != nil {
			o.domain = strings.ToLower(all[len(all)-1][1])
		}
	}
	if checked.headerFrom != "" && o.domain != "" && !sameOwner(checked.headerFrom, o.domain) {
		checked.dmarc = "" // the answer is about another sender
		o.checks = checked
	}
	// A good DMARC result outweighs SPF, which fails for every forwarded mail.
	o.proven = checked.dmarc == "pass"
	o.forged = dmarcRefused[checked.dmarc] || checked.spf == "fail" && !o.proven
	if m := replyTo.FindStringSubmatch(headers); m != nil && o.domain != "" {
		o.elsewhere = !sameSite(m[1], o.domain)
	}
	if m := receiver.FindStringSubmatch(headers); m != nil && o.domain != "" {
		o.inside = sameSite(m[1]+m[3], o.domain)
		o.stranger = !o.inside
	} else if m := mailAt.FindStringSubmatch(getStringDetail(event, "recipient")); m != nil && o.domain != "" {
		o.inside = sameSite(m[1], o.domain)
		o.stranger = !o.inside
	}
	return o
}

// sameSite treats mail.shop.example and shop.example as one owner.
func sameSite(a, b string) bool {
	a, b = strings.ToLower(strings.Trim(a, ".")), strings.ToLower(strings.Trim(b, "."))
	return a != "" && (a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a))
}

// leadsAway reports a link to somewhere other than the sender's own site.
func leadsAway(text, domain string) bool {
	for _, address := range webAddress.FindAllString(text, 20) {
		u, err := url.Parse(address)
		if err != nil {
			continue
		}
		if _, err := netip.ParseAddr(u.Hostname()); err == nil || !sameSite(u.Hostname(), domain) {
			return true
		}
	}
	return false
}

// cannotCall is what somebody writes who must not be called back.
var cannotCall = regexp.MustCompile(`(?i)\b(can'?t|cannot|don'?t|do\s+not|no\s+need\s+to)\s+(\w+\s+)?(call|phone|talk)\b|\b(only|just)\s+(reply|answer|write)\s+(here|to\s+this)|\b(reply|answer|respond|write)\s+(to\s+me\s+)?(only\s+(by|via)\s+e?-?mail|(by|via)\s+e?-?mail\s+only)|\brépond\pL*\s+(\pL+\s+)?(uniquement\s+par\s+(e-?)?(mail|courriel)|par\s+(e-?)?(mail|courriel)\s+uniquement)|\b(solo|sólo)\s+por\s+(correo|e-?mail)|\bnur\s+per\s+(e-?)?mail|\bsolo\s+(via|per|tramite)\s+(e-?)?mail|\b(só|apenas|somente)\s+por\s+e-?mail|\balleen\s+per\s+(e-?)?mail|только по (почте|e-?mail)|メールでのみ|只能?(通过)?(邮件|郵件)(回复|联系)|메일로만|\ben\s+(una\s+)?reunión|\ben\s+réunion|\bem\s+(uma\s+)?reunião|\bin\s+(una\s+)?riunione|\bnão\s+precisa\s+ligar|\bsó\s+por\s+aqui|\bsem\s+acesso\s+ao|\bnicht\s+anrufen|\bno\s+(me\s+)?llame|\bne\s+(m'\s*)?appele[zr]\s+pas|\bnon\s+(mi\s+)?chiam|\bniet\s+bellen|\brufen\s+sie\s+(mich\s+)?(bitte\s+)?nicht\s+an|\bno\s+tengo\s+acceso|\bno\s+access\s+to\s+my|\bkeinen?\s+zugriff\s+auf|\bpas\s+accès\s+à|\b(can'?t|cannot|can\s+not|unable\s+to)\s+(take|answer|receive|accept)\s+(any\s+|phone\s+|your\s+)?calls?\b|\bno\s+puedo\s+(atender|contestar|responder|coger|recibir|hablar)\b|\bkann\s+(\pL+\s+){0,3}(nicht\s+(telefonieren|ans\s+telefon)|keine\s+anrufe)|\bje\s+ne\s+peux\s+pas\s+(répondre|prendre|parler|téléphoner)|\bnon\s+posso\s+(rispondere|parlare|ricevere)|\bnão\s+(posso|consigo)\s+(atender|falar)|\bik\s+kan\s+(\pL+\s+){0,3}niet\s+(opnemen|telefoneren)|電話に出られません|无法接(听)?电话|전화(를)?\s*(받을\s*수\s*없|못\s*받)|통화(가)?\s*(어렵|불가)|не\s+могу\s+(сейчас\s+)?(говорить|разговаривать|ответить\s+на\s+звонок)|не\s+звоните|لا\s+(أستطيع|يمكنني)\s+(الرد|التحدث)|لا\s+تتصل|không\s+thể\s+nghe\s+(máy|điện\s+thoại)|đừng\s+gọi|telefona\s+(bakamıyorum|cevap\s+veremiyorum)|\baramayın\b|nie\s+mogę\s+(teraz\s+)?(rozmawiać|odebrać)|nie\s+dzwo(ń|ńcie)|\bin\s+(a\s+)?(meetings?|der\s+verhandlung|riunione|reunión|réunion)\b|โทรไม่ได้|電話(に)?出られ|不方便(接)?电话`)

const maxShownSender = 200

// shownSender is for the text of an alert. The sender writes this name, and a
// long one with line breaks could put sentences of its own into the alert.
func shownSender(event *core.SecurityEvent) string {
	return core.PlainText(getStringDetail(event, "sender"), maxShownSender)
}

// checkPictureFile reports a drawing that opens a web page. An .svg file is a
// small web page, and mail programs show it as a picture.
func (s *Shield) checkPictureFile(event *core.SecurityEvent, text string) {
	t := core.NewRuleText(text)
	severity := core.SeverityHigh
	switch {
	case t.Match(drawing) && t.Match(pictureCode):
	case t.Match(svgFile) && messageOrigin(event).forged:
		severity = core.SeverityMedium
	default:
		return
	}
	s.raiseAlert(event, severity, "Picture File That Can Open A Web Page",
		fmt.Sprintf("A message from %s brings an .svg drawing. Such a file can run code and lead to a fake sign-in page. Do not open it. MITRE ATT&CK T1027.017, T1566.001.", shownSender(event)),
		"svg_attachment")
}

// checkFraudText judges what a message asks for. Every reason names the sender
// and what the reader should do.
func (s *Shield) checkFraudText(event *core.SecurityEvent, text string) {
	t := core.NewRuleText(text)
	sender := getStringDetail(event, "sender")
	for _, key := range []string{"requester", "caller_id", "claimed_identity"} {
		if sender == "" {
			sender = getStringDetail(event, key)
		}
	}
	from := messageOrigin(event)
	doubtful := from.forged || from.elsewhere
	report := func(severity core.Severity, title, why, kind string) {
		s.raiseAlert(event, severity, title, fmt.Sprintf(why, core.PlainText(sender, maxShownSender)), kind)
	}

	claimed, _ := core.ScanText(getStringDetail(event, "claimed_identity"), core.ShortText)
	colleague := from.proven && !from.stranger && !isFreeMail(from.domain)
	switch {
	case codeInvitation(t, text) && !colleague:
		report(core.SeverityHigh, "Message With A Sign-in Code",
			"A message from %s sends people to a sign-in page with a ready-made code. The code was made by somebody else, and entering it lets that person into the reader's account, even with a second factor. Do not enter it. MITRE ATT&CK T1566.002, T1528.",
			"credential_lure")
	case giftCardRequest(t):
		severity := core.SeverityHigh
		if from.proven && !isFreeMail(from.domain) && !t.Match(cannotCall) && !t.Match(keepQuiet) {
			severity = core.SeverityLow
		}
		report(severity, "Gift Card Request",
			"A message from %s asks to buy gift cards and send the codes. Real managers and offices do not pay this way. Call the person on a number you already know.",
			"gift_card_request")
	case secretOrder(t, claimed+" "+text) && !colleague:
		report(core.SeverityHigh, "Secret Payment Order",
			"A message from %s talks about money and asks to keep it from colleagues. Real managers do not forbid you to ask. Call the person on a number you already know, and pay nothing before that. MITRE ATT&CK T1684.001, T1657.",
			"secret_payment_order")
	case t.Match(remoteTool) && fromIT.MatchString(text+" "+claimed) && !colleague:
		severity := core.SeverityMedium // a real help desk writes this too, from inside
		if doubtful || from.stranger && !from.proven || externalSrc.MatchString(event.Summary) {
			severity = core.SeverityHigh
		}
		report(severity, "Remote Control Asked By A Help Desk",
			"A message from %s, in the name of IT, asks to open a remote control program. This is how attackers get into a computer without any virus. Hang up and call your own IT on the number you know.",
			"help_desk_scam")
	case paymentRedirect(t) && !t.Match(wageOther):
		severity := core.SeverityMedium
		if doubtful {
			severity = core.SeverityHigh
		}
		report(severity, "Payment Details Changed By Message",
			"A message from %s asks to pay to a different bank account. Confirm it by calling a number you already know, not one from the message.",
			"payment_redirect")
	case t.Match(wageWord) && t.Match(wageChange), t.Match(wageOther) && t.Match(newAccount):
		severity := core.SeverityLow // staff do ask this from their work address
		if doubtful || from.stranger || t.Match(cannotCall) || isFreeMail(from.domain) {
			severity = core.SeverityMedium
		}
		report(severity, "Salary Account Change By Message",
			"A message from %s asks to pay a salary to another account. Ask the employee in person or by phone before changing it.",
			"payment_redirect")
	case t.Match(phoneNumber) && t.Match(chargeMade) && t.Match(unwanted) && (!from.proven || isFreeMail(from.domain)):
		severity := core.SeverityMedium
		if t.Match(remoteTool) {
			severity = core.SeverityHigh
		}
		report(severity, "Made-up Charge With A Phone Number",
			"A message from %s reports a charge and gives a phone number to stop it. The person on that number asks for card details or for control of the computer. Look at the real account instead.",
			"callback_scam")
	case asksForSecretData(text) && (t.Match(qrCode) || leadsAway(text, from.domain) && (t.Match(mailboxSoon) || t.Match(soonOther))) && !colleague:
		severity := core.SeverityMedium
		switch {
		case from.proven && !isFreeMail(from.domain) && !t.Match(qrCode):
			severity = core.SeverityLow // a payment service asks for a card through its own partner
		case doubtful || t.Match(qrCode):
			severity = core.SeverityHigh
		}
		report(severity, "Mail Asks For Card Or Identity Data",
			"A message from %s asks to enter card, identity or one-time code data through a picture code or a link to another site. With these a thief takes money from the account. Do not scan or enter anything, remove the message from all mailboxes and ask the department on a known number. MITRE ATT&CK T1566.002, T1598.003.",
			"credential_lure")
	case accountWarning(t) && (leadsAway(text, from.domain) || t.Match(qrCode)) && !colleague:
		severity := core.SeverityMedium
		switch {
		case doubtful:
			severity = core.SeverityHigh
		case from.proven && !fromIT.MatchString(text+" "+claimed) && !t.Match(qrCode):
			severity = core.SeverityLow // real services warn like this too
		}
		report(severity, "Fake Account Warning",
			"A message from %s says that access ends soon and leads to another site. It is made to collect passwords. Open the real site yourself instead of using the link or picture code.",
			"credential_lure")
	}
}
