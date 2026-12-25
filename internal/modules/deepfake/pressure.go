package deepfake

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	bankWord    = regexp.MustCompile(`(?i)\b(iban|rib|bic|swift|bank\pL*|banque|banco|banca|bankverbindung|überweis\pL*|virement|transfer\pL*|bonific\pL*|overmak\pL*|overschrijv\pL*|nómina|gehalt\pL*)\b|\b[A-Z]{2}\d{2}(\s?[A-Z0-9]{4}){3,}|振込|銀行|汇款|转账|打款|银行|계좌|은행|банк|сч[её]т|بنك|مصرف|حساب|ธนาคาร|บัญชี|ngân hàng|tài khoản|banka|hesab|rachun|\bkont[oa]\b`)
	newCustomer = regexp.MustCompile(`(?i)\b(kunden|benutzer|online)[\s-]?konto|\bkonto\s+(ist|wurde)\s+(jetzt\s+)?(offen|eröffnet|aktiviert|eingerichtet|angelegt)|\b(compte|espace)\s+(client|personnel)|\bcompte\s+est\s+(ouvert|activé|prêt)|\b(abra|abre|abrir|ouvrez|eröffnen\s+sie|open)\s+(su|tu|una|un|votre|ihr|your|a)\b`)

	// The two halves of a made-up order from the top.
	keepQuiet = regexp.MustCompile(`(?i)\bbetween\s+(us|you\s+and\s+me)\b|\b(do\s*n[o']?t|don'?t|please\s+do\s+not|never)\s+(discuss|mention|tell|share|inform|involve)\b|\b(tell|inform)\s+(no\s*-?one|nobody)\b|\b(no\s*-?one|nobody)\s+(else\s+)?(may|must|should|can|is\s+to)\s+know\b|\bniemand(en|em)?\b[^.!?\n]{0,30}\b(wissen|erfahren|sagen|darüber)|\bmit\s+niemand|\bbleibt\s+unter\s+uns|\bstillschweigen\b|\bnon\s+(ne\s+)?(parlar\pL*|dir\pL*)|\bresta\s+tra\s+(di\s+)?noi|\bno\s+(se\s+)?lo\s+(digas|diga|comentes|comente|cuentes)|\bentre\s+(nosotros|nous|nós)\b|\bn'en\s+parle\pL*|\bà\s+personne\b|\bnão\s+(conte|comente|fale)\b|\btegen\s+niemand|\bonder\s+ons\b|(อย่าเพิ่ง|อย่า|ห้าม)บอก|誰にも|内密に|不要告诉|别告诉|保密|아무에게도|비밀로\s*(해|유지)|никому\s+не\s+(говори|сообщай|рассказывай)|не\s+(говори|сообщай|рассказывай)\pL*\s+никому|между\s+нами|لا\s+تخبر\s+أحد|بيننا\s+فقط|đừng\s+nói\s+(với\s+)?ai|giữ\s+bí\s+mật|kimseye\s+(söyleme|bahsetme)|aramızda\s+kalsın|nikomu\s+nie\s+mów|nie\s+mów\s+nikomu|między\s+nami`)
	payWord   = regexp.MustCompile(`(?i)\b(wire|transfer|payment|pay|remit|funds|acquisition|transaction)\b|\b(übernahme|kauf(preis)?|copertura|acquisizione|adquisici[oó]n|aquisição|rachat|overname)\b|โอนเงิน|บาท|\b\d[\d.,\s]*\s?(eur|usd|chf|gbp|euros?|dollars?|mila|millones|k)\b|[€$£]\s?\d{2,}`)
	fromTop   = regexp.MustCompile(`(?i)\b(ceo|cfo|coo|chief|president|chair(man|woman|person)?|managing\s+director|general\s+manager|director|head\s*master|principal|vorstand\pL*|geschäftsführ\pL*|direktor\pL*|amministrat\pL*|direttor\pL*|director\pL*|directeur|directrice|pdg|présidente?|gérante?|diretor\pL*|directeur|bestuurder)\b|ผู้อำนวยการ|ผู้จัดการ|社長|部長|总经理|董事|老板|校长`)

	cardOther = regexp.MustCompile(`(?i)\b(geschenkkarten?|gutschein(karten?|e)?|guthabenkarten?|cartes?\s+cadeaux?|tarjetas?\s+(de\s+)?regalo|(buoni|carte)\s+regalo|cadeau(kaart\pL*|bon\pL*)|cart(ão|ões)\s+(de\s+)?presente)\b|บัตรของขวัญ|บัตรเติมเงิน|ギフトカード|礼品卡|购物卡`)
	codeOther = regexp.MustCompile(`(?i)\b(codes?|kode[sn]?|codici|códigos?|rubbel\pL*|gratt\pL*|rasca\pL*)\b|รหัส|コード|番号|密码|卡密|刮开`)

	codeSite = regexp.MustCompile(`(?i)\bmicrosoft\.com/(\w+/)?device(login)?\b|\baka\.ms/devicelogin\b|\b(google\.com|github\.com/login|gitlab\.com)/device\b|/oauth2/deviceauth\b`)
	oneCode  = regexp.MustCompile(`\b([A-Z0-9]{8,9}|[A-Z0-9]{4}-[A-Z0-9]{4})\b`)
	// A code of letters only counts where the message presents it as one, so
	// that a word in capitals does not.
	letterCode = regexp.MustCompile(`((?i:\b(code|kode|codice|código|codigo)\b|コード|代码)\s*((?i:is|ist|es|est|to\s+enter)\b)?\s*[:：=-]?\s*["'*\[(]{0,3}|(?m:^)[ \t>*]*)([A-Z]{8,9}|[A-Z]{4}-[A-Z]{4})\b`)
	// Notices start with these words, and warn about the very page.
	capitalWord = regexp.MustCompile(`^(IMPORTANT|REMINDER|ATTENTION|SECURITY|PASSWORD|MICROSOFT|WICHTIGE?R?|ACHTUNG|ANNOUNCE|MANDATORY|EMERGENCY|REQUIRED|VERIFIED|CONFIRM\w?)$`)
	freeMail    = regexp.MustCompile(`(?i)^(gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|icloud|me|aol|gmx|web|mail|proton|protonmail|yandex|qq|163|126|freemail)\.[a-z.]+$|^((orange|wanadoo|laposte|sfr|t-online|libero|virgilio|naver|daum|hanmail|ukr|onet|interia|seznam|rediffmail|zoho|fastmail|tutanota|tuta|sina|sohu|foxmail|mynet|rambler)\.[a-z]{2,4}|free\.fr|list\.ru|bk\.ru|inbox\.ru|wp\.pl|o2\.pl|uol\.com\.br|bol\.com\.br|terra\.com\.br)$`)
	mailAt      = regexp.MustCompile(`(?i)@([\w-]+(?:\.[\w-]+)+)`)
	siteName    = regexp.MustCompile(`(?i)\b[\w-]+(?:\.[\w-]+)+\b`)
)

// secretOrder finds the made-up order from the top: money, and nobody may know.
func secretOrder(t core.RuleText, claimed string) bool {
	return t.Match(keepQuiet) && (t.Match(payWord) || t.Match(payOther)) && (fromTop.MatchString(claimed) || t.Match(cannotCall))
}

// codeInvitation finds a message that carries a sign-in code made by somebody
// else. Whoever enters it signs that person in.
func codeInvitation(t core.RuleText, text string) bool {
	if !t.Match(codeSite) {
		return false
	}
	for _, m := range letterCode.FindAllStringSubmatch(text, 20) {
		if !capitalWord.MatchString(m[4]) {
			return true
		}
	}
	for _, code := range oneCode.FindAllString(text, 20) {
		if strings.ContainsAny(code, "0123456789") {
			return true
		}
	}
	return false
}

// checkSpokenText reads what was said in a call or a voice message.
func (s *Shield) checkSpokenText(event *core.SecurityEvent) {
	text, _ := core.ScanText(getStringDetail(event, "quoted_content")+"\n"+getStringDetail(event, "transcript")+"\n"+getStringDetail(event, "body"), core.ShortText)
	if strings.TrimSpace(text) != "" {
		s.checkFraudText(event, text)
	}
}

// lookAlike names the domain that the sender's domain was made to resemble:
// the reader's own, or that of the partner whose conversation this is.
func (s *Shield) lookAlike(event *core.SecurityEvent, domain string) string {
	domain = strings.ToLower(strings.Trim(domain, "."))
	if domain == "" || len(domain) > longestDomain {
		return ""
	}
	var known []string
	for _, key := range []string{"recipient", "to", "in_reply_to", "references"} {
		value, _ := core.ScanText(getStringDetail(event, key), core.ShortText)
		for _, m := range mailAt.FindAllStringSubmatch(value, 20) {
			known = append(known, m[1])
		}
	}
	claimed, _ := core.ScanText(getStringDetail(event, "claimed_identity"), core.ShortText)
	known = append(known, siteName.FindAllString(claimed, 5)...)
	for _, real := range known {
		real = strings.ToLower(strings.Trim(real, "."))
		if len(real) > longestDomain || sameSite(real, domain) {
			continue
		}
		if s.domainCheck.normalizeHomoglyphs(real) == s.domainCheck.normalizeHomoglyphs(domain) || nearlyEqual(real, domain) {
			return real
		}
	}
	return ""
}

const longestDomain = 253

// nearlyEqual reports two names with the same ending that differ in a letter
// or two. Names under one parent, such as mail1 and mail2, are one owner.
func nearlyEqual(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	if len(x) != len(y) || strings.Join(x[1:], ".") != strings.Join(y[1:], ".") {
		return false
	}
	if len(x) > 2 && len(x[len(x)-2]) > 3 {
		return false
	}
	shorter := min(len(x[0]), len(y[0]))
	far := levenshtein(x[0], y[0])
	return far == 1 && shorter >= 6 && !numbered(x[0], y[0]) || far == 2 && shorter >= 12
}

// numbered reports names such as shop1 and shop2.
func numbered(a, b string) bool {
	return strings.TrimRight(a, "0123456789") == strings.TrimRight(b, "0123456789")
}

func (s *Shield) reportLookAlike(event *core.SecurityEvent, domain string) bool {
	real := s.lookAlike(event, domain)
	if real == "" {
		return false
	}
	s.raiseAlert(event, core.SeverityHigh, "Domain Spoofing Detected",
		fmt.Sprintf("The sender's domain %q differs from %q by a letter or two. Somebody registered it to be taken for the real one. Answer to the address that you already have. MITRE ATT&CK T1583.001, T1656.", domain, real),
		"domain_spoof")
	return true
}

// sameOwner also accepts two servers of one organisation, such as
// mail1.shop.example and mail2.shop.example.
func sameOwner(a, b string) bool {
	if sameSite(a, b) {
		return true
	}
	x, y := strings.Split(strings.ToLower(a), "."), strings.Split(strings.ToLower(b), ".")
	return len(x) > 2 && len(y) > 2 && len(x[len(x)-2]) > 3 && strings.Join(x[len(x)-2:], ".") == strings.Join(y[len(y)-2:], ".")
}
