package deepfake

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// "Somebody shared a document with you", in the languages the other rules read.
	sharedLure  = regexp.MustCompile(`(?i)\b(shared?|sharing|sent)\b[^.\n]{0,60}\bwith\s+you\b|\b(review\s+and\s+sign|sign\s+the\s+document|view\s+(the\s+)?(shared\s+)?(document|file)|open\s+(the\s+)?(shared\s+)?document|docusign|e-?signature)\b|\byou\s+(have\s+)?received\s+a\s+(new\s+|secure\s+)?(document|file|fax|voice\s*mail|voice\s+message)\b|\b(compartió|ha\s+compartido|compartido\s+contigo|compartilhou|ha\s+condiviso|a\s+partagé|gedeeld\s+met)\b|freigegeben|共有しました|共享了|分享了`)
	mailingTool = regexp.MustCompile(`(?i)\b(mailchimp|sendgrid|mailgun|constant\s?contact|campaign\s?monitor|hubspot|brevo|sendinblue|klaviyo|mailerlite|sendy|phplist|mautic|listmonk|marketo|pardot|amazon\s?ses)\b`)
	listHeader  = regexp.MustCompile(`(?i)(^|["'\n{,])\s*list-unsubscribe["']?\s*[:=]`)
	bulkHeader  = regexp.MustCompile(`(?i)(^|["'\n{,])\s*(precedence["']?\s*[:=]\s*["']?(bulk|list)|list-id["']?\s*[:=]|feedback-id["']?\s*[:=])`)

	// A name that looks like a document and runs as a program.
	disguised     = regexp.MustCompile(`(?i)\.(pdf|docx?|xlsx?|pptx?|txt|rtf|csv|jpe?g|png|gif|zip|mp[34])[ _]{0,60}\.(lnk|exe|scr|jse?|vbs|vbe|hta|bat|cmd|ps1|msi|wsf|pif|cpl|jar)\b|\x{202e}`)
	programFile   = regexp.MustCompile(`(?i)[\pL\pN_)\]-]\.(lnk|exe|scr|jse|vbs|vbe|hta|bat|cmd|ps1|msi|wsf|pif|cpl|iso|img|js)\b`)
	archiveFile   = regexp.MustCompile(`(?i)[\pL\pN_)\]-]\.(zip|rar|7z)\b`)
	passwordGiven = regexp.MustCompile(`(?i)(\b(password|passwd|passcode|pwd|passwort|kennwort|mot\s+de\s+passe|contraseña|clave|senha|wachtwoord)\b\s*(is|ist|est|es|to\s+open\s+it\s+is)?\s*[:=-]?\s*["']?[\w!@#$%^&*]{3,30}|(パスワード|解凍パス|暗証番号)\s*[:：は]|(密码|密碼|解压码)\s*[:：是为]|(비밀번호|암호|пароль|hasło|şifre|parola|mật\s+khẩu|รหัสผ่าน|كلمة\s+(المرور|السر))[^.\n]{0,25}?([:：]\s*[\w!@#$%^&*]{3,30}|[0-9]{3,12}))`)
	lockedWords   = regexp.MustCompile(`(?i)\b(encrypted|password[ -]protected|protected\s+archive)\b`)

	noticeRequest = regexp.MustCompile(`(?i)(^|[\W_])(all[\W_]?staff|notice|announcement|notification|outage|maintenance|newsletter|bulletin|broadcast)([\W_]|$)`)
	// A warning never to hand out a password asks for nothing.
	neverAsk = regexp.MustCompile(`(?i)\b(never|do\s+not|don'?t|will\s+never|nobody\s+will)\s+(ever\s+)?(send|share|give|tell|email|mail|reply\s+with|ask(\s+you)?\s+for)\s+(us\s+|me\s+|anyone\s+)?(your\s+|a\s+|the\s+)?(password|passcode|pin|(sign[\s-]?in\s+|security\s+)?code)s?\b`)
	asksFor  = regexp.MustCompile(`(?i)\b(wire|transfer|pay|payments?|invoices?|bank|iban|account|gift\s?cards?|vouchers?|crypto|bitcoin|passwords?|passcode|otp|mfa|codes?|credentials?|log[\s-]?in|sign[\s-]?in|click|link|attach\w*|download|install|remote|call\s+me|text\s+me|reply\s+with|send\s+(me|us))\b|https?://`)
)

const (
	manyLured     = 50 // people one mailbox sends such a message to within ten minutes
	habitDays     = 3  // days on which something must have been seen to be usual
	maxPayeeKey   = 200
	longestAttach = 4096
)

// lureWatch counts to how many people a mailbox sends a shared-document message.
type lureWatch struct {
	mu   sync.Mutex
	seen *lru.Cache[string, *lureCount]
}

type lureCount struct {
	since time.Time
	n     int
	told  bool
}

func newLureWatch() *lureWatch {
	seen, _ := lru.New[string, *lureCount](4096)
	return &lureWatch{seen: seen}
}

func (w *lureWatch) add(sender string, people int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	c, ok := w.seen.Get(sender)
	if !ok || time.Since(c.since) > 10*time.Minute {
		c = &lureCount{since: time.Now()}
		w.seen.Add(sender, c)
	}
	c.n += min(people, manyLured)
	if c.told || c.n < manyLured {
		return false
	}
	c.told = true
	return true
}

// checkLureWave reports one mailbox that sends the same kind of link message to
// many people in minutes, as a taken-over mailbox does.
func (s *Shield) checkLureWave(event *core.SecurityEvent, subject, body, headers string) {
	sender := strings.ToLower(getStringDetail(event, "sender"))
	if sender == "" || !sharedLure.MatchString(subject+"\n"+body) {
		return
	}
	if !leadsAway(body, messageOrigin(event).domain) {
		return
	}
	people := len(mailAt.FindAllString(core.DetailList(event, "recipients", " ")+" "+getStringDetail(event, "recipient")+" "+getStringDetail(event, "to"), manyLured))
	if n, ok := event.Details["recipient_count"].(float64); ok {
		people = max(people, int(min(n, manyLured)))
	}
	if !s.lures.add(sender, max(people, 1)) {
		return
	}
	severity := core.SeverityHigh
	// A newsletter says how to leave the list, and either a mailing program or
	// the headers of a list name it. A thief can write both, so it stays on record.
	agent := event.UserAgent + " " + getStringDetail(event, "user_agent") + " " + headers
	if listHeader.MatchString(headers) && (mailingTool.MatchString(agent) || bulkHeader.MatchString(headers)) {
		severity = core.SeverityLow
	}
	s.raiseAlert(event, severity,
		"Mailbox Sends A Shared-file Message To Many People",
		fmt.Sprintf("%s sent a message with an outside link to %d people or more within ten minutes. Taken-over mailboxes spread this way. Ask the owner, stop the sending, end all sessions of the account and remove the messages. MITRE ATT&CK T1534, T1566.002.", core.PlainText(sender, maxShownSender), manyLured),
		"lure_wave")
}

// checkAttachment reports a program dressed up as a document, and a program in
// a locked archive whose password travels in the same message.
func (s *Shield) checkAttachment(event *core.SecurityEvent, body string) {
	names := core.DetailList(event, "attachments", " ")
	for _, key := range []string{"attachment", "attachment_name", "attachment_names", "filename"} {
		names += " " + getStringDetail(event, key)
	}
	// Some sources note the files in the references line of the message.
	if refs := getStringDetail(event, "references"); strings.Contains(strings.ToLower(refs), "attach") {
		names += " " + refs
	}
	names, _ = core.ScanText(names, longestAttach)
	locked := archiveFile.MatchString(names) && (passwordGiven.MatchString(body) || lockedWords.MatchString(names) && passwordGiven.MatchString(body+" "+names))
	severity, what := core.SeverityHigh, ""
	switch {
	case disguised.MatchString(names):
		what = "a program that is named to look like a document"
		if locked {
			severity, what = core.SeverityCritical, what+", inside a locked archive whose password is in the message"
		}
	case locked && programFile.MatchString(names):
		what = "a program inside a locked archive whose password is in the message"
	case passwordGiven.MatchString(body) && (archiveFile.MatchString(body) || archiveFile.MatchString(names)) &&
		(disguised.MatchString(body) || runsAtOnce.MatchString(body)) && !fromColleague(event):
		// The message itself says what is in the locked archive.
		what = "a program inside a locked archive, named in the message together with the password"
	default:
		return
	}
	s.raiseAlert(event, severity,
		"Disguised Or Locked Program In A Message",
		fmt.Sprintf("A message from %s brings %s. Mail filters cannot look into locked archives. Do not open it, remove it from all mailboxes and check who opened it. MITRE ATT&CK T1566.001, T1027.013, T1036.007.", shownSender(event), what),
		"disguised_attachment")
}

// fromColleague reports a proven message from the reader's own organisation.
func fromColleague(event *core.SecurityEvent) bool {
	from := messageOrigin(event)
	return from.proven && !from.stranger && !isFreeMail(from.domain)
}

// noteReferences remembers the payment numbers that a proven message from the
// requester's own address named, so that the request itself can be matched.
func (s *Shield) noteReferences(event *core.SecurityEvent, text string) {
	sender := strings.ToLower(getStringDetail(event, "sender"))
	if sender == "" || len(sender) > 320 || !referenceWord.MatchString(text) || !fromColleague(event) {
		return
	}
	for _, ref := range referenceWord.FindAllString(text, 10) {
		s.announced.Add(sender+"\x00"+strings.ToLower(ref), true)
	}
}

// announcedRun is a payment made inside the finance system, from inside, under
// a number that the requester's own proven mail had named.
func (s *Shield) announcedRun(event *core.SecurityEvent, requester, body string) bool {
	a, err := netip.ParseAddr(event.SourceIP)
	if err != nil || !a.Unmap().IsPrivate() || !financeChannel.MatchString(getStringDetail(event, "channel")) ||
		cannotCall.MatchString(body) || keepQuiet.MatchString(body) || len(requester) > 320 {
		return false
	}
	refs, _ := core.ScanText(core.DetailList(event, "references", " ")+" "+getStringDetail(event, "reference"), core.ShortText)
	for _, ref := range referenceWord.FindAllString(refs, 10) {
		if _, ok := s.announced.Get(strings.ToLower(requester) + "\x00" + strings.ToLower(ref)); ok {
			return true
		}
	}
	return false
}

// asksNothing reports a notice to the staff that wants no money and no secret.
func asksNothing(requestType string, amount float64, text string) bool {
	return amount == 0 && noticeRequest.MatchString(requestType) && !asksFor.MatchString(neverAsk.ReplaceAllString(text, " "))
}

// paymentHabits remembers which payments a requester asks for again and again.
type paymentHabits struct {
	mu     sync.Mutex
	seen   *lru.Cache[string, *payHabit]
	payers *lru.Cache[string, *payHabit]
}

type payHabit struct {
	last time.Time
	days int
	top  float64
}

func (h *payHabit) add(amount float64) {
	if time.Since(h.last) >= 20*time.Hour {
		h.days++
		h.last = time.Now()
	}
	h.top = max(h.top, amount)
}

func newPaymentHabits() *paymentHabits {
	seen, _ := lru.New[string, *payHabit](8192)
	payers, _ := lru.New[string, *payHabit](4096)
	return &paymentHabits{seen: seen, payers: payers}
}

// note says whether this payment is one the requester asked for on several
// earlier days, and whether the requester has such a history at all. Then it
// remembers this one.
func (p *paymentHabits) note(requester, kind string, amount float64) (usual, known bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	get := func(c *lru.Cache[string, *payHabit], key string) *payHabit {
		h, ok := c.Get(key)
		if !ok {
			h = &payHabit{}
			c.Add(key, h)
		}
		return h
	}
	payer, habit := get(p.payers, requester), get(p.seen, requester+"\x00"+kind)
	// The day in progress does not count: three requests of one morning are one.
	earlier := func(h *payHabit) int {
		if h.days > 0 && time.Since(h.last) < 20*time.Hour {
			return h.days - 1
		}
		return h.days
	}
	usual = earlier(habit) >= habitDays && amount <= habit.top*1.5
	known = earlier(payer) >= habitDays
	payer.add(amount)
	habit.add(amount)
	return usual, known
}

// paymentKind names what must stay the same for a payment to be a usual one:
// the kind of request, the way it came, the currency and the account paid.
func paymentKind(event *core.SecurityEvent) string {
	var parts []string
	for _, key := range append([]string{"request_type", "channel", "currency"}, payeeFields...) {
		value := getStringDetail(event, key)
		parts = append(parts, strings.ToLower(value[:min(len(value), maxPayeeKey)]))
	}
	return strings.Join(parts, "\x00")
}

var payeeFields = []string{"payee", "payee_account", "beneficiary", "beneficiary_account", "recipient", "recipient_account", "destination_account", "to_account", "iban", "account"}

func namesPayee(event *core.SecurityEvent) bool {
	return slices.ContainsFunc(payeeFields, func(key string) bool { return getStringDetail(event, key) != "" })
}

// money writes an amount with the currency of the record.
func money(event *core.SecurityEvent, amount float64) string {
	currency := getStringDetail(event, "currency")
	return strings.TrimSpace(strconv.FormatFloat(amount, 'f', 2, 64) + " " + currency[:min(len(currency), 12)])
}
