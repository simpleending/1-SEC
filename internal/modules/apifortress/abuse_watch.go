package apifortress

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// A GraphQL field that checks a code, and a web address that does.
	codeCheckField = regexp.MustCompile(`(?i)\b(verify|check|confirm|validate|submit)(\w{0,30}(otp|totp|mfa|2fa|passcode|sms|verification)\w{0,30}\s*\(|\w{0,40}\s*\([^)]{0,200}\b((otp|totp|pin|passcode)\s*:|code\s*:\s*\\?["']?\d{4,8}\b))`)
	codeCheckName  = regexp.MustCompile(`(?i)^(verify|check|confirm|validate|submit)\w*?(otp|totp|mfa|2fa|sms|pin|passcode|(verification|security|login|sms|email|auth)_?code)`)
	codeCheckPath  = regexp.MustCompile(`(?i)/(verify|check|validate|confirm)[-_/]?(otp|totp|mfa|2fa|pin|passcode|sms[-_]?code|verification[-_]?code)\b|/(otp|totp|mfa|2fa|two-?factor|passcode)[-_/](verify|check|validate|confirm|login)\b`)
	accountInText  = regexp.MustCompile(`(?i)\b(user(name|_?id)?|email|phone(_?number)?|msisdn|account(_?id)?|login)\\?["']?\s*:\s*\\?["']([^"'\\{}]{3,100})`)
	// Screens ask all the time whether a code is needed or was entered.
	asksOnlyState = regexp.MustCompile(`(?i)status|enabled|required|needed|available|settings|methods?|setup|enrol`)
	paymentWords  = regexp.MustCompile(`(?i)\b(paid|payment\w*|checkout|invoice|charge|refund|amount\w*|subscription|payout|order)\b|payment_|amount_|checkout\.|invoice\.|charge\.`)
)

const (
	manyCodeTries     = 15 // checks of one account's code within ten minutes; a person mistypes a few
	manyCodeTriesFrom = 50 // the same when the record does not name the account
	maxGuessesCounted = 1000
)

// codeWatch counts how often the one-time code of an account is tried.
type codeWatch struct {
	mu   sync.Mutex
	seen *lru.Cache[string, *codeTries]
}

type codeTries struct {
	since time.Time
	n     int
	told  bool
}

func newCodeWatch() *codeWatch {
	seen, _ := lru.New[string, *codeTries](20000)
	return &codeWatch{seen: seen}
}

// add is true once in ten minutes, when the tries reach the limit.
func (w *codeWatch) add(who string, n, limit int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.seen.Get(who)
	if !ok || time.Since(t.since) > 10*time.Minute {
		t = &codeTries{since: time.Now()}
		w.seen.Add(who, t)
	}
	t.n += min(n, limit)
	if t.told || t.n < limit {
		return false
	}
	t.told = true
	return true
}

// graphqlQuery returns the query of a request, which sources report as the
// query itself or inside the raw body.
func graphqlQuery(event *core.SecurityEvent) string {
	if query := getStringDetail(event, "query"); query != "" {
		return query
	}
	body, _ := core.ScanText(getStringDetail(event, "body"), core.LongText)
	if trimmed := strings.TrimSpace(body); strings.HasPrefix(trimmed, "{") {
		var sent struct{ Query string }
		if json.Unmarshal([]byte(trimmed), &sent) == nil && sent.Query != "" {
			return sent.Query
		}
	}
	return body
}

// codeChecks counts the fields of a query that try a code.
func codeChecks(query string) (n int) {
	for _, field := range codeCheckField.FindAllString(query, maxGuessesCounted) {
		if name, _, _ := strings.Cut(field, "("); !asksOnlyState.MatchString(name) {
			n++
		}
	}
	return n
}

// checkCodeGuessing reports many tries of one account's code, spread over
// requests that each look ordinary.
func (f *Fortress) checkCodeGuessing(event *core.SecurityEvent, tries int, text string) {
	if tries == 0 {
		return
	}
	who, limit := "", manyCodeTries
	if m := accountInText.FindStringSubmatch(text); m != nil {
		who = m[5]
	}
	for _, key := range []string{"username", "email", "phone", "account", "user_id"} {
		if who == "" {
			who = getStringDetail(event, key)
		}
	}
	if who == "" {
		who, limit = core.AddressKey(event.SourceIP), manyCodeTriesFrom
	}
	key := truncateStr(who, 100)
	// One account can be tried by its name and by its mail address. The text of
	// the request can also name a victim, whom the ID does not belong to.
	if id := getStringDetail(event, "user_id"); id != "" && limit == manyCodeTries {
		for _, name := range []string{"username", "email", "phone", "account", "user_id"} {
			if strings.EqualFold(who, getStringDetail(event, name)) {
				key = "id " + truncateStr(id, 100)
			}
		}
	}
	if who == "" || !f.codes.add(strings.ToLower(key), tries, limit) {
		return
	}
	f.raiseAlert(event, core.SeverityHigh,
		"One-time Code Being Guessed",
		fmt.Sprintf("The code of %q was tried %d times or more within ten minutes, last from %s. A short code is found this way. Lock the code after a few tries, and count tries for each account, not only for each address. MITRE ATT&CK T1110, T1621.", truncateStr(who, 100), limit, event.SourceIP),
		"code_guessing")
}

// checkUnsignedMessage reports a webhook whose signature did not check out and
// which the server took all the same. Anyone can send such a message.
func (f *Fortress) checkUnsignedMessage(event *core.SecurityEvent, path, body string, status int) {
	method := strings.ToUpper(getStringDetail(event, "method"))
	if status < 200 || status > 299 || method == http.MethodGet || method == http.MethodHead {
		return
	}
	signed := false
	for _, name := range []string{"stripe-signature", "x-hub-signature", "x-hub-signature-256", "x-signature", "x-slack-signature", "x-shopify-hmac-sha256", "x-twilio-signature", "paypal-transmission-sig", "x-webhook-signature", "webhook-signature"} {
		if _, ok := detailHeader(event, name); ok {
			signed = true
		}
	}
	provider := getStringDetail(event, "webhook_provider")
	failed := false
	for _, key := range []string{"signature_valid", "signature_verified", "hmac_valid", "validated"} {
		// "validated" alone may mean the form of the request, so it needs a signed sender.
		if strings.EqualFold(core.DetailText(event, key), "false") && (key != "validated" || signed || provider != "") {
			failed = true
		}
	}
	if !failed || !signed && provider == "" && !f.webhookScanner.routePattern.MatchString(path) ||
		!f.told.Add("unsigned "+core.AddressKey(event.SourceIP), path) {
		return
	}
	severity := core.SeverityHigh
	if text, _ := core.ScanText(body, core.LongText); paymentWords.MatchString(text) || paymentWords.MatchString(path) {
		severity = core.SeverityCritical
	}
	f.raiseAlert(event, severity,
		"Message With A Wrong Signature Accepted",
		fmt.Sprintf("%s sent a notification to %s whose signature did not check out, and the server answered %d. Anyone can write such a message, for example that an order is paid. Refuse it, and check with the sender what it reported. MITRE ATT&CK T1190, T1565.002.", event.SourceIP, truncateStr(path, 200), status),
		"webhook_signature_ignored")
}
