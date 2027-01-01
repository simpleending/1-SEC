package apifortress

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	workRole = regexp.MustCompile(`(?i)\b(developer|dev|engineer|admin)\b`)
	testHost = regexp.MustCompile(`(?i)^(https?://)?([\w-]+\.)*(staging|stage|dev|test|qa|sandbox|localhost|[\w-]+[.-](staging|dev|test|qa))([.:/]|$)`)
	declined = regexp.MustCompile(`(?i)\b(card|payment|charge)[\s_-]*(was[\s_-]*)?(declin|refus|reject)|\binsufficient[\s_-]funds|\bdo[\s_-]not[\s_-]honou?r|\binvalid[\s_-](card|cvc|cvv)|\bincorrect[\s_-](cvc|cvv)`)
	payPath  = regexp.MustCompile(`(?i)/(pay|payments?|charges?|checkout|donat\w*|billing|cards?)([/.?_-]|$)`)
)

// detailHeader returns a request header, whichever way its name is written.
func detailHeader(event *core.SecurityEvent, name string) (string, bool) {
	switch headers := event.Details["headers"].(type) {
	case map[string]any:
		for k, v := range headers {
			if strings.EqualFold(k, name) {
				return fmt.Sprint(v), true
			}
		}
	case string:
		for line := range strings.Lines(headers) {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
				return strings.TrimSpace(v), true
			}
		}
	}
	return "", false
}

// checkKnownBypass reports requests that skip the sign-in of widely used web
// programs. Ordinary visitors never send them.
func (f *Fortress) checkKnownBypass(event *core.SecurityEvent, path, body string, status int) {
	f.checkKnownExploit(event, path, body, status)
	lower := strings.ToLower(path)
	what := knownBypass(event, path, body)
	if what == "" || !f.told.Add("bypass "+core.AddressKey(event.SourceIP), lower+fmt.Sprint(status >= 400)) {
		return
	}
	severity, title := core.SeverityCritical, "Sign-in Check Skipped With A Known Trick"
	if status >= 400 {
		severity, title = core.SeverityHigh, "Attempt To Skip The Sign-in Check"
	}
	f.raiseAlert(event, severity,
		title,
		fmt.Sprintf("%s asked for %s. %s MITRE ATT&CK T1190.", event.SourceIP, path, what),
		"known_auth_bypass")
}

// knownBypass says which sign-in a request goes around, or "".
func knownBypass(event *core.SecurityEvent, path, body string) (what string) {
	if _, ok := detailHeader(event, "x-middleware-subrequest"); ok {
		what = "It carries a header that Next.js uses only between its own parts. Versions before 12.3.5, 13.5.9, 14.2.25 and 15.2.3 then skip the sign-in check (CVE-2025-29927). Update, and remove the header at the edge."
	} else if isToolPane(strings.ToLower(path)) {
		referer, _ := detailHeader(event, "referer")
		if strings.Contains(strings.ToLower(referer), "signout.aspx") || strings.Contains(body, "CompressedDataTable") || strings.Contains(body, "MSOTlPn_DWP") {
			// Vendors name a different number for each wave of the same attack.
			what = "This is how SharePoint servers are taken over without a sign-in (the ToolShell family: CVE-2025-49706, CVE-2025-49704, CVE-2025-53770). Update, change the machine keys and look for new .aspx files."
		}
	}
	return what
}

// isToolPane reports the SharePoint page however its address is written: the
// server also answers with a slash or more path behind it, doubled slashes,
// backslashes or an escaped letter.
func isToolPane(path string) bool {
	path, _, _ = strings.Cut(path, "?")
	if decoded, err := url.PathUnescape(path); err == nil {
		path = strings.ToLower(decoded)
	}
	path = strings.ReplaceAll(path, "\\", "/")
	_, rest, found := strings.Cut(path, "/_layouts/")
	for _, part := range strings.Split(rest, "/") {
		part, _, _ = strings.Cut(part, ";")
		if found && strings.TrimRight(part, ". ") == "toolpane.aspx" {
			return true
		}
	}
	return false
}

// declineWatch counts refused payments for each address.
type declineWatch struct {
	mu   sync.Mutex
	seen *lru.Cache[string, *declines]
}

type declines struct {
	since         time.Time
	refused, paid int
	told          bool
}

const manyDeclines = 20 // refused payments from one address in ten minutes

func newDeclineWatch() *declineWatch {
	seen, _ := lru.New[string, *declines](20000)
	return &declineWatch{seen: seen}
}

// add is true once, when most payments of a caller are refused. A shop whose
// customers share one address has refused cards too, but more that work.
func (w *declineWatch) add(address string, refused bool) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	d, ok := w.seen.Get(address)
	if !ok || time.Since(d.since) > 10*time.Minute {
		d = &declines{since: time.Now()}
		w.seen.Add(address, d)
	}
	if !refused {
		d.paid++
		return false
	}
	d.refused++
	if d.told || d.refused < manyDeclines || d.refused <= d.paid {
		return false
	}
	d.told = true
	return true
}

func (f *Fortress) checkCardTesting(event *core.SecurityEvent, path string, status int) {
	method := strings.ToUpper(getStringDetail(event, "method"))
	if event.SourceIP == "" || method != "" && method != http.MethodPost && method != http.MethodPut {
		return // looking at a refused payment is not another one
	}
	refused := declined.MatchString(getStringDetail(event, "reason")) || status == http.StatusPaymentRequired && payPath.MatchString(path)
	if !refused && (status < 200 || status > 299 || !payPath.MatchString(path)) {
		return
	}
	if f.declines.add(core.AddressKey(event.SourceIP), refused) {
		f.raiseAlert(event, core.SeverityHigh,
			"Stolen Cards Being Tested",
			fmt.Sprintf("%s had %d payments or more refused within ten minutes at %s. Thieves try stolen cards with small amounts. Ask for a proof that a person is there, and refund the payments that went through. MITRE ATT&CK T1657.", event.SourceIP, manyDeclines, path),
			"card_testing")
	}
}
