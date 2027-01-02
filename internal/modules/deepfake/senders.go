package deepfake

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
)

var (
	// What a message wants that is worth a made-up sender: money, a password or
	// a code. A plain link is not enough, since every newsletter has one.
	valuable = regexp.MustCompile(`(?i)\b(pass\s?(word|code)s?|sign[\s-]?in|log[\s-]?in|(verify|confirm|validate)\s+your|wire|transfer|payments?|invoices?|overdue|iban|bank(ing)?\s+(details|account|information)|gift\s?cards?|payroll|salary|credentials?|(security|verification|one.time)\s+codes?|refund)\b`)

	// Words that a thief adds to a known name, and endings that read like them.
	baitWord = regexp.MustCompile(`^(access|accounts?|activation|admin|alerts?|auth|authentication|billing|confirm|confirmation|customer|docs?|document|help|helpdesk|identity|invoices?|locked?|login|logon|mail|notice|notification|online|pay|payments?|portal|recovery|refund|reset|safe|secure|security|service|services|session|share|signin|sso|support|team|unlock|update|updates|upgrade|validate|validation|verification|verify|wallet|webmail)$`)
	baitEnd  = regexp.MustCompile(`^(email|help|live|online|security|services|support|team|cloud|click|link|top|xyz|site|website|shop|icu|info|cc)$`)
)

// brandOwned are real names of the companies in the built-in list that the
// rules would take for made-up ones.
var brandOwned = strings.Fields("microsoftonline.com live.com amazonpay.com googlepay.com googlemail.com zoom.com")

// likeness says which known name a host was made to look like.
type likeness struct {
	real string
	how  string
	sure bool // no honest owner would take such a name
	bait bool // the added word is one that thieves use
}

// resembles compares a host with the names that the reader knows. It looks at
// the part that somebody registered, so login.micros0ft.com is found too.
func (s *Shield) resembles(host string, known []string) likeness {
	host = strings.ToLower(strings.Trim(host, "."))
	if host == "" || len(host) > longestDomain || slices.ContainsFunc(slices.Concat(known, brandOwned), func(k string) bool { return belongsTo(host, k) }) ||
		s.domainCheck.trusts(host) {
		return likeness{}
	}
	shape := s.domainCheck.shape
	registered := maildomain.Registered(host)
	for _, real := range known {
		own := maildomain.Registered(real)
		if own == registered {
			return likeness{} // two hosts of one owner
		}
		if shape(own) == shape(registered) || nearlyEqual(real, host) || nearlyEqual(own, registered) ||
			strings.IndexByte(own, '.') > 4 && swappedLetters(own, registered) {
			return likeness{real, "differs from it by a letter or two", true, true}
		}
	}
	for _, name := range []string{registered, host} {
		if real := s.domainCheck.Check(name); real != "" {
			return likeness{real, "differs from it by a letter or two", true, true}
		}
	}
	plain := shape(host)
	name, ending := maildomain.Split(host)
	for i, real := range append(slices.Clone(known), s.domainCheck.trustedDomains...) {
		if strings.Contains("."+plain, "."+shape(strings.ToLower(real))+".") {
			return likeness{real, "starts with it, but belongs to somebody else", false, true}
		}
		brand, realEnding := maildomain.Split(real)
		if len(brand) < 4 || ending == realEnding && name == brand {
			continue
		}
		if found, bait := addedWord(shape(name), ending, shape(brand)); bait || found && i < len(known) {
			return likeness{real, "uses its name with another word or ending", false, bait}
		}
	}
	return likeness{}
}

// belongsTo accepts a domain and the hosts below it.
func belongsTo(host, domain string) bool {
	domain = strings.ToLower(strings.Trim(domain, "."))
	return domain != "" && (host == domain || strings.HasSuffix(host, "."+domain))
}

// addedWord finds names such as brand-login and securebrand, and says whether
// the word is a typical one. For a company's own name every added word counts,
// since few others have a reason to use it.
func addedWord(name, ending, brand string) (found, bait bool) {
	if name == brand {
		return len(brand) >= 6, baitEnd.MatchString(ending)
	}
	if strings.Contains("-"+name+"-", "-"+brand+"-") {
		rest := strings.Split(strings.Replace("-"+name+"-", "-"+brand+"-", "-", 1), "-")
		return len(brand) >= 5, slices.ContainsFunc(rest, baitWord.MatchString)
	}
	if len(brand) < 6 {
		return false, false // "apple" and "slack" start many honest words
	}
	for _, rest := range []string{strings.TrimPrefix(name, brand), strings.TrimSuffix(name, brand)} {
		if rest != name && baitWord.MatchString(strings.Trim(rest, "-")) {
			return true, true
		}
	}
	return false, false
}

// knownDomains are the reader's own domains and those of the partner whose
// conversation this is. Free mail services belong to everybody.
func (s *Shield) knownDomains(event *core.SecurityEvent) []string {
	known := slices.Clone(s.mail.own)
	for _, key := range []string{"recipient", "to", "in_reply_to", "references"} {
		value, _ := core.ScanText(getStringDetail(event, key), core.ShortText)
		for _, m := range mailAt.FindAllStringSubmatch(value, 20) {
			known = append(known, m[1])
		}
	}
	claimed, _ := core.ScanText(getStringDetail(event, "claimed_identity"), core.ShortText)
	known = append(known, siteName.FindAllString(claimed, 5)...)
	out := known[:0]
	for _, name := range known {
		name = strings.ToLower(strings.Trim(name, "."))
		if name != "" && len(name) <= longestDomain && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// checkSenderName compares the domain of the sender, and those of the links,
// with the names that the reader knows.
func (s *Shield) checkSenderName(event *core.SecurityEvent, domain, text string) {
	known := s.knownDomains(event)
	wants := valuable.MatchString(text) || asksForSecretData(text)
	if domain != "" {
		switch found := s.resembles(domain, known); {
		case found.sure && slices.Contains(known, found.real):
			s.raiseFraud(event, slices.ContainsFunc(s.mail.own, func(d string) bool { return belongsTo(found.real, d) || belongsTo(d, found.real) }), core.SeverityHigh, "Domain Spoofing Detected",
				fmt.Sprintf("The sender's domain %q differs from %q by a letter or two. Somebody registered it to be taken for the real one. Answer to the address that you already have. MITRE ATT&CK T1583.001, T1684.001.", domain, found.real),
				"domain_spoof")
			return
		case found.sure:
			s.raiseAlert(event, core.SeverityHigh, "Domain Spoofing Detected",
				fmt.Sprintf("Sender domain %q appears to spoof legitimate domain %q using homoglyph or similar techniques.", domain, found.real),
				"domain_spoof")
			return
		case found.real != "" && (wants || found.bait && asksFor.MatchString(text)) && s.firstToday("name", domain):
			s.raiseAlert(event, core.SeverityMedium, "Sender Uses A Known Name",
				fmt.Sprintf("The sender's domain %q looks like part of %q: it %s. It may belong to somebody else. Ask the company on a known address before you follow the request. If the name is real, add it to trusted_domains. More messages from it are not reported today. MITRE ATT&CK T1583.001, T1684.001.", domain, found.real, found.how),
				"brand_in_domain")
			return
		}
	}
	for _, host := range linkHosts(text) {
		found := s.resembles(host, known)
		if found.real == "" || !found.sure && !wants || sameSite(host, domain) || !s.firstToday("link", host) {
			continue
		}
		severity := core.SeverityMedium
		if found.sure && wants {
			severity = core.SeverityHigh
		}
		where := ""
		if slices.Contains(linkHosts(codeLinks(event)), host) {
			where = " The link is in a QR code in a picture."
		}
		seen := *event
		seen.Details = maps.Clone(event.Details)
		seen.Details["link_host"] = host // its age counts, also far down in the message
		s.raiseAlert(&seen, severity, "Link To A Look-alike Site",
			fmt.Sprintf("A message from %s has a link to %q. That name looks like %q: it %s.%s Do not sign in or pay there. Open the real site yourself. More messages with this link are not reported today. MITRE ATT&CK T1566.002, T1583.001.", shownSender(event), host, found.real, found.how, where),
			"look_alike_link")
		return
	}
}

// linkHosts lists the hosts of the first links.
func linkHosts(text string) []string {
	var hosts []string
	for _, address := range webAddress.FindAllString(text, 20) {
		u, err := url.Parse(address)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.Trim(u.Hostname(), "."))
		if _, err := netip.ParseAddr(host); err != nil && !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// checkOwnDomain reports a message in the name of the reader's own domain that
// failed the check of the own server.
func (s *Shield) checkOwnDomain(event *core.SecurityEvent, headers, text string) {
	o := messageOrigin(event)
	if o.domain == "" || isFreeMail(o.domain) || !(o.inside || slices.ContainsFunc(s.mail.own, func(d string) bool { return belongsTo(o.domain, d) })) {
		return
	}
	r := o.checks
	refused := dmarcRefused[r.dmarc]
	if !refused && (r.dmarc != "" && r.dmarc != "none" || r.spf != "fail" || slices.ContainsFunc(r.signers, func(d string) bool { return sameSite(d, o.domain) })) {
		return
	}
	source := firstOf(r.mailFrom, event.SourceIP)
	wants := valuable.MatchString(text) || asksForSecretData(text)
	list := provenList(headers, r)
	if list != "" && !wants {
		// Lists change a message and send it on in the writer's name.
		if s.firstToday("list", list) {
			s.raiseAlert(event, core.SeverityInfo, "Own Domain Through A Mailing List",
				fmt.Sprintf("A message in the name of %q came through the mailing list server %q, which changes messages, so the check of the sender failed. This is usual for lists. It is noted once a day for each list.", o.domain, list),
				"own_domain_list")
		}
		return
	}
	severity, rule := core.SeverityMedium, "The domain does not ask servers to refuse such mail."
	if r.strict {
		rule = "The domain's own rule says that all its mail passes this check."
	}
	// Without a strict rule, and behind a list or a forwarder that changed the
	// message, an honest one can fail too. Such a message never leaves the inbox.
	proven := r.strict && r.arc != "pass"
	if wants || proven {
		severity = core.SeverityHigh
	}
	sure := proven && list == ""
	if !s.firstToday("own "+severity.String(), o.domain+" "+source) && !(sure && s.anotherToMove(event)) {
		return
	}
	from := ""
	if source != "" {
		from = fmt.Sprintf(" It came from %q.", source)
	}
	s.raiseFraud(event, sure, severity, "Your Own Domain Was Used Without Proof",
		fmt.Sprintf("A message says that it comes from %s, but your mail server could not confirm that %q sent it.%s %s Either somebody forged the address, or a service that sends mail for you is not set up yet. Ask the person, and do not follow the request before that. More messages from this source are not reported today. MITRE ATT&CK T1684.001, T1684.002.", shownSender(event), o.domain, from, rule),
		"own_domain_forged")
}

var listID = regexp.MustCompile(`(?im)^list-id\s*:[^\n]*?([\w-]+(?:\.[\w-]+)+)\s*>?\s*$`)

// provenList returns the server of a mailing list when the own server confirmed
// that this server sent the message. Anybody can write a List-Id line.
func provenList(headers string, r checkResults) string {
	m := listID.FindStringSubmatch(headers)
	if m == nil {
		return ""
	}
	proven := slices.Clone(r.signers)
	if r.spf == "pass" {
		proven = append(proven, r.mailFrom)
	}
	for _, domain := range proven {
		if domain != "" && sameOwner(m[1], domain) {
			return maildomain.Registered(domain)
		}
	}
	return ""
}

// anotherToMove lets a later mail of the same campaign raise an alert too when
// it can be put aside, because only an alert can do that. Twenty in an hour are
// moved at most, so more alerts would help nobody.
func (s *Shield) anotherToMove(event *core.SecurityEvent) bool {
	if !core.CanMoveMail(event) {
		return false
	}
	s.toldMu.Lock()
	defer s.toldMu.Unlock()
	now := time.Now()
	s.moved = slices.DeleteFunc(s.moved, func(at time.Time) bool { return now.Sub(at) >= time.Hour })
	if len(s.moved) >= 20 {
		return false
	}
	s.moved = append(s.moved, now)
	return true
}

// firstToday is true once a day for each subject, so that one campaign or one
// wrong setting does not raise an alert for every message. The rest is counted.
func (s *Shield) firstToday(what, subject string) bool {
	s.toldMu.Lock()
	defer s.toldMu.Unlock()
	key := what + "\x00" + subject[:min(len(subject), 400)]
	if at, ok := s.told.Get(key); ok && time.Since(at) < 24*time.Hour {
		s.repeats.Add(1)
		return false
	}
	s.told.Add(key, time.Now())
	return true
}
