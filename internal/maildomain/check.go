package maildomain

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Resolver asks DNS. *net.Resolver is one.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// How serious a finding is.
const (
	Good    = "good"
	Note    = "note"
	Weak    = "weak" // lets others write mail in this name, or hides that they do
	Unknown = "unknown"
)

// Finding is one answer about the domain.
type Finding struct {
	Level string `json:"level"`
	About string `json:"about"`
	Text  string `json:"text"`

	side bool // about the reports that others send, not about protection
}

// Neighbour is a look-alike name that can receive mail.
type Neighbour struct {
	LookAlike
	MailServer string `json:"mail_server"`
}

// Report is the answer of Check.
type Report struct {
	Domain     string      `json:"domain"`
	Findings   []Finding   `json:"findings"`
	LookAlikes []Neighbour `json:"look_alikes_with_mail"`
	Asked      int         `json:"look_alikes_asked"`
	NotAsked   int         `json:"look_alikes_not_asked"`
	Unanswered int         `json:"look_alikes_without_answer"`

	// Free are the look-alike names of which DNS said that they get no mail.
	Free []string `json:"-"`
}

// Options say what Check looks at besides the records of the name itself.
type Options struct {
	Selectors      []string // DKIM keys to look at
	Allow          []string // names of the same owner
	SkipLookAlikes bool
	Ages           *Ages // asks the registry for the age of the name, nil to skip
	Slow           bool  // one question after the other, for a look that nobody waits for
}

const (
	maxAsked     = 500
	maxQuestions = 10 // at the same time
	answerTime   = 5 * time.Second
	maxSPFAsks   = 30 // far more than the 10 that receivers allow
	maxAddresses = 5  // for reports
)

type check struct {
	ctx    context.Context
	dns    Resolver
	report *Report
	slow   bool
}

// Check asks DNS about a mail domain. It changes nothing.
func Check(ctx context.Context, dns Resolver, domain string, o Options) *Report {
	c := &check{ctx, dns, &Report{Domain: domain, Findings: []Finding{}, LookAlikes: []Neighbour{}}, o.Slow}
	if o.Ages != nil {
		c.age(o.Ages)
	}
	mail := c.mx()
	c.spf(mail)
	c.dmarc(mail)
	for _, selector := range o.Selectors {
		c.dkim(selector)
	}
	if len(o.Selectors) == 0 && mail {
		c.add(Unknown, "DKIM", "not looked at. DNS does not list the keys, so name yours with --selector")
	}
	if mail {
		c.transport()
	}
	if !o.SkipLookAlikes {
		c.lookAlikes(o.Allow)
	}
	return c.report
}

func (c *check) add(level, about, text string, values ...any) {
	c.report.Findings = append(c.report.Findings, Finding{Level: level, About: about, Text: fmt.Sprintf(text, values...)})
}

// txt returns the records that start with a word. A name without records and a
// server that gives no answer are different things.
func (c *check) txt(name, start string) ([]string, error) {
	ctx, cancel := context.WithTimeout(c.ctx, answerTime)
	defer cancel()
	records, err := c.dns.LookupTXT(ctx, name+".")
	if missing(err) {
		return nil, nil
	}
	var found []string
	for _, r := range records {
		if r = clean(r); len(r) >= len(start) && strings.EqualFold(r[:len(start)], start) && (len(r) == len(start) || strings.ContainsRune(" ;", rune(r[len(start)]))) {
			found = append(found, r)
		}
	}
	return found, err
}

func missing(err error) bool {
	var e *net.DNSError
	return errors.As(err, &e) && e.IsNotFound
}

// clean keeps the letters that such records consist of, because the text goes
// to a terminal.
func clean(text string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, text[:min(len(text), 8192)]))
}

func short(text string) string {
	if text = clean(text); len(text) > 120 {
		return text[:120] + "..."
	}
	return strings.Clone(text) // not a part of a much longer one
}

func (c *check) mx() bool {
	ctx, cancel := context.WithTimeout(c.ctx, answerTime)
	defer cancel()
	servers, err := c.dns.LookupMX(ctx, c.report.Domain+".")
	switch {
	case missing(err):
		c.add(Note, "MX", "no mail server is set for this name")
		return false
	case len(servers) == 0 && err != nil:
		c.add(Unknown, "MX", "DNS gave no answer")
		return true
	case takesNoMail(servers):
		c.add(Good, "MX", "says that this name takes no mail")
		return false
	}
	c.add(Good, "MX", "%d mail servers, the first is %s", len(servers), short(strings.TrimSuffix(servers[0].Host, ".")))
	return true
}

func takesNoMail(servers []*net.MX) bool {
	return len(servers) == 0 || len(servers) == 1 && strings.Trim(servers[0].Host, ".") == ""
}

// spfWalk follows an SPF record as a receiver does (RFC 7208).
type spfWalk struct {
	c       *check
	asks    int
	unclear string
	broken  string
	all     bool // some part lets every server pass
	seen    []string
}

// walk returns the sign in front of "all", or "" when there is none.
func (w *spfWalk) walk(domain, record string) (end byte) {
	redirect := ""
	for _, term := range strings.Fields(record)[1:] {
		term = strings.ToLower(term)
		sign := byte('+')
		if strings.ContainsRune("+-~?", rune(term[0])) {
			sign, term = term[0], term[1:]
		}
		if target, ok := strings.CutPrefix(term, "redirect="); ok {
			redirect = target
			continue
		}
		name, value, _ := strings.Cut(term, ":")
		name, _, _ = strings.Cut(name, "/")
		switch name {
		case "all":
			return sign
		case "a", "mx", "ptr", "exists":
			w.asks++
		case "include":
			w.asks++
			if w.follow(value) == '+' && sign == '+' {
				w.all = true
			}
		case "ip4", "ip6":
			network, err := netip.ParsePrefix(value)
			if err != nil {
				if _, err = netip.ParseAddr(value); err != nil {
					w.broken = "has a wrong address: " + short(term)
				}
			} else if sign == '+' && (network.Bits() < 8 || network.Addr().Is6() && network.Bits() < 19) {
				w.all = true
			}
		default:
			if !strings.Contains(term, "=") {
				w.broken = "has a part that receivers do not know: " + short(term)
			}
		}
	}
	if redirect != "" {
		w.asks++
		return w.follow(redirect)
	}
	return 0
}

func (w *spfWalk) follow(domain string) byte {
	domain = strings.Trim(domain, ".")
	switch {
	case strings.Contains(domain, "%"):
		w.unclear = "has a part that depends on the sender, which was not followed"
		return 0
	case slices.Contains(w.seen, domain):
		w.broken = "leads back to itself through " + short(domain)
		return 0
	case w.asks > maxSPFAsks:
		return 0
	}
	w.seen = append(w.seen, domain)
	defer func() { w.seen = w.seen[:len(w.seen)-1] }()
	records, err := w.c.txt(domain, "v=spf1")
	switch {
	case err != nil:
		w.unclear = "was not followed to the end, because DNS gave no answer for " + short(domain)
	case len(records) != 1:
		w.broken = fmt.Sprintf("points to %s, which has %d SPF records instead of one", short(domain), len(records))
	default:
		return w.walk(domain, records[0])
	}
	return 0
}

func (c *check) spf(mail bool) {
	records, err := c.txt(c.report.Domain, "v=spf1")
	switch {
	case err != nil:
		c.add(Unknown, "SPF", "DNS gave no answer")
		return
	case len(records) == 0 && !mail:
		c.add(Weak, "SPF", "missing. This name sends no mail, so publish: v=spf1 -all")
		return
	case len(records) == 0:
		c.add(Weak, "SPF", "missing, so no receiver can tell your mail servers from others")
		return
	case len(records) > 1:
		c.add(Weak, "SPF", "%d records, and receivers ignore all of them. Join them into one", len(records))
		return
	}
	w := &spfWalk{c: c, seen: []string{c.report.Domain}}
	end := w.walk(c.report.Domain, records[0])
	if w.asks > 10 {
		c.add(Weak, "SPF", "needs %s lookups, and receivers give up after 10. Remove senders that you no longer use", atLeast(w.asks))
	}
	if w.broken != "" {
		c.add(Weak, "SPF", "%s. Receivers may ignore the record", w.broken)
	}
	if w.unclear != "" {
		c.add(Unknown, "SPF", "%s", w.unclear)
	}
	switch {
	case w.all || end == '+':
		c.add(Weak, "SPF", "lets every computer, or nearly every one, send mail in your name")
	case end == '-' || end == '~':
		c.add(Good, "SPF", "names your servers and refuses or marks others (%call)", end)
	case w.unclear == "" && w.broken == "":
		c.add(Weak, "SPF", "says nothing about servers that are not in it. End it with ~all or -all")
	}
}

func atLeast(n int) string {
	if n > maxSPFAsks {
		return "more than " + strconv.Itoa(maxSPFAsks)
	}
	return strconv.Itoa(n)
}

// tags reads "v=DMARC1; p=none".
func tags(record string) map[string]string {
	list := map[string]string{}
	for part := range strings.SplitSeq(record, ";") {
		if key, value, ok := strings.Cut(part, "="); ok {
			list[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	return list
}

func (c *check) dmarc(mail bool) {
	at, inherited := c.report.Domain, false
	records, err := c.txt("_dmarc."+at, "v=DMARC1")
	if err == nil && len(records) == 0 {
		if above := Registered(at); above != "" && above != at {
			at, inherited = above, true
			records, err = c.txt("_dmarc."+at, "v=DMARC1")
		}
	}
	switch {
	case err != nil:
		c.add(Unknown, "DMARC", "DNS gave no answer")
		return
	case len(records) == 0:
		c.add(Weak, "DMARC", "missing, so others can write mail with your address as the sender. Start with: v=DMARC1; p=none; rua=mailto:an address of yours")
		return
	case len(records) > 1:
		c.add(Weak, "DMARC", "%d records, and receivers ignore all of them. Keep one", len(records))
		return
	}
	rule := tags(records[0])
	policy, where := strings.ToLower(rule["p"]), ""
	if inherited {
		where = " (from " + at + ")"
		if sub := strings.ToLower(rule["sp"]); sub != "" {
			policy = sub
		}
	}
	switch policy {
	case "reject", "quarantine":
		c.add(Good, "DMARC", "asks receivers to %s forged mail%s", map[string]string{"reject": "refuse", "quarantine": "put aside"}[policy], where)
	case "none":
		c.add(Weak, "DMARC", "only watches%s: p=none lets forged mail through. Move to quarantine and then reject, when the reports show that your own mail passes", where)
	default:
		c.add(Weak, "DMARC", "has no rule that receivers know (p=%s)%s", short(policy), where)
	}
	if sub := strings.ToLower(rule["sp"]); !inherited && sub == "none" && policy != "none" {
		c.add(Weak, "DMARC", "sp=none lets others use names below yours, such as mail.%s", c.report.Domain)
	}
	if percent, err := strconv.Atoi(rule["pct"]); err == nil && percent < 100 && policy != "none" {
		c.add(Weak, "DMARC", "pct=%d applies the rule to a part of the forged mail only", percent)
	}
	if strings.EqualFold(rule["t"], "y") {
		c.add(Weak, "DMARC", "t=y marks the rule as a test, so receivers apply a weaker one")
	}
	n := len(c.report.Findings)
	c.reportAddress(at, rule["rua"])
	for i := range c.report.Findings[n:] {
		c.report.Findings[n+i].side = true
	}
}

// reportAddress checks that reports can arrive. Another domain must agree to
// take them.
func (c *check) reportAddress(domain, addresses string) {
	if addresses == "" {
		c.add(Note, "DMARC", "no address for reports (rua), so you do not see who uses your name")
		return
	}
	list := strings.Split(addresses, ",")
	if len(list) > maxAddresses {
		c.add(Unknown, "DMARC", "%d more addresses for reports were not looked at", len(list)-maxAddresses)
		list = list[:maxAddresses]
	}
	for _, address := range list {
		address, _, _ = strings.Cut(strings.TrimSpace(address), "!")
		_, host, ok := strings.Cut(strings.ToLower(address), "@")
		if !ok || !strings.HasPrefix(strings.ToLower(address), "mailto:") {
			c.add(Weak, "DMARC", "the address for reports is not readable: %s", short(address))
			continue
		}
		if Registered(host) == Registered(domain) {
			continue
		}
		records, err := c.txt(domain+"._report._dmarc."+host, "v=DMARC1")
		if err != nil {
			c.add(Unknown, "DMARC", "DNS did not say whether %s takes your reports", short(host))
		} else if len(records) == 0 {
			c.add(Weak, "DMARC", "%s did not agree to take your reports, so receivers send none there", short(host))
		}
	}
}

func (c *check) dkim(selector string) {
	about := "DKIM " + short(selector)
	ctx, cancel := context.WithTimeout(c.ctx, answerTime)
	defer cancel()
	records, err := c.dns.LookupTXT(ctx, selector+"._domainkey."+c.report.Domain+".")
	if missing(err) || err == nil && len(records) == 0 {
		c.add(Weak, about, "no key has this name")
		return
	}
	if err != nil {
		c.add(Unknown, about, "DNS gave no answer")
		return
	}
	rule := tags(records[0])
	encoded := strings.Join(strings.Fields(rule["p"]), "")
	if encoded == "" {
		c.add(Note, about, "the key is withdrawn")
		return
	}
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		c.add(Weak, about, "the key is not readable")
		return
	}
	switch kind := strings.ToLower(rule["k"]); kind {
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			c.add(Weak, about, "the key is not readable")
			return
		}
		c.add(Good, about, "an Ed25519 key. Some receivers know only RSA, so keep an RSA key too")
	case "", "rsa":
		key, err := x509.ParsePKIXPublicKey(der)
		public, ok := key.(*rsa.PublicKey)
		if err != nil {
			public, err = x509.ParsePKCS1PublicKey(der)
			ok = err == nil
		}
		switch {
		case !ok:
			c.add(Weak, about, "the key is not readable")
			return
		case public.N.BitLen() < 1024:
			c.add(Weak, about, "an RSA key with %d bits, which others can break", public.N.BitLen())
		case public.N.BitLen() < 2048:
			c.add(Note, about, "an RSA key with %d bits. Change it to 2048", public.N.BitLen())
		default:
			c.add(Good, about, "an RSA key with %d bits", public.N.BitLen())
		}
	default:
		c.add(Unknown, about, "a key of the kind %s, which this check does not know", short(kind))
		return
	}
	if slices.Contains(strings.Split(strings.ReplaceAll(strings.ToLower(rule["t"]), " ", ""), ":"), "y") {
		c.add(Weak, about, "t=y marks the key as a test, so receivers may ignore it")
	}
}

// transport looks at the two records about encryption on the way to you.
func (c *check) transport() {
	for _, r := range []struct{ name, start, about, good, bad string }{
		{"_mta-sts.", "v=STSv1", "MTA-STS", "set, so senders use encryption that nobody on the way can switch off. The rule itself stands on a web page that was not opened", "missing. Somebody on the way can switch the encryption of mail to you off"},
		{"_smtp._tls.", "v=TLSRPTv1", "TLS-RPT", "set, so you learn when encrypted delivery fails", "missing. You do not learn when encrypted delivery fails"},
	} {
		records, err := c.txt(r.name+c.report.Domain, r.start)
		switch {
		case err != nil:
			c.add(Unknown, r.about, "DNS gave no answer")
		case len(records) == 1:
			c.add(Good, r.about, "%s", r.good)
		case len(records) == 0:
			c.add(Note, r.about, "%s", r.bad)
		default:
			c.add(Weak, r.about, "%d records, and senders ignore all of them. Keep one", len(records))
		}
	}
}

func (c *check) lookAlikes(allow []string) {
	allowed := map[string]bool{Registered(c.report.Domain): true}
	for _, name := range allow {
		allowed[Registered(name)] = true
	}
	list := slices.DeleteFunc(LookAlikes(c.report.Domain), func(l LookAlike) bool { return allowed[l.Name] })
	ask := list[:min(len(list), maxAsked)]
	c.report.Asked, c.report.NotAsked = len(ask), len(list)-len(ask)

	// Some DNS servers and some endings answer for names that do not exist.
	wild := map[string]bool{}
	endings := map[string]bool{}
	for _, l := range ask {
		_, ending := Split(l.Name)
		endings[ending] = true
	}
	var mu sync.Mutex
	c.each(slices.Collect(maps.Keys(endings)), func(ending string) {
		if server, _ := c.mailServer("x7q2m9v4k1z8w3h6." + ending); server != "" {
			mu.Lock()
			wild[ending] = true
			mu.Unlock()
		}
	})
	for _, ending := range slices.Sorted(maps.Keys(wild)) {
		c.add(Unknown, "Look-alikes", "DNS answers for names under .%s that do not exist, so they were not judged", ending)
	}
	found := map[string]string{}
	var names []string
	for _, l := range ask {
		if _, ending := Split(l.Name); !wild[ending] {
			names = append(names, l.Name)
		}
	}
	c.each(names, func(name string) {
		server, err := c.mailServer(name)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			c.report.Unanswered++
		} else if server != "" {
			found[name] = server
		} else {
			c.report.Free = append(c.report.Free, name)
		}
	})
	for _, l := range ask {
		if server := found[l.Name]; server != "" {
			c.report.LookAlikes = append(c.report.LookAlikes, Neighbour{l, server})
		}
	}
}

// each runs a few questions at a time.
func (c *check) each(names []string, ask func(string)) {
	var group sync.WaitGroup
	work := make(chan string)
	questions := maxQuestions
	if c.slow {
		questions = 1
	}
	for range min(len(names), questions) {
		group.Go(func() {
			for name := range work {
				ask(name)
			}
		})
	}
	for _, name := range names {
		work <- name
	}
	close(work)
	group.Wait()
}

func (c *check) mailServer(name string) (string, error) {
	ctx, cancel := context.WithTimeout(c.ctx, answerTime)
	defer cancel()
	servers, err := c.dns.LookupMX(ctx, name+".")
	if missing(err) {
		return "", nil
	}
	if takesNoMail(servers) {
		return "", err
	}
	return short(strings.TrimSuffix(servers[0].Host, ".")), nil
}
