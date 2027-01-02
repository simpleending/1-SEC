package deepfake

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// shortLinkHosts are public services that turn any address into a short one.
// The link is never opened: that would tell the sender that somebody read the
// message. Short names that only one company can use, such as aka.ms, are not
// here.
var shortLinkHosts = strings.Fields(`
	bit.ly tinyurl.com t.co goo.gl ow.ly is.gd v.gd buff.ly rebrand.ly cutt.ly rb.gy shorturl.at shorturl.com
	tiny.cc tiny.one bl.ink t.ly s.id adf.ly dub.sh shorte.st bit.do tr.im clck.ru vk.cc short.gy soo.gd u.to
	x.gd tinu.be urlz.fr surl.li n9.cl kutt.it zpr.io tny.im snip.ly t2m.io me2.do han.gl reurl.cc ppt.cc
	j.mp lnkd.in qrco.de l.ead.me shrtco.de urlr.me
`)

// shortLink returns the first link of a text that hides where it goes.
func shortLink(text string) string {
	for _, address := range webAddress.FindAllString(text, 20) {
		u, err := url.Parse(address)
		if err != nil || len(u.Path) < 3 && u.RawQuery == "" {
			continue // the home page of the service
		}
		if host := strings.TrimPrefix(strings.ToLower(strings.Trim(u.Hostname(), ".")), "www."); slices.Contains(shortLinkHosts, host) {
			return host
		}
	}
	return ""
}

// checkShortLink reports a short link only together with another sign, since
// newsletters use them every day.
func (s *Shield) checkShortLink(event *core.SecurityEvent, headers, text string) {
	host := shortLink(text)
	if host == "" {
		return
	}
	from := messageOrigin(event)
	_, address := mailSender(event)
	days, _ := s.book.contact(address, from.proven)
	known := from.proven && !isFreeMail(from.domain) && (from.inside || days > 0 || listHeader.MatchString(headers))
	wants := valuable.MatchString(text) || asksForSecretData(text)
	sign := "The check of the sender failed."
	switch {
	case from.forged && wants:
		sign = "It asks for money, a password or a code, and the check of the sender failed."
	case from.forged:
	case wants && !known:
		sign = "It asks for money, a password or a code, and you do not know this sender yet."
	default:
		return
	}
	if !s.firstToday("short", from.domain) {
		return
	}
	s.raiseAlert(event, core.SeverityMedium, "Short Link That Hides Its Target",
		fmt.Sprintf("A message from %s has a link of the service %q, which hides where the link goes. %s Do not open it. Go to the site of the company yourself. 1-SEC did not open the link. More such messages from this sender's domain are not reported today. MITRE ATT&CK T1566.002.", shownSender(event), host, sign),
		"short_link")
}
