package apifortress

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"

	"github.com/1sec-project/1sec/internal/core"
)

// Pages that are made for the people who run a program. Every scanner asks for
// them, so only an answer counts, never the question.
var (
	secretPage = regexp.MustCompile(`(?i)/(?:actuator/(?:env|heapdump|threaddump|configprops|httptrace|httpexchanges|logfile|loggers|mappings|beans|jolokia|sessions|gateway/routes)|debug/(?:pprof|vars)|__debug__|_profiler|phpinfo(?:\.php)?|(?:elmah|trace)\.axd|server-status|telescope/requests)(?:/|$)`)
	runnerPage = regexp.MustCompile(`(?i)^/(?:env|configprops|trace|heapdump|metrics)/?$|/actuator(?:/(?:metrics|prometheus|info))?/?$|/health/detailed/?$|/debug/?$`)
	manualPage = regexp.MustCompile(`(?i)/(?:swagger-ui(?:\.html)?|api-docs|graphiql)(?:/|$)`)
)

// website names the site of a record. One program can write for several.
func website(event *core.SecurityEvent) string {
	return event.Source + " " + getStringDetail(event, "website")
}

// learnSite remembers what the front page looks like, and that a site says no to
// pages that it does not have. Many sites with one program in the browser give
// out their front page for every address.
func (f *Fortress) learnSite(event *core.SecurityEvent, method, page string, status int) {
	if method != "" && method != "GET" {
		return
	}
	switch size := getIntDetail(event, "response_size"); {
	case status == 404 || status == 410:
		f.sites.Add(website(event)+" 404", struct{}{})
	case status == 200 && page == "/" && size > 0:
		f.sites.Add(website(event)+" /"+strconv.Itoa(size), struct{}{})
	}
}

// checkDebugPage reports such a page that answers a visitor. status is 0 when
// the record does not name it.
func (f *Fortress) checkDebugPage(event *core.SecurityEvent, method, path string, status int) {
	page := plainPath(path)
	if method == "HEAD" || method == "OPTIONS" || status != 0 && (status < 200 || status > 299) {
		return
	}
	var severity core.Severity
	what := ""
	switch {
	case secretPage.MatchString(page):
		severity, what = core.SeverityHigh, "Such a page shows settings, keys or memory of the program."
	case runnerPage.MatchString(page):
		severity, what = core.SeverityMedium, "Such a page shows how the program runs, and sometimes its settings."
	case manualPage.MatchString(page):
		severity, what = core.SeverityLow, "This is the manual of an API. Many are public on purpose."
	default:
		return
	}
	if f.signInOf(event, signInRule{}) == signInSent {
		return
	}
	size := getIntDetail(event, "response_size")
	if size > 0 && f.sites.Contains(website(event)+" /"+strconv.Itoa(size)) {
		return // the front page, which this site gives out for every address
	}
	if status == 0 || size == 0 || !f.sites.Contains(website(event)+" 404") {
		severity = min(severity, core.SeverityMedium) // it may be the front page
	}
	who := event.SourceIP
	if who == "" {
		who = getStringDetail(event, "client_host")
	}
	if at, err := netip.ParseAddr(who); err == nil && (at.Unmap().IsPrivate() || at.Unmap().IsLoopback() || at.Unmap().IsLinkLocalUnicast()) {
		if severity = core.SeverityLow; !secretPage.MatchString(page) {
			return // the own monitoring reads these
		}
	}
	f.misconfigured(event, severity, "Debug/Admin Endpoint Exposed [API8:2023]", normalizePath(page),
		fmt.Sprintf("%s %s answered %s without a sign-in that the record shows. %s Switch the page off, or let only your own network reach it. If it is meant to be public, add an exception for it.",
			method, truncateStr(page, 200), who, what))
}

// misconfigured reports a fault of the server once a day for each place. A busy
// page would otherwise repeat it with every answer.
func (f *Fortress) misconfigured(event *core.SecurityEvent, severity core.Severity, title, place, text string) {
	const kind = "security_misconfiguration"
	if !f.excepted(event, kind, severity) && f.toldAnswers.Add(website(event)+" "+title+" "+place+" "+severity.String(), "x") {
		f.raiseAlert(event, severity, title, text, kind)
	}
}
