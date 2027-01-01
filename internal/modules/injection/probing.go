package injection

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	probeWindow         = 30 * time.Second
	defaultMissing      = 30
	refusedWindow       = time.Minute
	defaultRefusedLogin = 20
)

var (
	// A page with lost pictures asks for many of them at once.
	pagePart = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|css|m?js|map|woff2?|ttf|otf|eot|mp[34]|webm|ogg|m4[av]|wasm|ts|m3u8|vtt|webmanifest)$`)
	// Programs with an old key ask for a new token all day, so /token is not here.
	signInPage = regexp.MustCompile(`(?i)/(?:wp-login\.php|xmlrpc\.php|(?:user[_-]?)?(?:log[_-]?in|sign[_-]?in|log[_-]?on|authenticate)(?:\.(?:php|aspx?|jsp|do|html?|cgi))?|auth|sessions?)/?$`)
	// How these programs name themselves when nobody changes it.
	scannerName = regexp.MustCompile(`(?i)(?:^|[^a-z])(sqlmap|nikto|nuclei|gobuster|dirbuster|feroxbuster|wpscan|acunetix|nessus|openvas|masscan|zgrab|wfuzz|fuzz faster u fool|ffuf|arachni|w3af|whatweb|joomscan|netsparker|invicti|jaeles|dirsearch|commix|xsstrike|nmap scripting engine)(?:[^a-z]|$)`)
)

// probeWatch counts per address. Everything here only raises alerts.
type probeWatch struct {
	missingLimit, refusedLimit     int
	missing, refused, named, twice *core.ManyWatch
	number                         atomic.Uint64
}

func newProbeWatch(settings map[string]any) (*probeWatch, error) {
	w := &probeWatch{missingLimit: defaultMissing, refusedLimit: defaultRefusedLogin}
	for key, limit := range map[string]*int{"probe_missing_pages": &w.missingLimit, "probe_refused_signins": &w.refusedLimit} {
		if _, set := settings[key]; !set {
			continue
		}
		n, ok := core.PositiveSetting(settings, key)
		if !ok || n != float64(int(n)) || n < 5 || n > 10000 {
			return nil, fmt.Errorf("%s must be a whole number from 5 to 10000", key)
		}
		*limit = int(n)
	}
	w.missing = core.NewManyWatch(w.missingLimit, probeWindow, false)
	w.refused = core.NewManyWatch(w.refusedLimit, refusedWindow, false)
	w.named = core.NewManyWatch(1, time.Hour, false)
	w.twice = core.NewManyWatch(1, time.Hour, false)
	return w, nil
}

// checkProbing looks for somebody who tries many names of pages or passwords.
func (s *Shield) checkProbing(event *core.SecurityEvent) {
	from, err := netip.ParseAddr(event.SourceIP)
	if err != nil || from.IsLoopback() { // nobody, or everybody behind a local proxy
		return
	}
	w, who := s.probes, core.AddressKey(event.SourceIP)
	page := core.DetailText(event, "path")
	if plain, ok := core.PlainWebPath(page); ok {
		page = plain
	}
	page = page[:min(len(page), 300)]
	tool := ""
	if m := scannerName.FindStringSubmatch(event.UserAgent[:min(len(event.UserAgent), 1000)]); m != nil {
		tool = m[1]
	}

	kind, title, text := "", "", ""
	switch status := core.DetailInt(event, "status_code"); {
	case (status == 404 || status == 410) && !pagePart.MatchString(page) && w.missing.Add(who, page):
		kind, title = "web_probing", "Somebody Looks For Pages That Are Not There"
		text = fmt.Sprintf("%s asked for %d different pages that do not exist within %d seconds, the last one %s. That is how programs search for forgotten files and admin pages. Look at which of its other requests were answered.",
			event.SourceIP, w.missingLimit, int(probeWindow.Seconds()), strconv.Quote(core.PlainText(page, 120)))
	case (status == 401 || status == 403) && core.DetailText(event, "method") == "POST" && signInPage.MatchString(page) &&
		w.refused.Add(who, strconv.FormatUint(w.number.Add(1), 10)):
		kind, title = "signin_refusals", "Many Sign-ins Refused For One Address"
		text = fmt.Sprintf("%s was refused %d times within a minute on %s. Somebody may be trying passwords, or a program uses an old one. The web log does not name the accounts.",
			event.SourceIP, w.refusedLimit, strconv.Quote(core.PlainText(page, 120)))
	case tool != "" && w.named.Add(who, "x"):
		s.raiseProbing(event, core.SeverityLow, "web_probing", "A Test Program For Websites Names Itself",
			fmt.Sprintf("%s calls itself %s. Anybody can write that name, and your own team may be testing. Nothing else was noticed yet.", event.SourceIP, tool))
		return
	}
	if kind == "" || !w.twice.Add(kind+" "+who, "x") {
		return
	}
	severity := core.SeverityMedium
	switch {
	case core.OwnTestRun(event):
		severity = core.SeverityLow
	case tool != "":
		severity = core.SeverityHigh
		text += " It names itself " + tool + ", a program that tests websites."
	case from.Unmap().IsPrivate():
		severity = core.SeverityLow
		text += " The address is inside your network. If it is your proxy, let the web server log the real address of the visitor."
	}
	s.raiseProbing(event, severity, kind, title, text)
}

func (s *Shield) raiseProbing(event *core.SecurityEvent, severity core.Severity, kind, title, text string) {
	found := core.NewDerivedEvent(event, ModuleName, kind, severity, text)
	found.SourceIP = event.SourceIP
	found.Details["original_event_id"] = event.ID
	if s.bus != nil {
		_ = s.bus.PublishEvent(found)
	}
	if s.pipeline != nil {
		alert := core.NewAlert(found, title, text)
		alert.Mitigations = ownAdvice[kind]
		s.pipeline.Process(alert)
	}
}
