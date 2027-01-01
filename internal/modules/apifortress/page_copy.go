package apifortress

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	pathpkg "path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// A copy of a sign-in page often still loads the pictures and styles from the
// real server. The browser of each victim then says on which page it is.

const (
	copyVisitors  = 3  // addresses that make a copy more than one person's experiment
	copyHostsADay = 20 // told after a single visitor; anybody can write a name into a request
)

// pageCopies holds the setting sign_in_page.
type pageCopies struct {
	hosts, files   []string
	first, several *core.ManyWatch

	mu      sync.Mutex
	since   time.Time
	singles int // sites told after one visitor since then
}

var hostPattern = regexp.MustCompile(`^(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$`)

func readPageCopies(settings map[string]any) (*pageCopies, error) {
	raw, set := settings["sign_in_page"]
	if !set {
		return nil, nil
	}
	fields, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("sign_in_page needs hosts and files")
	}
	p := &pageCopies{
		first:   core.NewManyWatch(1, 24*time.Hour, false),
		several: core.NewManyWatch(copyVisitors, 24*time.Hour, false),
	}
	for name, value := range fields {
		if name != "hosts" && name != "files" {
			return nil, fmt.Errorf("sign_in_page: %q is not known here; use hosts and files", core.PlainText(name, 60))
		}
		list, ok := value.([]any)
		if !ok || len(list) > 100 {
			return nil, fmt.Errorf("sign_in_page: %s must be a list of at most 100 entries", name)
		}
		for i, entry := range list {
			text, _ := entry.(string)
			if name == "hosts" {
				text = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(text), "."))
				if !hostPattern.MatchString(text) {
					return nil, fmt.Errorf("sign_in_page: hosts entry %d must be a name such as login.example.com or *.example.com", i+1)
				}
				p.hosts = append(p.hosts, text)
				continue
			}
			_, err := pathpkg.Match(text, "/")
			if err != nil || !strings.HasPrefix(text, "/") || strings.ContainsAny(text, "?#") || !strings.ContainsFunc(pathpkg.Base(text), func(r rune) bool { return r != '*' && r != '.' && r != '/' }) {
				return nil, fmt.Errorf("sign_in_page: files entry %d must be the path of a file such as /static/login.css or /static/login.*.css", i+1)
			}
			p.files = append(p.files, text)
		}
	}
	if len(p.hosts) == 0 || len(p.files) == 0 {
		return nil, errors.New("sign_in_page needs hosts and files")
	}
	return p, nil
}

// copyHost names the foreign site on which one of the files was shown, or "".
func (p *pageCopies) copyHost(path, referer string) string {
	path = plainPath(path)
	if referer == "" || !slices.ContainsFunc(p.files, func(file string) bool { ok, _ := pathpkg.Match(file, path); return ok }) {
		return ""
	}
	from, err := url.Parse(strings.TrimSpace(referer))
	if err != nil || from.Scheme != "http" && from.Scheme != "https" {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(from.Hostname(), "."))
	if address, err := netip.ParseAddr(host); err == nil {
		if address = address.Unmap(); address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() {
			return "" // a test of your own people
		}
	} else if len(host) > 253 || !strings.Contains(host, ".") || strings.Contains(host, "*") || !hostPattern.MatchString(host) {
		return ""
	}
	if host == "web.archive.org" {
		return ""
	}
	for _, own := range p.hosts {
		name, below := strings.CutPrefix(own, "*")
		if host == name || below && strings.HasSuffix(host, name) {
			return ""
		}
		// Google shows a translated page under a name made from yours.
		if shown, ok := strings.CutSuffix(host, ".translate.goog"); ok {
			name = strings.ReplaceAll(strings.ReplaceAll(name, "-", "--"), ".", "-")
			if shown == name || below && strings.HasSuffix(shown, name) {
				return ""
			}
		}
	}
	return host
}

func (f *Fortress) checkPageCopy(event *core.SecurityEvent) {
	if f.pageCopies == nil {
		return
	}
	referer := getStringDetail(event, "referer")
	if referer == "" {
		referer, _ = detailHeader(event, "referer")
	}
	path := getStringDetail(event, "path")
	host := f.pageCopies.copyHost(path, referer)
	if host == "" {
		return
	}
	visitor := core.AddressKey(event.SourceIP)
	if visitor == "" {
		visitor = "unknown"
	}
	severity, who := core.SeverityMedium, "One visitor has been there so far. It can also be the person who builds the copy, or somebody who wrote the name into a request by hand."
	if f.pageCopies.several.Add(host, visitor) {
		severity, who = core.SeverityHigh, fmt.Sprintf("Visitors from %d addresses were there within a day.", copyVisitors)
	} else if !f.pageCopies.first.Add(host, "x") || f.pageCopies.full() {
		return
	}
	// The visitor is the victim. Nothing may be done to this address or person.
	seen := event.WithNames("host", host)
	seen.Type, seen.SourceIP, seen.ObservationOnly = "web_page_copy", "", true
	from := "an unknown address"
	if event.SourceIP != "" {
		from = event.SourceIP
	}
	f.raiseAlert(seen, severity, "Copy Of Your Sign-in Page",
		fmt.Sprintf("A page on %s uses %s, a file of your sign-in page. Nobody else has a reason for that, so the page very likely copies yours to collect passwords. %s The latest visitor came from %s and may have typed a password there. MITRE ATT&CK T1566.002, T1598.003.", host, core.PlainText(plainPath(path), 200), who, from),
		"sign_in_page_copied")
}

// full counts one more site with a single visitor. It is true after too many of
// them, so that invented names cannot fill the alert list.
func (p *pageCopies) full() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); now.Sub(p.since) > 24*time.Hour {
		p.since, p.singles = now, 0
	}
	p.singles++
	return p.singles > copyHostsADay
}
