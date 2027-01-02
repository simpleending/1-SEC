package deepfake

// Looks once a day at the own mail domains: whether somebody registered a
// look-alike name that can receive mail, and whether an own record that keeps
// forgers out became weaker. The first look only learns.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/maildomain"
)

const (
	maxWatchedDomains = 5
	domainLookEvery   = 24 * time.Hour
	domainLookWait    = 2 * time.Minute // after the start, and before a second look that confirms a loss
	domainLookTime    = 20 * time.Minute
	maxDomainFile     = 4 << 20
)

// watchedDomain is what was known at the last look.
type watchedDomain struct {
	Looked time.Time `json:"looked"`
	// Strength is how well each record protected. See maildomain.Strengths.
	Strength map[string]int `json:"strength"`
	// Free names had no mail server. Only such a name can be new: one that DNS
	// never answered for may be old.
	Free []string `json:"free"`
}

type domainWatch struct {
	names []string
	file  string // empty: in memory only
	dns   maildomain.Resolver
	known map[string]*watchedDomain
	tried map[string]time.Time // the last look that was begun
	limit time.Duration        // for one look
}

// due is true a day after the last look, also when that one came to no end.
func (w *domainWatch) due(name string, now time.Time) bool {
	last := w.tried[name]
	if k := w.known[name]; k != nil && k.Looked.After(last) {
		last = k.Looked
	}
	return now.Sub(last).Abs() >= domainLookEvery
}

// unfinished writes down why a look gave no result.
func (s *Shield) unfinished(ctx context.Context, name string) {
	if ctx.Err() == nil { // the engine is not stopping
		s.logger.Warn().Str("domain", name).Dur("limit", s.domains.limit).Msg("the look at this mail domain took too long, because the DNS server answers slowly; nothing was compared, and the next try is in a day")
	}
}

func newDomainWatch(names []string, dataDir string) (*domainWatch, error) {
	w := &domainWatch{names: names, dns: net.DefaultResolver, known: map[string]*watchedDomain{}, tried: map[string]time.Time{}, limit: domainLookTime}
	if info, err := os.Stat(dataDir); dataDir == "" || err != nil || !info.IsDir() {
		return w, nil // as in a test
	}
	dir := filepath.Join(dataDir, "mail")
	if err := errors.Join(os.MkdirAll(dir, 0o700), core.RestrictPrivatePath(dir, true)); err != nil {
		return nil, fmt.Errorf("mail.watch_domains: %w", err)
	}
	w.file = filepath.Join(dir, "watched-domains.json")
	info, err := os.Stat(w.file)
	if errors.Is(err, fs.ErrNotExist) {
		return w, nil
	}
	if err == nil && info.Size() > maxDomainFile {
		err = errors.New("it is too large")
	}
	var data []byte
	if err == nil {
		data, err = os.ReadFile(w.file) // #nosec G304 -- a fixed name in the data folder
	}
	if err == nil {
		err = json.Unmarshal(data, &w.known)
	}
	if err != nil || w.known == nil { // a look is cheap, so start anew
		w.known = map[string]*watchedDomain{}
	}
	return w, nil
}

func (w *domainWatch) save() error {
	if w.file == "" {
		return nil
	}
	data, err := json.Marshal(w.known)
	if err != nil {
		return err
	}
	return core.WritePrivateFile(w.file, data)
}

func (s *Shield) watchDomains(ctx context.Context) {
	wait := domainLookWait
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		for _, name := range s.domains.names {
			if s.domains.due(name, time.Now()) {
				s.lookAtDomain(ctx, name, domainLookWait)
			}
		}
		wait = time.Hour
	}
}

// lookAtDomain makes one look and tells what changed.
func (s *Shield) lookAtDomain(parent context.Context, name string, confirm time.Duration) {
	w := s.domains
	w.tried[name] = time.Now()
	ctx, cancel := context.WithTimeout(parent, w.limit)
	defer cancel()
	options := maildomain.Options{Allow: slices.Concat(s.mail.own, s.domainCheck.trustedDomains, w.names), Slow: true}
	report := maildomain.Check(ctx, w.dns, name, options)
	if ctx.Err() != nil {
		s.unfinished(parent, name)
		return // half a look says nothing
	}
	now := time.Now()
	strength, before := report.Strengths(), w.known[name]
	if before == nil {
		w.known[name] = &watchedDomain{now, strength, report.Free}
		if err := w.save(); err != nil {
			s.logger.Warn().Err(err).Msg("the look at the mail domain could not be saved")
		}
		s.logger.Info().Str("domain", name).Int("look_alikes_with_mail", len(report.LookAlikes)).Msg("first look at this mail domain; changes are reported from now on")
		return
	}

	if len(weaker(before.Strength, strength)) > 0 {
		// A record can be away for a moment while somebody changes it.
		select {
		case <-parent.Done():
			return
		case <-time.After(confirm):
		}
		ctx, cancel := context.WithTimeout(parent, w.limit)
		defer cancel()
		options.SkipLookAlikes = true
		again := maildomain.Check(ctx, w.dns, name, options)
		if ctx.Err() != nil {
			s.unfinished(parent, name)
			return
		}
		strength = again.Strengths()
		if lost := weaker(before.Strength, strength); len(lost) > 0 {
			s.tellWeaker(name, lost, strength, again)
		}
	}

	var fresh, names []string
	for _, n := range report.LookAlikes {
		if slices.Contains(before.Free, n.Name) {
			names = append(names, n.Name)
			fresh = append(fresh, fmt.Sprintf("%s (%s, mail goes to %s)", n.Name, n.How, n.MailServer))
		}
	}
	if len(fresh) > 0 {
		s.tellNewNames(name, fresh, names)
	}

	// A name without an answer today stays as it was known.
	taken := map[string]bool{}
	for _, n := range report.LookAlikes {
		taken[n.Name] = true
	}
	free := slices.Concat(before.Free, report.Free)
	slices.Sort(free)
	free = slices.DeleteFunc(slices.Compact(free), func(n string) bool { return taken[n] })
	for about, level := range before.Strength {
		if _, answered := strength[about]; !answered {
			strength[about] = level
		}
	}
	w.known[name] = &watchedDomain{now, strength, free}
	if err := w.save(); err != nil {
		s.logger.Warn().Err(err).Msg("the look at the mail domain could not be saved")
	}
}

// weaker lists the records that protect less than before.
func weaker(before, now map[string]int) (lost []string) {
	for _, about := range []string{"DMARC", "SPF", "MTA-STS"} {
		level, answered := now[about]
		if was, known := before[about]; answered && known && level < was {
			lost = append(lost, about)
		}
	}
	return lost
}

func (s *Shield) tellWeaker(name string, lost []string, strength map[string]int, report *maildomain.Report) {
	severity := core.SeverityMedium
	if slices.ContainsFunc(lost, func(about string) bool { return about != "MTA-STS" && strength[about] < 2 }) {
		severity = core.SeverityHigh // forged mail in this name gets through now
	}
	var texts []string
	for _, f := range report.Findings {
		if slices.Contains(lost, f.About) {
			texts = append(texts, f.About+": "+f.Text)
		}
	}
	event := core.NewSecurityEvent(ModuleName, "mail_record_weaker", severity, "a mail record protects less than before")
	event.Details["domain"] = name
	event.ObservationOnly = true
	s.raiseAlert(event, severity, "A Mail Record Of Your Domain Became Weaker",
		fmt.Sprintf("The %s record of %q protects less than at the last look. Now: %s. If nobody of you changed it, somebody may have access to your DNS. Look at all records there. 1-SEC asked twice. MITRE ATT&CK T1584.002, T1684.002.",
			strings.Join(lost, " and "), name, core.PlainText(strings.Join(texts, "; "), 600)), "mail_record_weaker")
}

func (s *Shield) tellNewNames(name string, fresh, names []string) {
	shown, more := fresh[:min(len(fresh), 10)], ""
	if len(fresh) > len(shown) {
		more = fmt.Sprintf(" and %d more", len(fresh)-len(shown))
	}
	event := core.NewSecurityEvent(ModuleName, "look_alike_registered", core.SeverityMedium, "a name that looks like an own one can receive mail now")
	event.Details["domain"] = name
	event.ObservationOnly = true
	s.raiseAlert(event.WithNames("host", names...), core.SeverityMedium, "New Look-alike Of Your Domain",
		fmt.Sprintf("Since the last look, %d name(s) that look like %q can receive mail: %s%s. Fraud often starts like this, but the owner can also be honest. Warn the people who pay invoices. If a name is yours, add it to trusted_domains. MITRE ATT&CK T1583.001.",
			len(fresh), name, strings.Join(shown, ", "), more), "look_alike_registered")
}
