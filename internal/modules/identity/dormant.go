package identity

import (
	"fmt"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// An account that nobody used for months is what attackers like: its owner does
// not notice. This tells the first use after such a time.

const (
	defaultDormantDays = 90
	maxDormantDays     = 3650
	maxSourceGaps      = 20
	maxSources         = 2000
	// A source without any report for longer than this was not read, or the
	// company was closed. What happened in that time is unknown.
	sourceQuiet = 7 * 24 * time.Hour
	day         = 24 * time.Hour
)

// accountSource remembers when a source sent nothing, so that a log that was
// not read does not make every account look unused.
type accountSource struct {
	Scope string      `json:"scope"`
	Last  time.Time   `json:"last"`
	Gaps  []sourceGap `json:"gaps,omitempty"`
}

type sourceGap struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

func dormantDays(block map[string]interface{}) (time.Duration, error) {
	raw, set := block["dormant_days"]
	if !set {
		return defaultDormantDays * day, nil
	}
	days, ok := raw.(int)
	if !ok || days < 0 || days > maxDormantDays {
		return 0, fmt.Errorf("account_lifecycle.dormant_days must be a whole number from 0 (off) to %d", maxDormantDays)
	}
	return time.Duration(days) * day, nil
}

// heard notes that the source is being read.
func (l *accountLifecycle) heard(scope string, at time.Time) *accountSource {
	s := l.sources[scope]
	if s == nil {
		if len(l.sources) >= maxSources {
			return nil
		}
		s = &accountSource{Scope: scope, Last: at}
		l.sources[scope] = s
		l.stale = true
	}
	switch quiet := at.Sub(s.Last); {
	case quiet > sourceQuiet:
		s.Gaps = append(s.Gaps, sourceGap{s.Last, at})
		s.Gaps = s.Gaps[max(0, len(s.Gaps)-maxSourceGaps):]
		fallthrough
	case quiet >= day:
		s.Last, l.stale = at, true
	}
	return s
}

// unread returns how much of the time since then the source sent nothing.
func (s *accountSource) unread(since, until time.Time) (total time.Duration) {
	if s == nil {
		return until.Sub(since)
	}
	for _, gap := range s.Gaps {
		from, to := gap.From, gap.To
		if from.Before(since) {
			from = since
		}
		if to.After(until) {
			to = until
		}
		total += max(0, to.Sub(from))
	}
	return total
}

// used notes a sign-in and reports the first one after a long time.
func (l *accountLifecycle) used(account *lifecycleAccount, source *accountSource, event *core.SecurityEvent, at time.Time) *lifecycleFinding {
	before := account.LastUse
	if before.IsZero() {
		before = account.LastSeen // written by an older version
	}
	idle := at.Sub(before)
	if account.LastUse.IsZero() || idle >= day {
		account.LastUse, l.stale = at, true
	}
	if l.dormant == 0 || idle < l.dormant || sessionEnds(event) {
		return nil
	}
	name := account.Name
	if name == "" {
		name = account.ID
	}
	severity, who := core.SeverityMedium, "Account"
	switch {
	case account.Admin || l.admins[strings.ToLower(account.Name)] || l.admins[strings.ToLower(account.ID)]:
		severity, who = core.SeverityHigh, "Administrator account"
	case core.ServiceAccount(event, account.Name):
		severity, who = core.SeverityHigh, "Service account"
	}
	text := fmt.Sprintf("%s %q was used after %d days without a sign-in (last seen on %s). Nobody watches such an account, which makes it a good target. Ask its owner, and close it if it is not needed. MITRE ATT&CK T1078.",
		who, name, int(idle/day), before.Format(time.DateOnly))
	if unread := source.unread(before, at); idle-unread < l.dormant {
		severity = core.SeverityLow
		text = fmt.Sprintf("%s %q was used, and the last sign-in that 1-SEC saw was %d days before. For %d of these days the source sent nothing, so it is not known whether the account was used in that time.",
			who, name, int(idle/day), int(unread/day))
	}
	return &lifecycleFinding{severity, "Unused Account Is Used Again", text, "dormant_account_active", []string{account.Name, account.ID}}
}

// sessionEnds is no sign of a person at work.
func sessionEnds(event *core.SecurityEvent) bool {
	if event.Type != "session_activity" {
		return false
	}
	action := strings.ToLower(getStringDetail(event, "action"))
	for _, word := range []string{"clos", "end", "expire", "timeout", "logout", "revoke", "clear"} {
		if strings.Contains(action, word) {
			return true
		}
	}
	return getStringDetail(event, core.LogKind) == "auth" // auth.log tells only the end
}
