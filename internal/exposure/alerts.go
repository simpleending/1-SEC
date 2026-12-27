package exposure

import (
	"fmt"
	"strings"
	"time"
)

// AlertNotice describes a material change to a finding or one stale source.
// A source gets one notice per continuous period of stale evidence.
type AlertNotice struct {
	Key            string
	Fingerprint    string
	evidenceTime   time.Time
	Kind           string // update_available, known_exploited, no_fix, support_ended, version_unknown, evidence_stale, review_required
	Severity       string
	Title          string
	Description    string
	AssetID        string
	AssetName      string
	AssetKind      string
	AssetGroup     string
	DeviceClass    string
	Component      string
	Version        string
	Advisory       string
	Status         string
	FixState       string
	FixedVersion   string
	KnownExploited bool
	Advice         Remediation
}

// Receipt returns opaque identifiers. Keep raw inventory keys out of the alert log.
func (n AlertNotice) Receipt() (string, string) {
	state := n.Fingerprint
	// A later report can expire while the program is stopped. Identify its
	// episode on disk, while keeping the in-memory stale flag stable.
	if !n.evidenceTime.IsZero() {
		state += "|" + n.evidenceTime.UTC().Format(time.RFC3339Nano)
	}
	return digest(n.Key), digest(state)
}

// RestoreNotifications must be called before Run. Only the latest saved
// material state for each key can suppress a duplicate on initial delivery.
func (m *Manager) RestoreNotifications(latest map[string]string) {
	m.alertMu.Lock()
	defer m.alertMu.Unlock()
	if m.alerted == nil {
		m.restored = latest
	}
}

// EmitAlerts inspects the current exposure state and delivers deduplicated
// AlertNotices through Options.OnAlert for every new or materially changed
// open finding. Returns the number of alerts emitted.
func (m *Manager) EmitAlerts() int {
	if m == nil || m.opts.OnAlert == nil {
		return 0
	}
	m.alertMu.Lock()
	s := m.current.Load()
	if s == nil {
		m.alertMu.Unlock()
		return 0
	}
	now := m.opts.Now().UTC()
	var pending []AlertNotice
	// Replace the entire active set. Closed, expired and suppressed entries
	// cannot suppress a later episode. Use a single snapshot and clock.
	next := make(map[string]string, len(m.alerted))
	add := func(n AlertNotice) {
		if _, exists := next[n.Key]; exists {
			return
		}
		next[n.Key] = n.Fingerprint
		if m.alerted[n.Key] == n.Fingerprint {
			return
		}
		if len(m.restored) > 0 {
			id, fp := n.Receipt()
			if m.restored[id] == fp {
				return
			}
		}
		pending = append(pending, n)
	}
	// Derive freshness directly from reports. Summary only returns a bounded
	// first page of assets. One late report makes the whole asset stale.
	stale := make(map[string]time.Time)
	for _, r := range s.reports {
		oldest, seen := stale[r.Asset]
		if m.reportStale(r, now) && (!seen || r.ObservedAt.Before(oldest)) {
			stale[r.Asset] = r.ObservedAt
		}
	}
	for _, a := range m.cfg.Assets {
		since, late := stale[a.ID]
		if !late {
			continue
		}
		add(AlertNotice{Key: "\x00asset:" + a.ID, Fingerprint: "stale", evidenceTime: since, Kind: "evidence_stale", Severity: "low", Status: StatusStale,
			Title: "Stale Exposure Inventory: " + a.ID, Description: "Inventory is out of date. Review the last report for " + a.ID + ".",
			AssetID: a.ID, AssetName: a.Name, AssetKind: a.Kind, AssetGroup: a.Group, DeviceClass: a.DeviceClass})
	}
	for _, f := range m.cfg.Feeds {
		if st, ok := s.feeds[f.Name]; ok && m.feedStale(st, now) {
			add(AlertNotice{Key: "\x00feed:" + f.Name, Fingerprint: "stale", evidenceTime: st.GeneratedAt, Kind: "advisory_stale", Severity: "low", Status: StatusStale,
				Title: "Stale advisory feed: " + f.Name, Description: "The advisory snapshot for " + f.Name + " is out of date."})
		}
	}
	for _, w := range s.rows {
		if !open(w.status) || m.reportStale(w.report, now) {
			continue
		}
		f := m.finding(s, w, now)
		if f.Decision == nil {
			notice := buildAlertNotice(f, w.key, f.DeviceClass)
			if f.ExpiredDecision {
				notice.Fingerprint += "|expired:" + s.decisions[w.key].ExpiresAt.UTC().String()
			}
			add(notice)
		}
	}
	m.restored = nil
	m.alerted = next
	m.alertMu.Unlock()

	for _, n := range pending {
		m.opts.OnAlert(n)
	}
	return len(pending)
}

func buildAlertNotice(f Finding, key, deviceClass string) AlertNotice {
	advice := RemediationFor(f, deviceClass)
	kind, title, severity := classifyExposureAlert(f)

	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s %s) matched %s with status %s.",
		f.Asset, f.Component.Name, orDefault(f.Component.Version, "version unknown"), f.Advisory, strings.ReplaceAll(f.Status, "_", " "))
	if f.KnownExploited {
		b.WriteString(" Marked as known exploited in imported advisory catalog.")
	}
	if f.AdvisoryStale {
		b.WriteString(" Advisory data is stale.")
	}
	b.WriteString(" Next step: ")
	b.WriteString(advice.Summary)

	fp := fmt.Sprintf("%s|%s|%s|%t|%s|%s|%s|%s",
		f.Status, kind, severity, f.KnownExploited, f.FixState, f.FixedVersion, f.Mitigation, deviceClass)

	return AlertNotice{
		Key:            key,
		Fingerprint:    digest(fp, f.Component.Version, f.Component.SourceVersion),
		Kind:           kind,
		Severity:       severity,
		Title:          title,
		Description:    b.String(),
		AssetID:        f.Asset,
		AssetName:      f.AssetName,
		AssetKind:      f.AssetKind,
		AssetGroup:     f.Group,
		DeviceClass:    deviceClass,
		Component:      f.Component.Name,
		Version:        f.Component.Version,
		Advisory:       f.Advisory,
		Status:         f.Status,
		FixState:       f.FixState,
		FixedVersion:   f.FixedVersion,
		KnownExploited: f.KnownExploited,
		Advice:         advice,
	}
}

func classifyExposureAlert(f Finding) (kind, title, severity string) {
	sev := f.Severity
	if sev == "" || sev == "unknown" || sev == "none" {
		sev = "medium"
	}
	if f.KnownExploited && (f.Status == StatusAffected || f.Status == StatusNoFix || f.Status == StatusUnsupported) {
		if severityRank[sev] < severityRank["high"] {
			sev = "high"
		}
		return "known_exploited", fmt.Sprintf("Known Exploited Exposure: %s on %s", f.Advisory, f.Asset), sev
	}
	switch f.Status {
	case StatusAffected:
		if f.FixedVersion != "" || f.FixState == FixVersion {
			return "update_available", fmt.Sprintf("Update Available: %s on %s", f.Component.Name, f.Asset), sev
		}
		if f.FixState == FixNone {
			return "no_fix", fmt.Sprintf("Exposed With No Fix: %s on %s", f.Component.Name, f.Asset), sev
		}
		return "update_available", fmt.Sprintf("Exposure Affected: %s on %s", f.Component.Name, f.Asset), sev
	case StatusNoFix:
		return "no_fix", fmt.Sprintf("Exposed With No Fix: %s on %s", f.Component.Name, f.Asset), sev
	case StatusUnsupported:
		return "support_ended", fmt.Sprintf("Support Ended: %s on %s", f.Component.Name, f.Asset), sev
	case StatusUnknown:
		return "version_unknown", fmt.Sprintf("Version Unknown (Not Safe): %s on %s", f.Component.Name, f.Asset), "medium"
	case StatusStale:
		return "evidence_stale", fmt.Sprintf("Stale Exposure Inventory: %s", f.Asset), "low"
	default:
		return "review_required", fmt.Sprintf("Exposure Review Required: %s on %s", f.Advisory, f.Asset), sev
	}
}
