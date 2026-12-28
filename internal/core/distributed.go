package core

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Scope local correlation only. Reported labels grant no authority and
// must never be exposed as tenant credentials or used as action targets.
const invalidTenant = "\x00"

func eventTenant(e *SecurityEvent) string {
	if e.correlationTenant != "" {
		return e.correlationTenant
	}
	raw, present := e.Details["tenant_id"]
	if !present {
		return ""
	}
	label, ok := raw.(string)
	if !ok || len(label) > 128 || !specificLabel(label) {
		return invalidTenant
	}
	return label
}

func specificLabel(label string) bool {
	if len(label) == 0 || len(label) > 256 || !utf8.ValidString(label) || strings.TrimSpace(label) != label || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		return false
	}
	switch strings.ToLower(label) {
	case "unknown", "anonymous", "none", "null", "n/a", "-", "(unknown)":
		return false
	}
	return true
}

// Prefer one link so a report naming a principal, account and user cannot
// generate three identical advisories.
func distributedIdentity(a *Alert) entity {
	if a.correlationTenant != "" && a.correlationTenant != invalidTenant {
		for _, kind := range []string{"principal", "account", "user"} {
			for _, e := range a.entities {
				if e.kind == kind && specificLabel(e.value) {
					return e
				}
			}
		}
	}
	return entity{}
}

// Reuse the bounded window. This adds a single-module pattern that the
// multi-module chain rules cannot express. Called under the correlator lock.
func (tc *ThreatCorrelator) prepareDistributed(subject entity, w *sourceAlertWindow, current *Alert, now, cutoff time.Time) func() {
	const kindName = "distributed_finding"
	if len(w.alerts) < 3 || current.Severity < SeverityHigh || current.Timestamp.After(now) ||
		!specificLabel(current.Type) || !specificLabel(current.Module) {
		return nil
	}
	key := kindName + "\x00" + current.Module + "\x00" + current.Type
	if w.fired[key].After(cutoff) || len(w.fired) >= len(tc.chains)+len(w.receipts) {
		return nil
	}
	seen := map[netip.Addr]bool{}
	events := map[string]bool{}
	var related []string
	for _, a := range w.alerts {
		if a.Severity < SeverityHigh || a.Module != current.Module || a.Type != current.Type || a.Timestamp.After(now) || distributedIdentity(a) != subject {
			continue
		}
		ip, _ := a.Metadata["source_ip"].(string)
		addr, err := netip.ParseAddr(ip)
		addr = addr.Unmap()
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			continue
		}
		id, _ := a.Metadata["parent_event_id"].(string)
		if id == "" && len(a.EventIDs) == 1 {
			id = a.EventIDs[0]
		}
		if id == "" || events[id] || seen[addr] {
			continue
		}
		events[id] = true
		seen[addr] = true
		if len(a.ID) == 36 && uuid.Validate(a.ID) == nil {
			related = append(related, a.ID)
		}
	}
	count := len(seen)
	if count < 3 {
		return nil
	}
	w.fired[key] = now
	module, kind := current.Module, subject.kind
	minutes := int(tc.windowDuration.Minutes())
	return func() {
		report := NewSecurityEvent("threat_correlator", kindName, SeverityMedium,
			fmt.Sprintf("The same high-severity finding involved one reported %s and %d distinct addresses within %d minutes. Check shared networks, travel and identity attribution before acting.", kind, count, minutes))
		report.ObservationOnly = true
		report.Details["linked_by"] = kind
		report.Details["source_count"] = count
		report.Details["modules"] = []string{module}
		a := NewAlert(report, "Repeated finding across multiple addresses", report.Summary)
		a.Metadata["linked_by"] = kind
		a.Metadata["source_count"] = count
		if len(related) > 0 {
			a.Metadata["related_alert_ids"] = related
		}
		a.Metadata["modules"] = []string{module}
		a.Mitigations = []string{"Review the original findings and confirm the reported identity. The addresses may represent unrelated people."}
		tc.distributed.Add(1)
		if tc.bus != nil {
			_ = tc.bus.PublishEvent(report)
		}
		if tc.pipeline != nil {
			tc.pipeline.Process(a)
		}
	}
}
