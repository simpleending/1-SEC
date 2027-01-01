package core

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Scope local correlation only. Reported labels grant no authority and
// must never be exposed as tenant credentials or used as action targets.
const (
	invalidTenant    = "\x00"
	distributedTitle = "Repeated finding across multiple addresses"
)

func eventTenant(e *SecurityEvent) string {
	if e.correlationTenant != "" {
		return e.correlationTenant
	}
	raw := tenantLabel(e)
	if raw == nil || raw == "" {
		return ""
	}
	label, ok := raw.(string)
	if !ok || len(label) > 128 || !specificLabel(label) {
		return invalidTenant
	}
	return label
}

// tenantLabel is the reported tenant as text. Many systems number theirs.
func tenantLabel(e *SecurityEvent) any {
	if n, ok := e.Details["tenant_id"].(float64); ok {
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	return e.Details["tenant_id"]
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
	rows := make([]distributedPair, 0, len(w.receipts))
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
		if id != "" {
			rows = append(rows, distributedPair{address: addr, parent: id, alertID: a.ID})
		}
	}
	count, related := independentFindings(rows)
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
		a := NewAlert(report, distributedTitle, report.Summary)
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

type distributedPair struct {
	address         netip.Addr
	parent, alertID string
}

// Each address and each parent may support at most one finding. Keep
// the first available pairs, then try to place any unmatched addresses
// by moving earlier choices to other parents (an augmenting path).
// There are at most 32 rows, the size of the existing source window.
func independentFindings(rows []distributedPair) (int, []string) {
	owner := make(map[string]int) // parent event -> selected row
	visited := make(map[netip.Addr]int)
	var alternative bool
	for i, r := range rows {
		if _, taken := owner[r.parent]; taken {
			continue
		}
		if visited[r.address] != 0 {
			alternative = true
			continue
		}
		owner[r.parent] = i
		visited[r.address] = -1
	}

	// If every parent is already paired, reassignment cannot increase
	// the count. Repeated copies of the same event are common.
	if alternative {
		extendPairs(rows, owner, visited)
	}

	// Report references in receipt order, never in map iteration order.
	var related []string
	if len(owner) >= 3 {
		for i, r := range rows {
			if chosen, ok := owner[r.parent]; ok && chosen == i && len(r.alertID) == 36 && uuid.Validate(r.alertID) == nil {
				related = append(related, r.alertID)
			}
		}
	}
	return len(owner), related
}

func extendPairs(rows []distributedPair, owner map[string]int, visited map[netip.Addr]int) {
	// A different positive pass number for each search prevents cycles
	// without discarding the set of addresses already considered.
	var place func(netip.Addr, int) bool
	place = func(addr netip.Addr, pass int) bool {
		if visited[addr] == pass {
			return false
		}
		visited[addr] = pass
		for i, r := range rows {
			if r.address != addr {
				continue
			}
			prev, taken := owner[r.parent]
			if !taken || place(rows[prev].address, pass) {
				owner[r.parent] = i
				return true
			}
		}
		return false
	}
	for i, r := range rows {
		if visited[r.address] == 0 {
			place(r.address, i+1)
		}
	}
}
