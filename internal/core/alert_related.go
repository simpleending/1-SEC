package core

import (
	"slices"
	"strings"
	"time"
)

// AlertSubject is a user, an address or a program that an alert is about.
type AlertSubject struct {
	Kind  string // user, address or program
	Value string
	host  string // the same name on two computers can be two things
}

var (
	subjectUsers    = []string{"user_id", "username", "user", "account_id", "actor_account"}
	subjectPrograms = []string{"process_name", "executable_path", "executed_path"}
	subjectHosts    = []string{"host_id", "process_host", "hostname"}
)

// Subjects lists what links this alert to others. A session is left out: its
// value can act as a credential.
func (a *Alert) Subjects() []AlertSubject {
	get := func(key string) string {
		value, _ := a.Metadata[key].(string)
		if value = strings.TrimSpace(value); len(value) > 256 {
			return ""
		}
		return value
	}
	host := ""
	for _, key := range subjectHosts {
		if host = get(key); host != "" {
			break
		}
	}
	var out []AlertSubject
	add := func(kind, value, host string) {
		if s := (AlertSubject{kind, value, host}); value != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add("address", get("source_ip"), "")
	for _, e := range a.entities {
		switch e.kind {
		case "user", "account", "principal":
			add("user", e.value, "")
		case "host_user":
			host, user, _ := strings.Cut(e.value, "\x00")
			add("user", user, host)
		}
	}
	for _, key := range subjectUsers {
		on := host
		if strings.HasSuffix(key, "_id") {
			on = ""
		}
		add("user", get(key), on)
	}
	for _, key := range subjectPrograms {
		add("program", get(key), host)
	}
	return out
}

// RelatedAlert is an alert with the reason why it belongs to another one.
type RelatedAlert struct {
	*Alert
	Link string // address, user, program or chain
}

// RelatedAlerts returns what the list holds around one alert, newest first: the
// attack chains that it is part of, or the parts when it is a chain itself, and
// the alerts of the time before it about the same address, user or program.
func (p *AlertPipeline) RelatedAlerts(alert *Alert, before time.Duration) (chain, earlier []RelatedAlert) {
	p.mu.RLock()
	all := slices.Clone(p.alerts)
	p.mu.RUnlock()

	subjects := alert.Subjects()
	for _, other := range slices.Backward(all) {
		if other.ID == alert.ID {
			continue
		}
		if chainHolds(other, alert) || chainHolds(alert, other) {
			chain = append(chain, RelatedAlert{other, "chain"})
			continue
		}
		if alert.correlationTenant != other.correlationTenant || alert.correlationTenant == invalidTenant {
			continue // the same name in two organisations is two people
		}
		if age := alert.Timestamp.Sub(other.Timestamp); age < 0 || age > before {
			continue
		}
		theirs := other.Subjects()
		for _, s := range subjects {
			if slices.Contains(theirs, s) {
				earlier = append(earlier, RelatedAlert{other, s.Kind})
				break
			}
		}
	}
	return chain, earlier
}

// chainHolds reports whether chain is an attack chain that was built from part.
func chainHolds(chain, part *Alert) bool {
	return chain.Module == "threat_correlator" && (slices.Contains(relatedIDs(chain), part.ID) ||
		slices.ContainsFunc(part.EventIDs, func(id string) bool { return slices.Contains(chain.EventIDs, id) }))
}

// relatedIDs reads a list that is []string when it is new and []any after a
// restart.
func relatedIDs(a *Alert) []string {
	switch list := a.Metadata["related_alert_ids"].(type) {
	case []string:
		return list
	case []any:
		var ids []string
		for _, one := range list {
			if id, ok := one.(string); ok {
				ids = append(ids, id)
			}
		}
		return ids
	}
	return nil
}
