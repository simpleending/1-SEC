package core

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestRelatedAlerts(t *testing.T) {
	p := NewAlertPipeline(zerolog.Nop(), 100)
	now := time.Now().UTC()
	add := func(name string, age time.Duration, details map[string]any, ip string) *Alert {
		e := NewSecurityEvent("auth_fortress", name, SeverityHigh, name)
		e.SourceIP = ip
		for k, v := range details {
			e.Details[k] = v
		}
		a := NewAlert(e, name, "")
		a.Timestamp = now.Add(-age)
		p.Process(a)
		return a
	}
	add("same address", 2*time.Hour, nil, "192.0.2.7")
	add("same user", time.Hour, map[string]any{"user_id": "u-1"}, "198.51.100.1")
	add("too old", 200*time.Hour, map[string]any{"user_id": "u-1"}, "192.0.2.7")
	add("other tenant", time.Hour, map[string]any{"user_id": "u-1", "tenant_id": "b"}, "")
	add("somebody else", time.Hour, map[string]any{"user_id": "u-2"}, "198.51.100.2")
	add("other computer", time.Hour, map[string]any{"username": "kim", "host_id": "b"}, "")
	add("same computer", time.Hour, map[string]any{"username": "kim", "host_id": "a"}, "")
	target := add("target", 0, map[string]any{"user_id": "u-1", "username": "kim", "host_id": "a"}, "192.0.2.7")
	add("later", -time.Minute, nil, "192.0.2.7")

	part := NewSecurityEvent("threat_correlator", "correlated", SeverityCritical, "chain")
	part.Details["tenant_id"] = nil
	chain := NewAlert(part, "chain", "")
	chain.EventIDs = append([]string{"x"}, target.EventIDs...)
	p.Process(chain)

	found := func(list []RelatedAlert) (out []string) {
		for _, r := range list {
			out = append(out, r.Title+" by "+r.Link)
		}
		return out
	}
	chains, earlier := p.RelatedAlerts(target, 168*time.Hour)
	if got := fmt.Sprint(found(chains)); got != "[chain by chain]" {
		t.Error("chain:", got)
	}
	if got := fmt.Sprint(found(earlier)); got != "[same computer by user same user by user same address by address]" {
		t.Error("earlier:", got)
	}
	// From the chain, its parts are found.
	if chains, _ := p.RelatedAlerts(chain, time.Hour); len(chains) != 1 || chains[0].ID != target.ID {
		t.Error("parts:", found(chains))
	}
	// A list of IDs reads the same before and after a restart.
	chain.Metadata["related_alert_ids"] = []string{"a", "b"}
	data, _ := json.Marshal(chain)
	stored, _, err := decodeStoredAlert(data)
	if err != nil || fmt.Sprint(relatedIDs(stored)) != fmt.Sprint(relatedIDs(chain)) {
		t.Error("stored IDs:", relatedIDs(stored), err)
	}
}

func TestRedactText(t *testing.T) {
	for text, want := range map[string]string{
		"key AKIAIOSFODNN7EXAMPLE used":             "key [token] used",
		"curl -u bob:hunter2 https://a.example":     "curl -u [REDACTED] https://a.example",
		"wsl -u root -e ls":                         "wsl -u root -e ls",
		"curl -u root:hunter2 https://a.example":    "curl -u [REDACTED] https://a.example",
		"my value is corp-pass-1":                   "my value is [REDACTED]",
		"password=S3cret! next":                     "password=[REDACTED] next",
		"Failed password for root from 192.0.2.7":   "Failed password for root from 192.0.2.7",
		"3 failed sign-ins for kim within a minute": "3 failed sign-ins for kim within a minute",
	} {
		if got := RedactText(text, []string{"corp-pass-1"}); got != want {
			t.Errorf("%q became %q, want %q", text, got, want)
		}
	}
}
