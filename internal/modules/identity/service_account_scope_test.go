package identity

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// An inert monitor has no bus, receiver, response or external identity source.
func TestServiceAccountInvalidScopeStaysStandalone(t *testing.T) {
	m := startedMonitor(t, nil)
	event := func(kind string, tenant any, sensor *core.SensorEvidence) *core.SecurityEvent {
		e := core.NewSecurityEvent("fixture-ledger", kind, core.SeverityInfo, "fictional service report")
		e.Details = map[string]any{"tenant_id": tenant, "account_id": "fictional-shared", "principal_id": "fictional-owner", "action": "read", "resource": "fictional-calendar"}
		e.Sensor = sensor
		return e
	}
	good := event("service_account_activity", "fixture-A", nil)
	if err := m.HandleEvent(good); err != nil {
		t.Fatal(err)
	}
	key := core.HistoryKey(good, "fictional-shared", "fictional-owner")
	expectBase := func(count int, entries int) {
		t.Helper()
		m.svcAcctMon.mu.RLock()
		defer m.svcAcctMon.mu.RUnlock()
		p := m.svcAcctMon.accounts[key]
		if len(m.svcAcctMon.accounts) != entries || p == nil || p.ActionCount != count || p.KnownActions["fictional-other"] {
			t.Fatal("invalid receipt changed retained history")
		}
	}
	expectBase(1, 1)
	cases := []struct {
		name, kind string
		tenant     any
		sensor     *core.SensorEvidence
		state      core.InputState
	}{
		{"nontext", "service_account_activity", 8, nil, core.InputMissing},
		{"blank", "api_key_usage", "", nil, core.InputMissing},
		{"padded", "service_account_activity", " fixture-A", nil, core.InputUnavailable},
		{"long", "api_key_usage", strings.Repeat("a", 129), nil, core.InputUnavailable},
		{"sensor-without-host", "service_account_activity", "fixture-A", &core.SensorEvidence{SensorID: "fictional-sensor"}, core.InputUnavailable},
		{"host-without-sensor", "api_key_usage", "fixture-A", &core.SensorEvidence{HostID: "fictional-host"}, core.InputUnavailable},
	}
	for i, c := range cases {
		e := event(c.kind, c.tenant, c.sensor)
		e.Details["action"] = "fictional-other"
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		got := m.InputSummary()
		if got.Last != c.state || got.Samples != uint64(i+2) {
			t.Fatalf("%s: wrong receipt quality or count", c.name)
		}
		expectBase(1, 1)
	}
	// Both aliases still share one comparable valid scope; distinct tenant or
	// principal are still distinct. A missing tenant on a legacy local input is
	// not the same as a malformed explicitly supplied one.
	for i, item := range []struct {
		kind, tenant, principal string
		legacy                  bool
		count, entries          int
		state                   core.InputState
	}{
		{"api_key_usage", "fixture-A", "fictional-owner", false, 2, 1, core.InputReported},
		{"service_account_activity", "fixture-B", "fictional-owner", false, 2, 2, core.InputReported},
		{"service_account_activity", "fixture-A", "fictional-new-owner", false, 2, 3, core.InputReported},
		{"service_account_activity", "", "", true, 2, 4, core.InputMissing},
	} {
		e := event(item.kind, item.tenant, nil)
		e.Details["principal_id"] = item.principal
		if item.legacy {
			delete(e.Details, "tenant_id")
			delete(e.Details, "principal_id")
		}
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := m.InputSummary(); got.Last != item.state || got.Samples != uint64(2+len(cases)+i) {
			t.Fatal("compatible receipt classification changed")
		}
		expectBase(item.count, item.entries)
	}
}
