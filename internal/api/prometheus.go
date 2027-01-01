package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const prometheusPath = "/api/v1/metrics/prometheus"

// promText writes the text format that Prometheus reads.
type promText struct{ strings.Builder }

func (p *promText) head(name, kind, help string) {
	fmt.Fprintf(p, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

// one is a number without a label. A name ending in _total only grows until a restart.
func (p *promText) one(name, help string, value int64) {
	kind := "gauge"
	if strings.HasSuffix(name, "_total") {
		kind = "counter"
	}
	p.head(name, kind, help)
	fmt.Fprintf(p, "%s %d\n", name, value)
}

var promEscape = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func (p *promText) labeled(name, label, text string, value int64) {
	fmt.Fprintf(p, "%s{%s=\"%s\"} %d\n", name, label, promEscape.Replace(text), value)
}

func oneIf(yes bool) int64 {
	if yes {
		return 1
	}
	return 0
}

// handlePrometheus gives numbers about the engine itself. The only labels are
// the version, the built-in modules and the severities, so the number of series
// is fixed and no address, user, path or event type can get in.
func (s *Server) handlePrometheus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}
	// Without keys other paths are open for reading on this computer. This one is not.
	if !s.engine.Config.AuthEnabled() && s.engine.Config.ValidateAPIKey(requestAPIKey(r)) == "" {
		writeError(w, http.StatusForbidden, "key_required", "metrics need a key; set server.read_only_keys")
		return
	}
	var p promText
	p.head("onesec_build_info", "gauge", "The version that runs.")
	p.labeled("onesec_build_info", "version", core.Version, 1)
	p.one("onesec_uptime_seconds", "Seconds since the engine started.", int64(s.engine.Uptime().Seconds()))

	bus := map[string]int64{}
	if s.engine.Bus != nil {
		bus = s.engine.Bus.GetMetrics()
	}
	p.one("onesec_bus_connected", "1 if the message store is connected.", oneIf(s.engine.Bus != nil && s.engine.Bus.IsConnected()))
	for _, n := range [][2]string{
		{"events_published", "Events stored."},
		{"events_failed", "Events that could not be stored."},
		{"alerts_published", "Alerts stored."},
		{"delivery_errors", "Errors while the message store delivered."},
		{"store_restarts", "Restarts of the message store."},
	} {
		p.one("onesec_bus_"+n[0]+"_total", n[1], bus[n[0]])
	}
	routing := s.engine.Registry.GetMetrics()
	routed, _ := routing["events_routed"].(int64)
	skipped, _ := routing["routing_skipped"].(int64)
	p.one("onesec_events_routed_total", "Events that came to the modules.", routed)
	p.one("onesec_events_unmatched_total", "Events of them that no module reads.", skipped)

	modules := s.engine.Registry.All()
	activity := make([]core.ModuleActivity, len(modules))
	for i, mod := range modules {
		activity[i] = s.engine.Registry.Activity(mod.Name())
	}
	for _, n := range []struct {
		name, kind, help string
		value            func(core.ModuleActivity) int64
	}{
		{"onesec_module_running", "gauge", "1 if the module was started.", func(a core.ModuleActivity) int64 { return oneIf(a.State != "not_running") }},
		{"onesec_module_stuck", "gauge", "1 if the module holds one event for more than 30 seconds.", func(a core.ModuleActivity) int64 { return oneIf(a.State == "stuck") }},
		{"onesec_module_events_total", "counter", "Events that the module finished.", func(a core.ModuleActivity) int64 { return int64(a.Handled) }},    // #nosec G115 -- a count of events
		{"onesec_module_failures_total", "counter", "Events at which the module failed.", func(a core.ModuleActivity) int64 { return int64(a.Failed) }}, // #nosec G115 -- a count of events
	} {
		p.head(n.name, n.kind, n.help)
		for i, mod := range modules {
			p.labeled(n.name, "module", mod.Name(), n.value(activity[i]))
		}
	}

	p.one("onesec_alerts_kept", "Alerts in memory, old ones leave.", int64(s.engine.Pipeline.Count()))
	open := s.engine.Pipeline.OpenAlerts()
	p.head("onesec_alerts_open", "gauge", "Alerts that nobody handled yet.")
	for severity := core.SeverityInfo; severity <= core.SeverityCritical; severity++ {
		p.labeled("onesec_alerts_open", "severity", strings.ToLower(severity.String()), int64(open[severity.String()]))
	}
	blocking := s.engine.Blocking()
	p.one("onesec_blocking", "1 if it would really block an address now.", oneIf(blocking.Works))
	p.one("onesec_addresses_blocked", "Addresses blocked now.", int64(blocking.Blocked))

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(p.String()))
}
