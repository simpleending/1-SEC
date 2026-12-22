package api

import (
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/exposure"
	x "github.com/1sec-project/1sec/internal/exposureexplain"
	"mime"
	"net/http"
)

type operatorExplanationRoute interface {
	Provider() x.Provider
	Model() string
	PublicFeed(string) bool
	Permits(string, string) bool
	Guard(func() bool) x.Route
}

func (s *Server) handleExposureExplain(w http.ResponseWriter, r *http.Request) {
	// No shared read or write credential can spend, and caller cannot choose a tenant.
	info, named := r.Context().Value(operatorContextKey{}).(core.OperatorInfo)
	m := s.engine.Exposure
	route := s.exposureRoute
	tenant := s.engine.Config.Exposure.Tenant
	auth := func() bool {
		return named && s.engine.Operators != nil && s.engine.Operators.Authorize(info, core.PermissionRead) && s.engine.Operators.Authorize(info, core.PermissionAlerts) && route != nil && route.Permits(tenant, info.ID) && s.engine.Exposure == m && m != nil && s.engine.Config.Exposure.Enabled
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "method not allowed")
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, 400, "invalid_request", "query parameters are not accepted")
		return
	}
	if r.Method == http.MethodGet {
		if !auth() {
			writeJSON(w, 200, map[string]bool{"available": false})
			return
		}
		writeJSON(w, 200, map[string]any{"available": true, "provider": route.Provider(), "model": route.Model(), "epoch": s.exposureEpoch})
		return
	}
	if !auth() {
		writeError(w, 403, "not_permitted", "explanation is not enabled for this operator")
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" || r.Header.Get("If-Match") != "\""+s.exposureEpoch+"\"" {
		writeError(w, 412, "precondition_failed", "refresh the approved provider before requesting an explanation")
		return
	}
	var in struct {
		ID       string `json:"id"`
		Revision string `json:"revision"`
	}
	if s.exposureWrite(w, r, 512, &in) == nil {
		return
	}
	f, a, current, e := m.ExplanationEvidence(tenant, in.ID, in.Revision, route.PublicFeed)
	if e != nil {
		writeExposureError(w, e)
		return
	}
	check := func() bool { return r.Context().Err() == nil && auth() && current() }
	if !check() {
		writeError(w, 409, "evidence_changed", "refresh this finding")
		return
	}
	out, err := x.Explain(r.Context(), x.Consent{Enabled: true, AllowPublicFacts: true, ExplicitRequest: true}, f, a, route.Guard(check))
	if !auth() {
		writeError(w, 403, "not_permitted", "access changed")
		return
	}
	if !current() {
		writeError(w, 409, "evidence_changed", "refresh this finding")
		return
	}
	// Never serialize any provider response or raw exception. Source links are
	// already shown from this authorized finding, even if the provider fails.
	if err != nil {
		writeJSON(w, 200, map[string]any{"assisted": false, "guidance": "No provider explanation is available. Use the vendor evidence above."})
		return
	}
	// Send only citations anchored in the same enrolled, explicitly permitted
	// vendor/distribution evidence. No URL or provider-authored prose here.
	type sourceLabel struct {
		Feed   string `json:"feed"`
		Record string `json:"record"`
	}
	citations := []sourceLabel{}
	for _, c := range out.Citations {
		for _, s := range f.Sources {
			if s.Feed == c.Feed && s.Record == c.Record && route.PublicFeed(s.Feed) && (s.Authority == exposure.AuthorityVendor || s.Authority == exposure.AuthorityDistribution) {
				citations = append(citations, sourceLabel{c.Feed, c.Record})
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"assisted": true, "focus": out.Focus, "guidance": out.Guidance, "provider": out.Provider, "citations": citations})
}
